package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// A cloud server's rules, as iptables-save writes them with Tailscale and
// Docker (one container published on loopback alone, one on every address).
const fwTestIpt4 = `*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE
-A DOCKER -i docker0 -j RETURN
-A DOCKER -d 127.0.0.1/32 ! -i br-9bd98735b5e7 -p tcp -m tcp --dport 8990 -j DNAT --to-destination 172.19.0.2:8990
-A DOCKER ! -i br-0a2b153521c9 -p tcp -m tcp --dport 5432 -j DNAT --to-destination 172.18.0.5:5432
COMMIT
*mangle
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
-A PREROUTING -m conntrack --ctstate RELATED,ESTABLISHED -m connmark ! --mark 0x0/0xff0000 -j CONNMARK --restore-mark --nfmask 0xff0000 --ctmask 0xff0000
COMMIT
*filter
:INPUT ACCEPT [289858:43765933]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER - [0:0]
:DOCKER-USER - [0:0]
:ts-forward - [0:0]
:ts-input - [0:0]
-A INPUT -j ts-input
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT
-A FORWARD -j ts-forward
-A FORWARD -j DOCKER-USER
-A DOCKER -d 172.18.0.5/32 ! -i br-0a2b153521c9 -o br-0a2b153521c9 -p tcp -m tcp --dport 5432 -j ACCEPT
-A DOCKER-USER -j RETURN
-A ts-forward -i tailscale0 -j MARK --set-xmark 0x40000/0xff0000
-A ts-input -s 100.101.102.103/32 -i lo -j ACCEPT
-A ts-input -i tailscale0 -j ACCEPT
-A ts-input -p udp -m udp --dport 41641 -j ACCEPT
-A ts-input -s 100.115.92.0/23 ! -i tailscale0 -j RETURN
-A ts-input -s 100.64.0.0/10 ! -i tailscale0 -j DROP
COMMIT
`

const fwTestIpt6 = `*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:ufw6-before-input - [0:0]
:ufw6-user-input - [0:0]
-A INPUT -j ufw6-before-input
-A ufw6-before-input -i lo -j ACCEPT
-A ufw6-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 135 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -j ufw6-user-input
COMMIT
`

func fwTestPkt(proto, src string, port int, in string) fwPacket {
	a := netip.MustParseAddr(src)
	dst := netip.MustParseAddr("10.0.0.30")
	if a.Is6() {
		dst = netip.MustParseAddr("2001:db8::30")
	}
	return fwPacket{v6: a.Is6(), proto: proto, src: a, dst: dst, in: in, sport: 40001, dport: port}
}

func TestFirewallIptables(t *testing.T) {
	t4 := parseIptSave(fwTestIpt4)
	t6 := parseIptSave(fwTestIpt6)
	for _, c := range []struct {
		name string
		p    fwPacket
		want string
		rule bool // decided by a rule, not the policy
	}{
		{"ssh from the internet", fwTestPkt("tcp", "198.51.100.7", 22, "enp0s6"), fwAllow, true},
		{"an unnamed port, policy accept", fwTestPkt("tcp", "198.51.100.7", 8080, "enp0s6"), fwAllow, false},
		{"tailscale's port", fwTestPkt("udp", "198.51.100.7", 41641, "enp0s6"), fwAllow, true},
		{"a tailnet address off the tailnet", fwTestPkt("tcp", "100.80.1.2", 22, "enp0s6"), fwDeny, true},
		{"over the tailnet", fwTestPkt("tcp", "100.80.1.2", 8080, "tailscale0"), fwAllow, true},
		{"ipv6, policy drop", fwTestPkt("tcp", "2001:db8::7", 22, "enp0s6"), fwDeny, false},
	} {
		tables := t4
		if c.p.v6 {
			tables = t6
		}
		got, by := iptInput(tables, c.p)
		if got != c.want || (by != nil) != c.rule {
			t.Errorf("%s: got %q (rule %v), want %q (rule %v)", c.name, got, by != nil, c.want, c.rule)
		}
	}
	pub, user := iptDocker(t4)
	if !reflect.DeepEqual(pub, map[string]bool{"tcp/5432": true}) || user {
		t.Errorf("docker: got %v %v", pub, user)
	}
	if !iptHasRules(t4) {
		t.Error("iptables: rules not seen")
	}
	l4, idx4 := iptList(t4, 4)
	want := []fwRule{
		{From: "tailnet", Act: fwAllow, V: 4},
		{From: "any", Act: fwAllow, Proto: "udp", Port: "41641", V: 4},
		{From: "spoof", Act: fwDeny, V: 4},
		{From: "any", Act: fwAllow, Proto: "tcp", Port: "22", V: 4},
	}
	if !reflect.DeepEqual(l4, want) {
		t.Errorf("list:\n got %+v\nwant %+v", l4, want)
	}
	if _, by := iptInput(t4, fwTestPkt("tcp", "198.51.100.7", 22, "enp0s6")); idx4[by] != 4 {
		t.Errorf("ssh's rule is at %d, want 4", idx4[by])
	}
	l6, idx6 := iptList(t6, 6)
	merged, _ := fwMergeLists(l4, l6, idx6)
	if !reflect.DeepEqual(merged, want) {
		t.Errorf("merged with ipv6's: %+v", merged)
	}
}

func TestFirewallMergeLists(t *testing.T) {
	l4 := []fwRule{{From: "any", Act: fwAllow, Proto: "tcp", Port: "22", V: 4}}
	l6 := []fwRule{{From: "any", Act: fwAllow, Proto: "tcp", Port: "22", V: 6}, {From: "any", Act: fwDeny, Proto: "tcp", Port: "5432", V: 6}}
	r1, r2 := &iptRule{}, &iptRule{}
	out, idx := fwMergeLists(l4, l6, map[*iptRule]int{r1: 1, r2: 2})
	want := []fwRule{{From: "any", Act: fwAllow, Proto: "tcp", Port: "22"}, {From: "any", Act: fwDeny, Proto: "tcp", Port: "5432", V: 6}}
	if !reflect.DeepEqual(out, want) || idx[r1] != 1 || idx[r2] != 2 {
		t.Errorf("got %+v %v", out, idx)
	}
}

const fwTestUfw = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
80,443/tcp                 ALLOW IN    Anywhere
5432                       DENY IN     Anywhere
8000:8100/tcp              ALLOW IN    192.168.1.0/24
OpenSSH                    LIMIT IN    Anywhere
Anywhere on tailscale0     ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
80,443/tcp (v6)            ALLOW IN    Anywhere (v6)
5432 (v6)                  DENY IN     Anywhere (v6)
`

func TestFirewallUfw(t *testing.T) {
	apps := map[string][]ufwApp{}
	parseUfwApps("[OpenSSH]\ntitle=Secure shell server, an rshd replacement\ndescription=OpenSSH is a free implementation of the Secure Shell protocol.\nports=22/tcp\n", apps)
	st := parseUfwStatus(fwTestUfw, apps)
	if !st.active || st.in != "deny" {
		t.Fatalf("status: active %v, in %q", st.active, st.in)
	}
	for _, c := range []struct {
		name string
		p    fwPacket
		want string
		at   int
	}{
		{"ssh", fwTestPkt("tcp", "198.51.100.7", 22, "eth0"), fwAllow, 1},
		{"https", fwTestPkt("tcp", "198.51.100.7", 443, "eth0"), fwAllow, 2},
		{"postgres", fwTestPkt("tcp", "198.51.100.7", 5432, "eth0"), fwDeny, 3},
		{"postgres over udp", fwTestPkt("udp", "198.51.100.7", 5432, "eth0"), fwDeny, 3},
		{"a range, from the lan", fwTestPkt("tcp", "192.168.1.20", 8050, "eth0"), fwAllow, 4},
		{"a range, from the internet", fwTestPkt("tcp", "198.51.100.7", 8050, "eth0"), fwDeny, -1},
		{"an unnamed port", fwTestPkt("tcp", "198.51.100.7", 3000, "eth0"), fwDeny, -1},
		{"over the tailnet", fwTestPkt("tcp", "100.80.1.2", 3000, "tailscale0"), fwAllow, 6},
		{"ssh over ipv6", fwTestPkt("tcp", "2001:db8::7", 22, "eth0"), fwAllow, 7},
	} {
		got, at := st.verdict(c.p)
		if got != c.want || at != c.at {
			t.Errorf("%s: got %q at %d, want %q at %d", c.name, got, at, c.want, c.at)
		}
	}
	list, at := st.list()
	if len(list) != 6 {
		t.Fatalf("list: %+v", list)
	}
	if list[0] != (fwRule{From: "any", Act: fwAllow, Proto: "tcp", Port: "22"}) {
		t.Errorf("ssh, both families once: %+v", list[0])
	}
	if list[3].From != "lan" || list[3].V != 4 || list[4].App != "OpenSSH" || list[4].Act != "limit" || list[5].From != "tailnet" {
		t.Errorf("list: %+v", list)
	}
	if !reflect.DeepEqual(at, []int{1, 2, 3, 4, 5, 6, 1, 2, 3}) {
		t.Errorf("places: %v", at)
	}
}

const fwTestZones = `public (active)
  target: default
  icmp-block-inversion: no
  interfaces: eth0
  sources: 
  services: dhcpv6-client ssh
  ports: 8080/tcp 60000-61000/udp
  protocols: 
  forward: yes
  masquerade: no
  forward-ports: 
  source-ports: 
  icmp-blocks: 
  rich rules: 
	rule family="ipv4" source address="203.0.113.0/24" port port="5432" protocol="tcp" accept
	rule family="ipv4" source address="198.51.100.0/24" service name="http" reject

trusted
  target: ACCEPT
  icmp-block-inversion: no
  interfaces: 
  sources: 
  services: 
  ports: 
  protocols: 
  forward: no
  masquerade: no
  forward-ports: 
  source-ports: 
  icmp-blocks: 
  rich rules: 
`

func fwTestService(port, proto string) string {
	return `<?xml version="1.0" encoding="utf-8"?>
<service>
  <short>A service</short>
  <port protocol="` + proto + `" port="` + port + `"/>
</service>
`
}

func TestFirewallFirewalld(t *testing.T) {
	zones := parseFirewalldZones(fwTestZones)
	if len(zones) != 2 || zones[0].name != "public" || !zones[0].active || len(zones[0].rich) != 2 {
		t.Fatalf("zones: %+v", zones)
	}
	svc := map[string][]ufwApp{
		"ssh":           parseFirewalldService(fwTestService("22", "tcp")),
		"dhcpv6-client": parseFirewalldService(fwTestService("546", "udp")),
		"http":          parseFirewalldService(fwTestService("80", "tcp")),
	}
	for _, c := range []struct {
		name string
		p    fwPacket
		want string
	}{
		{"ssh, a service", fwTestPkt("tcp", "198.51.100.7", 22, "eth0"), fwAllow},
		{"a port", fwTestPkt("tcp", "198.51.100.7", 8080, "eth0"), fwAllow},
		{"a udp range", fwTestPkt("udp", "198.51.100.7", 60500, "eth0"), fwAllow},
		{"postgres, from anywhere", fwTestPkt("tcp", "198.51.100.7", 5432, "eth0"), fwDeny},
		{"postgres, from the address a rich rule names", fwTestPkt("tcp", "203.0.113.5", 5432, "eth0"), fwAllow},
		{"http, rejected by a rich rule", fwTestPkt("tcp", "198.51.100.7", 80, "eth0"), fwDeny},
		{"an unnamed port", fwTestPkt("tcp", "198.51.100.7", 9999, "eth0"), fwDeny},
		{"another interface: the default zone", fwTestPkt("tcp", "198.51.100.7", 22, "eth1"), fwAllow},
	} {
		if got := fwdVerdict(zones, "public", svc, c.p); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	if got := fwdVerdict(zones, "public", map[string][]ufwApp{}, fwTestPkt("tcp", "198.51.100.7", 9999, "eth0")); got != fwUnk {
		t.Errorf("services not read: got %q, want unk", got)
	}
	list := fwdList(&zones[0], svc)
	if len(list) == 0 {
		t.Error("zone's list is empty")
	}
}

const fwTestNft = `{"nftables": [
 {"metainfo": {"version": "1.0.2", "json_schema_version": 1}},
 {"table": {"family": "inet", "name": "filter", "handle": 1}},
 {"chain": {"family": "inet", "table": "filter", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
 {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 4, "expr": [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}}, {"accept": null}]}},
 {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 5, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lo"}}, {"accept": null}]}},
 {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 6, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [22, 443]}}}, {"accept": null}]}},
 {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 7, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "10.0.0.0", "len": 8}}}}, {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 8080}}, {"accept": null}]}}
]}`

// What iptables-nft leaves in nft's list: read from iptables-save instead.
const fwTestNftLegacy = `{"nftables": [
 {"table": {"family": "ip", "name": "filter", "handle": 1}},
 {"chain": {"family": "ip", "table": "filter", "name": "INPUT", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
 {"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "handle": 8, "expr": [{"xt": null}, {"counter": {"packets": 1, "bytes": 1}}, {"accept": null}]}},
 {"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "handle": 10, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lo"}}, {"accept": null}]}}
]}`

func TestFirewallNft(t *testing.T) {
	rs, ok := parseNft([]byte(fwTestNft), fwNftSkip)
	if !ok || rs == nil || !rs.hasRules() {
		t.Fatalf("parse: %v %v", rs, ok)
	}
	for _, c := range []struct {
		name string
		p    fwPacket
		want string
	}{
		{"ssh", fwTestPkt("tcp", "198.51.100.7", 22, "eth0"), fwAllow},
		{"https", fwTestPkt("tcp", "198.51.100.7", 443, "eth0"), fwAllow},
		{"http", fwTestPkt("tcp", "198.51.100.7", 80, "eth0"), fwDeny},
		{"8080 from the internet", fwTestPkt("tcp", "198.51.100.7", 8080, "eth0"), fwDeny},
		{"8080 from the private network", fwTestPkt("tcp", "10.1.2.3", 8080, "eth0"), fwAllow},
		{"dns over udp", fwTestPkt("udp", "198.51.100.7", 53, "eth0"), fwDeny},
		{"ssh over ipv6", fwTestPkt("tcp", "2001:db8::7", 22, "eth0"), fwAllow},
		{"8080 over ipv6", fwTestPkt("tcp", "2001:db8::7", 8080, "eth0"), fwDeny},
	} {
		if got := rs.verdict(c.p); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	legacy, ok := parseNft([]byte(fwTestNftLegacy), fwNftSkip)
	if !ok {
		t.Fatal("legacy: not parsed")
	}
	if legacy != nil && legacy.hasRules() {
		t.Error("iptables-nft's table counted as nft's own")
	}
}

func TestFirewallPorts(t *testing.T) {
	a := netip.MustParseAddr
	ports, cut := fwPorts([]fwSock{
		{proto: "tcp", addr: a("0.0.0.0"), port: 22, prog: "sshd"},
		{proto: "tcp", addr: a("::"), port: 22},
		{proto: "tcp", addr: a("127.0.0.1"), port: 5432, prog: "postgres"},
		{proto: "tcp", addr: a("100.91.1.2"), port: 8443, prog: "tailscaled"},
		{proto: "tcp", addr: a("10.0.0.30"), port: 8080, prog: "node"},
		{proto: "udp", addr: a("0.0.0.0"), port: 41641},
		{proto: "tcp", addr: a("::1"), port: 6379},
	})
	want := []fwPort{
		{P: 22, Proto: "tcp", Bind: "all", Prog: "sshd"},
		{P: 8080, Proto: "tcp", Bind: "addr", Prog: "node"},
		{P: 8443, Proto: "tcp", Bind: "tailnet", Prog: "tailscaled"},
		{P: 41641, Proto: "udp", Bind: "all"},
	}
	if cut || !reflect.DeepEqual(ports, want) {
		t.Errorf("got %+v (cut %v)", ports, cut)
	}
	ports[0].Net, ports[1].Net = fwAllow, fwDeny
	ports = append(ports, fwPort{P: 25, Proto: "tcp", Bind: "all", Net: fwAllow})
	if got := fwCheckPorts(ports); !reflect.DeepEqual(got, []int{22, 8080}) {
		t.Errorf("check: %v", got)
	}
	var many []fwPort
	for p := 1000; p < 1070; p++ {
		x := fwPort{P: p, Proto: "tcp", Bind: "all", Net: fwDeny}
		if p >= 1060 {
			x.Net = fwAllow
		}
		many = append(many, x)
	}
	got := fwCheckPorts(many)
	if len(got) != fwCheckMax || got[len(got)-1] != 1069 || got[0] != 1000 {
		t.Errorf("many: %d ports, %v…%v", len(got), got[0], got[len(got)-1])
	}
}

func TestFirewallVerdicts(t *testing.T) {
	deny := func(fwPacket) (string, int) { return fwDeny, -1 }
	rd := &fwReading{
		docker: map[string]bool{"tcp/5432": true},
		eval:   deny,
		in:     "eth0",
		own4:   netip.MustParseAddr("192.168.1.10"),
		lan4:   netip.MustParsePrefix("192.168.1.0/24"),
	}
	rd.body.Wall.Kind = "iptables"
	rd.body.Net.V6 = true
	rd.body.Ports = []fwPort{{P: 5432, Proto: "tcp", Bind: "all"}, {P: 22, Proto: "tcp", Bind: "all"}, {P: 8443, Proto: "tcp", Bind: "tailnet"}}
	fwVerdicts(rd)
	p := rd.body.Ports
	if !p[0].Docker || p[0].Net != fwAllow || p[0].Net6 != fwAllow || p[0].Lan != fwAllow {
		t.Errorf("docker's port: %+v", p[0])
	}
	if p[1].Net != fwDeny || p[1].Net6 != fwDeny || p[1].Lan != fwDeny || p[1].By != -1 {
		t.Errorf("ssh: %+v", p[1])
	}
	if p[2].Net != "" {
		t.Errorf("a tailnet address: %+v", p[2])
	}
	if rd.body.Wall.On == nil || !*rd.body.Wall.On {
		t.Errorf("wall: %+v", rd.body.Wall)
	}
	rd.dockerUser = true
	rd.body.Ports = []fwPort{{P: 5432, Proto: "tcp", Bind: "all"}}
	fwVerdicts(rd)
	if rd.body.Ports[0].Net != fwUnk || rd.body.Docker != "user" {
		t.Errorf("DOCKER-USER: %+v %q", rd.body.Ports[0], rd.body.Docker)
	}
	lan, ok := fwLanSrc(rd)
	if !ok || !rd.lan4.Contains(lan) || lan == rd.own4 {
		t.Errorf("lan source: %v %v", lan, ok)
	}
}

func TestFirewallProbe(t *testing.T) {
	// The request is signed with this computer's key, which is made in the
	// config directory if there is none: a home of the test's own, on Windows
	// too, where the directory is under USERPROFILE.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	var status int
	var seen struct {
		path, agent, auth string
		ports             []int
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.path, seen.agent, seen.auth = r.URL.Path, r.URL.Query().Get("agent"), r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		var b struct {
			Ports []int `json:"ports"`
		}
		json.Unmarshal(raw, &b)
		seen.ports = b.Ports
		if status != 200 {
			w.WriteHeader(status)
			return
		}
		io.WriteString(w, `{"ip":"203.0.113.9","ports":{"22":"open","443":"shut","8080":"weird","9999":"open"}}`)
	}))
	defer srv.Close()
	tok := &tokenBox{}
	tok.set("tok-1")
	ref := &fwRelayRef{base: srv.URL + "/", tok: tok}
	status = 200
	tr, ip, err := fwProbe(t.Context(), ref, "tcp4", []int{22, 443, 3000, 8080})
	if err != nil {
		t.Fatal(err)
	}
	if seen.path != "/probe" || seen.agent == "" || seen.auth != "Bearer tok-1" || !reflect.DeepEqual(seen.ports, []int{22, 443, 3000, 8080}) {
		t.Errorf("asked: %+v", seen)
	}
	if !reflect.DeepEqual(tr.Open, []int{22}) || !reflect.DeepEqual(tr.Shut, []int{443}) || !reflect.DeepEqual(tr.Unk, []int{3000, 8080}) {
		t.Errorf("answer: %+v", tr)
	}
	if ip != netip.MustParseAddr("203.0.113.9") {
		t.Errorf("ip: %v", ip)
	}
	for code, want := range map[int]error{429: errFwLimit, 401: errFwUnsigned, 423: errFwUnsigned} {
		status = code
		if _, _, err := fwProbe(t.Context(), ref, "tcp4", []int{22}); !errors.Is(err, want) {
			t.Errorf("%d: got %v, want %v", code, err, want)
		}
	}
	status = 502
	if _, _, err := fwProbe(t.Context(), ref, "tcp4", []int{22}); err == nil || fwErrWord(err) != "relay" {
		t.Errorf("502: %v", err)
	}
	// No IPv6 to the relay: the dial fails as a route, not the relay.
	if _, _, err := fwProbe(t.Context(), &fwRelayRef{base: "http://127.0.0.1:1", tok: tok}, "tcp6", []int{22}); fwErrWord(err) != "route" {
		t.Errorf("no route: %v", err)
	}
}

func TestFirewallAnyAddr(t *testing.T) {
	for in, want := range map[string]string{"*": "0.0.0.0", "": "0.0.0.0", "10.0.0.5": "10.0.0.5", "fe80::1%en0": "fe80::1", "[::]": "::", "::ffff:10.1.1.1": "10.1.1.1"} {
		if got := fwAnyAddr(in).String(); got != want {
			t.Errorf("%q: got %s, want %s", in, got, want)
		}
	}
	if !strings.HasPrefix(fwClip("abécd", 3), "ab") || len(fwClip("abécd", 3)) != 2 {
		t.Errorf("clip cut a character: %q", fwClip("abécd", 3))
	}
}
