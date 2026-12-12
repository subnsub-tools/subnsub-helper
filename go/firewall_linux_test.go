//go:build linux

package main

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestFirewallSections(t *testing.T) {
	text := "subnsub-firewall 1\n@ 1765500000\n== ufw\nStatus: inactive\n== nft\n{\"nftables\": []}\n== ss\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n"
	sec := fwSections(text)
	if sec["@"] != "1765500000" || sec["ufw"] != "Status: inactive\n" || sec["nft"] != "{\"nftables\": []}\n" {
		t.Errorf("sections: %q", sec)
	}
	if fwSections("something else\n== ufw\n") != nil {
		t.Error("a file of another kind was read")
	}
}

func TestFirewallNetTable(t *testing.T) {
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 21436 1 0000000000000000 100 0 0 10 0\n" +
		"   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   113        0 23001 1 0000000000000000 100 0 0 10 0\n" +
		"   2: 1E00000A:0016 0300000A:D431 01 00000000:00000000 02:000A6B8F 00000000     0        0 99999 2 0000000000000000 20 4 30 10 -1\n"
	got := fwNetTable(tcp, false, false)
	if len(got) != 2 || got[0].port != 22 || got[0].addr != netip.MustParseAddr("0.0.0.0") || got[1].port != 5432 || got[1].uid != 113 || got[0].inode != "21436" {
		t.Errorf("tcp: %+v", got)
	}
	udp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n" +
		"  10: 00000000:A2A9 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 3000 2 0000000000000000 0\n" +
		"  11: 1E00000A:B5D2 08080808:0035 01 00000000:00000000 00:00000000 00000000  1001        0 3001 2 0000000000000000 0\n"
	u := fwNetTable(udp, false, true)
	if len(u) != 1 || u[0].port != 41641 || u[0].proto != "udp" {
		t.Errorf("udp: %+v", u)
	}
}

func TestFirewallParseSs(t *testing.T) {
	for _, c := range []struct {
		line         string
		proto        string
		addr         string
		port         int
		prog, cgroup string
	}{
		{"tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=812,fd=3))", "tcp", "0.0.0.0", 22, "sshd", ""},
		{"udp UNCONN 0 0 0.0.0.0:41641 0.0.0.0:* cgroup:/system.slice/tailscaled.service", "udp", "0.0.0.0", 41641, "", "/system.slice/tailscaled.service"},
		{"udp UNCONN 0 0 10.0.0.30%enp0s6:68 0.0.0.0:* cgroup:/system.slice/systemd-networkd.service", "udp", "10.0.0.30", 68, "", "/system.slice/systemd-networkd.service"},
		{"tcp LISTEN 0 4096 [::]:443 [::]:* users:((\"caddy\",pid=9,fd=7))", "tcp", "::", 443, "caddy", ""},
		{"udp UNCONN 0 0 *:53422 *:* cgroup:/system.slice/snell-server.service", "udp", "0.0.0.0", 53422, "", "/system.slice/snell-server.service"},
	} {
		proto, a, port, prog, cg, ok := fwParseSs(c.line)
		if !ok || proto != c.proto || a != netip.MustParseAddr(c.addr) || port != c.port || prog != c.prog || cg != c.cgroup {
			t.Errorf("%q: got %s %v %d %q %q %v", c.line, proto, a, port, prog, cg, ok)
		}
	}
	if _, _, _, _, _, ok := fwParseSs("garbage"); ok {
		t.Error("garbage read")
	}
}

// A computer whose rules were read (here: as the root job leaves them) is
// judged port by port, and its rules listed with the rule behind each port.
func TestFirewallLinuxRules(t *testing.T) {
	sec := map[string]string{"iptables": fwTestIpt4, "ip6tables": fwTestIpt6}
	rd := &fwReading{docker: map[string]bool{}, in: "enp0s6", own4: netip.MustParseAddr("10.0.0.30")}
	rd.body.Read = "job"
	fwLinuxRules(rd, sec)
	b := &rd.body
	if b.Wall.Kind != "iptables" || b.Wall.In != fwAllow || len(b.Rules) != 4 {
		t.Fatalf("wall %+v, rules %+v", b.Wall, b.Rules)
	}
	if !reflect.DeepEqual(rd.docker, map[string]bool{"tcp/5432": true}) {
		t.Errorf("docker: %v", rd.docker)
	}
	b.Ports = []fwPort{{P: 22, Proto: "tcp", Bind: "all"}, {P: 8080, Proto: "tcp", Bind: "all"}, {P: 5432, Proto: "tcp", Bind: "all"}}
	fwVerdicts(rd)
	if b.Ports[0].Net != fwAllow || b.Ports[0].By != 4 {
		t.Errorf("ssh: %+v", b.Ports[0])
	}
	if b.Ports[1].Net != fwAllow || b.Ports[1].By != -1 {
		t.Errorf("8080: %+v", b.Ports[1])
	}
	if !b.Ports[2].Docker || b.Ports[2].Net != fwAllow {
		t.Errorf("docker's postgres: %+v", b.Ports[2])
	}
	if b.Wall.On == nil || *b.Wall.On {
		t.Errorf("policy accept: the wall should be off, %+v", b.Wall)
	}
	// Without the rules: the reason, and nothing judged.
	rd2 := &fwReading{docker: map[string]bool{}}
	fwLinuxRules(rd2, nil)
	if rd2.eval != nil && rd2.body.Wall.Kind != "firewalld" {
		t.Error("judged without the rules")
	}
}
