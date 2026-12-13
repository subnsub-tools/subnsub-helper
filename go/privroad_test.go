package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"subnsubmonitor/transport"

	"tailscale.com/types/key"
)

// privUse puts fakes in place of the networks' programs and the machine's
// interfaces, and forgets what the caches held, for one test.
func privUse(t *testing.T, ifs []privIfAddr, bins map[string]string, run func(bin string, args []string) ([]byte, error)) {
	t.Helper()
	oldIfs, oldFind, oldRun, oldOpen := privIfAddrs, privFind, privRun, etPortOpen
	oldAPI, oldMAC, oldTok, oldMine, oldInst := zerotierAPI, privMACOf, zerotierToken, privIsMine, zerotierInstalled
	reset := func() {
		etPeers = privCache[[][]etPeer]{}
		ztNets = privCache[[]ztNetwork]{}
		nbState = privCache[nbStatus]{}
	}
	reset()
	privIfAddrs = func() []privIfAddr { return ifs }
	privFind = func(name string, _ []string) string { return bins[name] }
	privRun = func(_ context.Context, bin string, args ...string) ([]byte, error) {
		if run == nil {
			return nil, errors.New("not here")
		}
		return run(bin, args)
	}
	etPortOpen = func(p int) bool { return p == etRPCFirst }
	zerotierAPI = func(context.Context, string) ([]byte, bool) { return nil, false }
	privMACOf = func(context.Context, netip.Addr, string, netip.Addr) (net.HardwareAddr, bool) { return nil, false }
	zerotierInstalled = func() bool { return true }
	t.Cleanup(func() {
		privIfAddrs, privFind, privRun, etPortOpen = oldIfs, oldFind, oldRun, oldOpen
		zerotierAPI, privMACOf, zerotierToken, privIsMine, zerotierInstalled = oldAPI, oldMAC, oldTok, oldMine, oldInst
		reset()
	})
}

func ifa(name, ip string) privIfAddr { return privIfAddr{iface: name, addr: netip.MustParseAddr(ip)} }

const etPeerJSON = `[
  {"cidr":"10.144.144.1/24","ipv4":"10.144.144.1","hostname":"mac","cost":"Local","lat_ms":"-","loss_rate":"-","rx_bytes":"-","tx_bytes":"-","tunnel_proto":"-","nat_type":"PortRestricted","id":"1","version":"2.6.4"},
  {"cidr":"10.144.144.2/24","ipv4":"10.144.144.2","hostname":"laptop","cost":"p2p","lat_ms":"1.23","loss_rate":"0.0%","rx_bytes":"1 kB","tx_bytes":"1 kB","tunnel_proto":"udp","nat_type":"FullCone","id":"2","version":"2.6.4"},
  {"cidr":"10.144.144.3/24","ipv4":"10.144.144.3","hostname":"far","cost":"relay(2)","lat_ms":45.6,"loss_rate":"0.0%","rx_bytes":"0 B","tx_bytes":"0 B","tunnel_proto":"","nat_type":"Symmetric","id":"3","version":"2.6.4"},
  {"cidr":"","ipv4":"","hostname":"PublicServer_x","cost":"p2p","lat_ms":"9.00","id":"4","version":"2.6.4"}
]`

// EasyTier: its own row is this machine's address, a peer's cost the way.
func TestEasyTierOwnAndPath(t *testing.T) {
	var asked [][]string
	privUse(t, []privIfAddr{ifa("utun7", "10.144.144.1")}, map[string]string{"easytier-cli": "/x/easytier-cli"},
		func(bin string, args []string) ([]byte, error) {
			asked = append(asked, args)
			return []byte(etPeerJSON), nil
		})
	own := easytierOwn(context.Background(), nil)
	if len(own) != 1 || own[0].String() != "10.144.144.1" {
		t.Fatalf("own: %v", own)
	}
	if len(asked) != 1 || strings.Join(asked[0], " ") != "-p 127.0.0.1:15888 -o json peer" {
		t.Fatalf("asked: %v", asked)
	}
	for ip, want := range map[string]privPath{
		"10.144.144.2": {OK: true, Via: "direct", MS: 1.2},
		"10.144.144.3": {OK: true, Via: "relay", MS: 45.6},
		"10.144.144.9": {Why: "unknown"},
		"10.144.144.1": {Why: "local"},
	} {
		if got := easytierPath(context.Background(), netip.MustParseAddr(ip), netip.MustParseAddr("10.144.144.1")); got != want {
			t.Errorf("%s: %+v, want %+v", ip, got, want)
		}
	}
	// Came to an address no instance holds: not this network's to say.
	if got := easytierPath(context.Background(), netip.MustParseAddr("10.144.144.2"), netip.MustParseAddr("10.144.144.77")); got.Why != "unknown" {
		t.Errorf("another address: %+v", got)
	}
	if len(asked) != 1 {
		t.Errorf("asked again within the cache: %d", len(asked))
	}
}

// Several cores on their own RPC ports, and several instances in one under
// "result": every one's address, and a peer looked up in the instance that
// holds the address the browser came to.
func TestEasyTierInstancesAndPorts(t *testing.T) {
	const other = `[
  {"cidr":"10.155.0.1/24","ipv4":"10.155.0.1","cost":"Local","lat_ms":"-"},
  {"cidr":"10.155.0.2/24","ipv4":"10.155.0.2","cost":"relay(3)","lat_ms":"70.00"},
  {"cidr":"10.144.144.2/24","ipv4":"10.144.144.2","cost":"relay(1)","lat_ms":"30.00"}
]`
	var ports []string
	privUse(t, nil, map[string]string{"easytier-cli": "/x/easytier-cli"}, func(bin string, args []string) ([]byte, error) {
		ports = append(ports, args[1])
		if args[1] == "127.0.0.1:15888" {
			return []byte(etPeerJSON), nil
		}
		return []byte(`[{"instance_id":"b","instance_name":"two","result":` + other + `},{"instance_id":"c","instance_name":"three","result":[]}]`), nil
	})
	etPortOpen = func(p int) bool { return p == 15888 || p == 15890 }
	own := easytierOwn(context.Background(), nil)
	if len(own) != 2 || own[0].String() != "10.144.144.1" || own[1].String() != "10.155.0.1" || strings.Join(ports, " ") != "127.0.0.1:15888 127.0.0.1:15890" {
		t.Fatalf("own %v, ports %v", own, ports)
	}
	for _, c := range []struct {
		from, to string
		want     privPath
	}{
		{"10.144.144.2", "10.144.144.1", privPath{OK: true, Via: "direct", MS: 1.2}},
		{"10.144.144.2", "10.155.0.1", privPath{OK: true, Via: "relay", MS: 30}},
		{"10.155.0.2", "10.155.0.1", privPath{OK: true, Via: "relay", MS: 70}},
		{"10.155.0.2", "10.144.144.1", privPath{Why: "unknown"}},
	} {
		if got := easytierPath(context.Background(), netip.MustParseAddr(c.from), netip.MustParseAddr(c.to)); got != c.want {
			t.Errorf("%s by %s: %+v, want %+v", c.from, c.to, got, c.want)
		}
	}
	if rows, ok := etParse([]byte("not json")); ok || rows != nil {
		t.Errorf("garbage read as rows")
	}
}

// Not installed, not running: no road, and the way is not known.
func TestEasyTierAbsent(t *testing.T) {
	privUse(t, nil, map[string]string{}, nil)
	if own := easytierOwn(context.Background(), nil); own != nil {
		t.Fatalf("own: %v", own)
	}
	if p := easytierPath(context.Background(), netip.MustParseAddr("10.144.144.2"), netip.MustParseAddr("10.144.144.1")); p.Why != "absent" {
		t.Fatalf("path: %+v", p)
	}
	privUse(t, nil, map[string]string{"easytier-cli": "/x/easytier-cli"}, nil)
	etPortOpen = func(int) bool { return false }
	if own := easytierOwn(context.Background(), nil); own != nil {
		t.Fatalf("no RPC port: %v", own)
	}
}

// ztMAC is MAC.hpp's fromAddress, written apart from ztAddressOf.
func ztMAC(zt, nwid uint64) net.HardwareAddr {
	m := uint64(ztFirstOctet(nwid)) << 40
	m |= zt
	m ^= ((nwid >> 8) & 0xff) << 32
	m ^= ((nwid >> 16) & 0xff) << 24
	m ^= ((nwid >> 24) & 0xff) << 16
	m ^= ((nwid >> 32) & 0xff) << 8
	m ^= (nwid >> 40) & 0xff
	mac := make(net.HardwareAddr, 6)
	for i := 5; i >= 0; i-- {
		mac[i] = byte(m)
		m >>= 8
	}
	return mac
}

func TestZeroTierAddressFromMAC(t *testing.T) {
	for _, c := range []struct{ zt, nwid uint64 }{
		{0x89e92ceee5, 0x8056c2e21c000001},
		{0x0000000001, 0xd5e5fb653723a4f4},
		{0xffffffffff, 0x0000000000000050}, // first octet 0x52, which ZeroTier makes 0x32
	} {
		mac := ztMAC(c.zt, c.nwid)
		got, ok := ztAddressOf(mac, c.nwid)
		want := fmt.Sprintf("%010x", c.zt)
		if !ok || got != want {
			t.Errorf("%x on %x: %q %v, want %q", c.zt, c.nwid, got, ok, want)
		}
	}
	if ztFirstOctet(0x50) != 0x32 {
		t.Errorf("0x52 is not swapped: %x", ztFirstOctet(0x50))
	}
	// A MAC that is not a member's (a bridge behind it): nobody.
	if _, ok := ztAddressOf(net.HardwareAddr{0x06, 1, 2, 3, 4, 5}, 0x8056c2e21c000001); ok {
		t.Errorf("a foreign MAC read as a member")
	}
}

func TestARPTables(t *testing.T) {
	ip := netip.MustParseAddr("10.147.20.5")
	want := "32:0a:bb:0c:dd:0e"
	// The same address on another interface first: not the network's.
	linux := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"10.147.20.5      0x1         0x2         bb:bb:bb:bb:bb:bb     *        eth0\n" +
		"10.147.20.50     0x1         0x2         aa:aa:aa:aa:aa:aa     *        ztabcdefgh\n" +
		"10.147.20.5      0x1         0x2         32:0a:bb:0c:dd:0e     *        ztabcdefgh\n"
	darwin := "? (10.147.20.5) at bb:bb:bb:bb:bb:bb on en0 ifscope [ethernet]\n? (10.147.20.9) at (incomplete) on feth1675 ifscope [ethernet]\n? (10.147.20.5) at 32:a:bb:c:dd:e on feth1675 ifscope [ethernet]\n"
	windows := "\r\nInterface: 192.168.1.20 --- 0x7\r\n  Internet Address      Physical Address      Type\r\n  10.147.20.5           bb-bb-bb-bb-bb-bb     dynamic\r\n" +
		"\r\nSchnittstelle: 10.147.20.120 --- 0x12\r\n  Internetadresse       Physische Adresse     Typ\r\n  10.147.20.5           32-0a-bb-0c-dd-0e     dynamisch\r\n"
	local := netip.MustParseAddr("10.147.20.120")
	for name, f := range map[string]func(netip.Addr) (net.HardwareAddr, bool){
		"linux":   func(a netip.Addr) (net.HardwareAddr, bool) { return arpLinux(linux, a, "ztabcdefgh") },
		"darwin":  func(a netip.Addr) (net.HardwareAddr, bool) { return arpDarwin(darwin, a, "feth1675") },
		"windows": func(a netip.Addr) (net.HardwareAddr, bool) { return arpWindows(windows, a, local) },
	} {
		if mac, ok := f(ip); !ok || mac.String() != want {
			t.Errorf("%s: %v %v", name, mac, ok)
		}
		if _, ok := f(netip.MustParseAddr("10.147.20.9")); ok {
			t.Errorf("%s: an incomplete or missing entry read", name)
		}
	}
	if _, ok := arpLinux(linux, netip.MustParseAddr("10.147.20.50"), "eth0"); ok {
		t.Errorf("linux: another interface's entry read")
	}
	if _, ok := arpDarwin(darwin, netip.MustParseAddr("10.147.20.5"), "feth9"); ok {
		t.Errorf("darwin: another interface's entry read")
	}
}

const ztNetworkJSON = `[
  {"id":"8056c2e21c000001","name":"home","status":"OK","assignedAddresses":["10.147.20.120/24","fd80:56c2:e21c::1/88"],"portDeviceName":"feth1675"},
  {"id":"d5e5fb653723a4f4","name":"gone","status":"ACCESS_DENIED","assignedAddresses":["172.22.0.4/16"],"portDeviceName":"feth2000"}
]`

// ZeroTier with its key: the networks the service says are up, and a peer's
// way from its MAC.
func TestZeroTierOwnAndPath(t *testing.T) {
	privUse(t, nil, nil, nil)
	const nwid = 0x8056c2e21c000001
	peers := map[string]string{
		"/peer/89e92ceee5": `{"address":"89e92ceee5","latency":12,"role":"LEAF","paths":[{"active":true,"expired":false,"preferred":true,"address":"203.0.113.9/9993"}]}`,
		"/peer/1122334455": `{"address":"1122334455","latency":-1,"role":"LEAF","paths":[]}`,
		"/peer/aabbccddee": `{"address":"aabbccddee","latency":80,"role":"LEAF","tunneled":true,"paths":[{"active":true,"expired":false}]}`,
		"/peer/0a0b0c0d0e": `{}`,
	}
	var asked []string
	zerotierAPI = func(_ context.Context, p string) ([]byte, bool) {
		asked = append(asked, p)
		if p == "/network" {
			return []byte(ztNetworkJSON), true
		}
		b, ok := peers[p]
		return []byte(b), ok
	}
	macs := map[string]uint64{"10.147.20.5": 0x89e92ceee5, "10.147.20.6": 0x1122334455, "10.147.20.7": 0xaabbccddee, "10.147.20.8": 0x0102030405, "10.147.20.4": 0x0a0b0c0d0e}
	privMACOf = func(_ context.Context, a netip.Addr, dev string, local netip.Addr) (net.HardwareAddr, bool) {
		zt, ok := macs[a.String()]
		if !ok || dev != "feth1675" || local.String() != "10.147.20.120" {
			return nil, false
		}
		return ztMAC(zt, nwid), true
	}
	own := zerotierOwn(context.Background(), nil)
	if len(own) != 1 || own[0].String() != "10.147.20.120" {
		t.Fatalf("own: %v", own)
	}
	for ip, want := range map[string]privPath{
		"10.147.20.5": {OK: true, Via: "direct", MS: 12},
		"10.147.20.6": {OK: true, Via: "relay"},
		"10.147.20.7": {OK: true, Via: "relay", MS: 80},
		"10.147.20.8": {Why: "unknown"},
		"10.147.20.4": {Why: "unknown"}, // the service does not know it: {}
		"10.147.20.9": {Why: "unknown"},
		"192.168.1.5": {Why: "unknown"},
	} {
		if got := zerotierPath(context.Background(), netip.MustParseAddr(ip), netip.MustParseAddr("10.147.20.120")); got != want {
			t.Errorf("%s: %+v, want %+v", ip, got, want)
		}
	}
	// Came to an address none of its networks holds.
	if got := zerotierPath(context.Background(), netip.MustParseAddr("10.147.20.5"), netip.MustParseAddr("10.147.20.121")); got.Why != "unknown" {
		t.Errorf("another address: %+v", got)
	}
	n := 0
	for _, p := range asked {
		if p == "/network" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("/network asked %d times within the cache", n)
	}
}

// ZeroTier without its key: an address on the interface only ZeroTier
// makes, and the way not known.
func TestZeroTierWithoutKey(t *testing.T) {
	name := map[string]string{"linux": "ztabcdefgh", "darwin": "feth1675", "windows": "ZeroTier One [8056c2e21c000001]"}[runtime.GOOS]
	if name == "" {
		t.Skip("no ZeroTier interface name for " + runtime.GOOS)
	}
	privUse(t, nil, nil, nil)
	ifs := []privIfAddr{ifa(name, "10.147.20.120"), ifa("en0", "192.168.1.20"), ifa("utun4", "10.8.0.2")}
	own := zerotierOwn(context.Background(), ifs)
	if len(own) != 1 || own[0].String() != "10.147.20.120" {
		t.Fatalf("own: %v", own)
	}
	if p := zerotierPath(context.Background(), netip.MustParseAddr("10.147.20.5"), netip.MustParseAddr("10.147.20.120")); p.Why != "absent" {
		t.Fatalf("path: %+v", p)
	}
	// An interface of that name on a machine without ZeroTier is not its.
	zerotierInstalled = func() bool { return false }
	if own := zerotierOwn(context.Background(), ifs); own != nil {
		t.Fatalf("not installed: %v", own)
	}
}

// Who listens on the API's port, from /proc/net/tcp and tcp6: only sockets
// a connection to 127.0.0.1 reaches.
func TestZeroTierListeners(t *testing.T) {
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:2709 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 1 1 0000000000000000 100 0 0 10 0\n" +
		"   1: 0100007F:2709 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 2 1 0000000000000000 20 4 30 10 -1\n" +
		"   2: 0A939155:2709 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 3 1 0000000000000000 100 0 0 10 0\n" +
		"   3: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1002        0 4 1 0000000000000000 100 0 0 10 0\n"
	tcp6 := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000000000000000000001000000:2709 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 5 1\n" +
		"   1: 00000000000000000000000000000000:2709 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1003        0 6 1\n"
	if got := strings.Join(ztListeners(tcp, tcp6, 9993), " "); got != "999 1003" {
		t.Fatalf("listeners: %q", got)
	}
	if got := ztListeners(tcp, tcp6, 9994); got != nil {
		t.Fatalf("nobody on 9994: %v", got)
	}
}

const nbStatusJSON = `{
  "peers":{"total":3,"connected":2,"details":[
    {"fqdn":"laptop.netbird.cloud","netbirdIp":"100.92.10.6","publicKey":"x","status":"Connected","connectionType":"P2P","latency":12345678,"relayAddress":""},
    {"fqdn":"far.netbird.cloud","netbirdIp":"100.92.10.7","status":"Connected","connectionType":"Relayed","latency":0,"relayAddress":"rels://relay.netbird.io:443"},
    {"fqdn":"idle.netbird.cloud","netbirdIp":"100.92.10.8","status":"Idle","connectionType":"-","latency":0}
  ]},
  "cliVersion":"0.85.0","daemonVersion":"0.85.0","netbirdIp":"100.92.10.5/16","fqdn":"mac.netbird.cloud","usesKernelInterface":false
}`

func TestNetBirdOwnAndPath(t *testing.T) {
	var asked [][]string
	privUse(t, nil, map[string]string{"netbird": "/x/netbird"}, func(bin string, args []string) ([]byte, error) {
		asked = append(asked, args)
		return []byte(nbStatusJSON), nil
	})
	own := netbirdOwn(context.Background(), nil)
	if len(own) != 1 || own[0].String() != "100.92.10.5" {
		t.Fatalf("own: %v", own)
	}
	if len(asked) != 1 || strings.Join(asked[0], " ") != "status --json" {
		t.Fatalf("asked: %v", asked)
	}
	for ip, want := range map[string]privPath{
		"100.92.10.6": {OK: true, Via: "direct", MS: 12.3},
		"100.92.10.7": {OK: true, Via: "relay"},
		"100.92.10.8": {Why: "unknown"},
		"100.92.10.9": {Why: "unknown"},
	} {
		if got := netbirdPath(context.Background(), netip.MustParseAddr(ip), netip.Addr{}); got != want {
			t.Errorf("%s: %+v, want %+v", ip, got, want)
		}
	}
	privUse(t, nil, map[string]string{}, nil)
	if own := netbirdOwn(context.Background(), nil); own != nil {
		t.Errorf("not installed: %v", own)
	}
	if p := netbirdPath(context.Background(), netip.MustParseAddr("100.92.10.6"), netip.Addr{}); p.Why != "absent" {
		t.Errorf("not installed: %+v", p)
	}
}

// What a browser could come to: local ranges, on an interface that is up,
// not the tailnet's road, once each, four at most.
func TestPrivUsable(t *testing.T) {
	ifs := []privIfAddr{ifa("a", "10.0.0.1"), ifa("a", "10.0.0.2"), ifa("a", "10.0.0.3"), ifa("a", "10.0.0.4"), ifa("a", "10.0.0.5"),
		ifa("b", "100.92.10.5"), ifa("c", "8.8.8.8"), ifa("d", "100.91.179.57")}
	addrs := []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("100.91.179.57"), netip.MustParseAddr("172.16.9.9"),
		netip.MustParseAddr("100.92.10.5"), netip.MustParseAddr("100.92.10.5"), netip.MustParseAddr("::ffff:10.0.0.1"),
		netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3"), netip.MustParseAddr("10.0.0.4")}
	got := privUsable(addrs, ifs, "100.91.179.57")
	var s []string
	for _, a := range got {
		s = append(s, a.String())
	}
	if strings.Join(s, " ") != "100.92.10.5 10.0.0.1 10.0.0.2 10.0.0.3" {
		t.Fatalf("usable: %v", s)
	}
}

// The roads the hello names: each network's own word, none without a browser
// on the list.
func TestPrivWanted(t *testing.T) {
	scratchHome(t)
	old := privNets
	t.Cleanup(func() { privNets = old })
	privUse(t, []privIfAddr{ifa("utun7", "10.144.144.1"), ifa("utun100", "100.92.10.5")}, nil, nil)
	privNets = []privNet{
		{netEasyTier, func(context.Context, []privIfAddr) []netip.Addr {
			return []netip.Addr{netip.MustParseAddr("10.144.144.1")}
		}, nil},
		{netZeroTier, func(context.Context, []privIfAddr) []netip.Addr { return nil }, nil},
		{netNetBird, func(context.Context, []privIfAddr) []netip.Addr {
			return []netip.Addr{netip.MustParseAddr("100.92.10.5"), netip.MustParseAddr("100.92.10.77")}
		}, nil},
	}
	if w := privWanted(context.Background()); len(w) != 0 {
		t.Fatalf("nobody on the list, yet: %v", w)
	}
	_, pub := tnNewKey(t)
	if err := allowClient(pub); err != nil {
		t.Fatal(err)
	}
	w := privWanted(context.Background())
	if len(w) != 2 || w["easytier|10.144.144.1"].net != netEasyTier || w["netbird|100.92.10.5"].net != netNetBird {
		t.Fatalf("wanted: %v", w)
	}
}

// Another network's road is the sealed session and nothing else: no hosted
// files, no put between Macs.
func TestPrivRoadServesOnlyTheSession(t *testing.T) {
	ts := &tailnetServer{sessions: map[string]*tnSession{}}
	for _, p := range []string{"/s/abc", putTnPath} {
		for _, m := range []string{"GET", "POST"} {
			req := httptest.NewRequest(m, p, nil)
			req = req.WithContext(context.WithValue(req.Context(), roadNetKey{}, netEasyTier))
			rec := httptest.NewRecorder()
			ts.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s on EasyTier: %d", m, p, rec.Code)
			}
		}
	}
}

// The hello on another network's road names that network as its carrier and
// the roads; the road's way is asked there, tailscale ping is not.
func TestPrivRoadSession(t *testing.T) {
	scratchHome(t)
	static, pub := tnNewKey(t)
	if err := allowClient(pub); err != nil {
		t.Fatal(err)
	}
	ts := &tailnetServer{sessions: map[string]*tnSession{}}
	ts.handler.Store(newDirectHandler())
	srv := httptest.NewUnstartedServer(ts)
	srv.Config.BaseContext = func(net.Listener) context.Context {
		return context.WithValue(context.Background(), roadNetKey{}, netNetBird)
	}
	srv.Start()
	t.Cleanup(srv.Close)
	roads := []transport.PrivateRoad{{Net: netNetBird, IP: "100.92.10.5", Port: 8126, Key: "nodekey:00"}}
	privRoads.Store(&roads)
	t.Cleanup(func() { privRoads.Store(nil) })

	c, st := tnOpenAs(t, srv.URL, static, pub)
	if st != 200 {
		t.Fatalf("open: %d", st)
	}
	inner, b := c.call("GET", "/v1/hello", nil)
	f, err := transport.Decode(b)
	if inner != 200 || err != nil {
		t.Fatalf("hello: %d %v", inner, err)
	}
	var hello transport.Hello
	if err := json.Unmarshal(f.Body, &hello); err != nil || hello.Carrier != netNetBird || len(hello.Roads) != 1 || hello.Roads[0].IP != "100.92.10.5" {
		t.Fatalf("hello: %v %+v", err, hello)
	}
	if inner, _ := c.call("GET", "/v1/tsping", nil); inner != http.StatusNotFound {
		t.Errorf("tailscale ping on NetBird's road: %d", inner)
	}
	old := privNets
	t.Cleanup(func() { privNets = old })
	var from, to netip.Addr
	privNets = []privNet{{netNetBird, nil, func(_ context.Context, a, b netip.Addr) privPath { from, to = a, b; return privVia("direct", 3.21) }}}
	oldMine := privIsMine
	privIsMine = func(netip.Addr) bool { return false }
	t.Cleanup(func() { privIsMine = oldMine })
	inner, b = c.call("GET", "/v1/roadpath", nil)
	var p privPath
	if inner != 200 || json.Unmarshal(b, &p) != nil || p != (privPath{OK: true, Net: netNetBird, Via: "direct", MS: 3.2}) {
		t.Fatalf("roadpath: %d %s", inner, b)
	}
	if from.String() != "127.0.0.1" || to.String() != "127.0.0.1" {
		t.Errorf("asked about %v by %v, not the request's machine and address", from, to)
	}
}

// /v1/roadpath: not on the tunnel, not on the tailnet, not to a key off the
// list; "local" for a browser on this machine.
func TestRoadPathRefused(t *testing.T) {
	f := newFilesFixture(t)
	oldMine := privIsMine
	t.Cleanup(func() { privIsMine = oldMine })
	call := func(peer *key.NodePublic, net string) (int, privPath) {
		req := httptest.NewRequest("GET", "/v1/roadpath", nil)
		req.RemoteAddr = "10.144.144.2:4000"
		ctx := req.Context()
		if peer != nil {
			ctx = transport.WithPeer(ctx, *peer)
		}
		if net != "" {
			ctx = context.WithValue(ctx, tailnetCtxKey{}, net)
		}
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req.WithContext(ctx))
		var p privPath
		json.Unmarshal(rec.Body.Bytes(), &p)
		return rec.Code, p
	}
	if c, _ := call(&f.peer, ""); c != http.StatusNotFound {
		t.Errorf("tunnel: %d", c)
	}
	if c, _ := call(&f.peer, netTailnet); c != http.StatusNotFound {
		t.Errorf("tailnet: %d", c)
	}
	other := key.NewNode().Public()
	if c, _ := call(&other, netEasyTier); c != http.StatusForbidden {
		t.Errorf("not listed: %d", c)
	}
	privIsMine = func(netip.Addr) bool { return true }
	if c, p := call(&f.peer, netEasyTier); c != 200 || p != (privPath{Net: netEasyTier, Why: "local"}) {
		t.Errorf("local: %d %+v", c, p)
	}
}

// A road that does not open is tried again after 2, 5, 10 and 20 seconds,
// then at the minute's check; a check where every road opened waits the
// minute.
func TestPrivWait(t *testing.T) {
	want := []time.Duration{tailnetPoll, 2 * time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second, tailnetPoll, tailnetPoll}
	for fails, w := range want {
		if got := privWait(fails); got != w {
			t.Errorf("privWait(%d) = %v, want %v", fails, got, w)
		}
	}
}

// An address this machine does not have cannot be listened on: privListen
// says why and opens nothing, which is what the loop retries on.
func TestPrivListenRefused(t *testing.T) {
	l, err := privListen("zerotier", netip.MustParseAddr("192.0.2.1"), 0)
	if err == nil {
		l.srv.Close()
		t.Fatal("listened on 192.0.2.1, an address no machine has")
	}
	if l != nil {
		t.Fatal("a listener came back with the error")
	}
}
