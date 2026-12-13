package main

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"

	"subnsubmonitor/transport"
)

// TestPrivRealRoads runs against the real programs: PRIV_REAL=1 on a machine
// that is on EasyTier, ZeroTier or NetBird. Each road is found from its
// network's own word, opens on its address, and answers the sealed door as
// that network; PRIV_PEER=easytier=10.144.144.2,zerotier=… asks each network
// the way to one of its peers.
func TestPrivRealRoads(t *testing.T) {
	if os.Getenv("PRIV_REAL") == "" {
		t.Skip("PRIV_REAL=1 on a machine on EasyTier, ZeroTier or NetBird")
	}
	// The user's copy of ZeroTier's key is under the real home.
	tok := zerotierToken()
	oldTok := zerotierToken
	zerotierToken = func() string { return tok }
	t.Cleanup(func() { zerotierToken = oldTok })
	scratchHome(t)
	static, pub := tnNewKey(t)
	if err := allowClient(pub); err != nil {
		t.Fatal(err)
	}
	tailnetHandlerInit()
	ctx := context.Background()
	want := privWanted(ctx)
	if len(want) == 0 {
		t.Fatal("no road found")
	}
	for _, w := range want {
		l, err := privListen(w.net, w.ip, 0)
		if err != nil {
			t.Fatalf("%s %s: no listener: %v", w.net, w.ip, err)
		}
		t.Cleanup(func() { l.srv.Close() })
		url := "http://" + net.JoinHostPort(w.ip.String(), strconv.Itoa(l.port))
		c, st := tnOpenAs(t, url, static, pub)
		if st != 200 {
			t.Fatalf("%s: open answered %d", url, st)
		}
		inner, b := c.call("GET", "/v1/hello", nil)
		f, err := transport.Decode(b)
		var hello transport.Hello
		if inner != 200 || err != nil || json.Unmarshal(f.Body, &hello) != nil || hello.Carrier != w.net {
			t.Fatalf("%s: hello %d %v %s", url, inner, err, b)
		}
		t.Logf("%s: %s answers, carrier %s", w.net, url, hello.Carrier)
	}
	// PRIV_ZT_SELF=1: the MAC ZeroTier gave this machine on each network
	// names this machine's ZeroTier address (MAC.hpp), as /status says it.
	if os.Getenv("PRIV_ZT_SELF") != "" {
		sb, ok1 := zerotierAPI(ctx, "/status")
		nb, ok2 := zerotierAPI(ctx, "/network")
		var st struct {
			Address string `json:"address"`
		}
		var nets []struct {
			ID     string `json:"id"`
			MAC    string `json:"mac"`
			Status string `json:"status"`
		}
		if !ok1 || !ok2 || json.Unmarshal(sb, &st) != nil || json.Unmarshal(nb, &nets) != nil || len(nets) == 0 {
			t.Fatalf("ZeroTier's API: %v %v", ok1, ok2)
		}
		for _, n := range nets {
			mac, err := net.ParseMAC(n.MAC)
			id, err2 := strconv.ParseUint(n.ID, 16, 64)
			if err != nil || err2 != nil {
				t.Fatalf("network %+v", n)
			}
			got, ok := ztAddressOf(mac, id)
			t.Logf("zerotier %s: MAC %s is %s, /status says %s", n.ID, n.MAC, got, st.Address)
			if !ok || got != st.Address {
				t.Errorf("zerotier %s: MAC %s read as %q, not %s", n.ID, n.MAC, got, st.Address)
			}
		}
	}
	// PRIV_ZT_AS=10.147.17.250=<ZeroTier address>: a peer with no address of
	// its own (a controller), at an address its MAC would have there.
	if spec := os.Getenv("PRIV_ZT_AS"); spec != "" {
		ip, zt, _ := strings.Cut(spec, "=")
		a := netip.MustParseAddr(ip)
		nets, _ := zerotierNetworks(ctx)
		var nwid uint64
		for _, n := range nets {
			for _, s := range n.Assigned {
				if p, err := netip.ParsePrefix(s); err == nil && p.Masked().Contains(a) {
					nwid, _ = strconv.ParseUint(n.ID, 16, 64)
				}
			}
		}
		z, err := strconv.ParseUint(zt, 16, 64)
		if nwid == 0 || err != nil {
			t.Fatalf("PRIV_ZT_AS %q: no network for it", spec)
		}
		oldMAC := privMACOf
		privMACOf = func(ctx context.Context, x netip.Addr, dev string, local netip.Addr) (net.HardwareAddr, bool) {
			if x == a {
				return ztMAC(z, nwid), true
			}
			return oldMAC(ctx, x, dev, local)
		}
		t.Cleanup(func() { privMACOf = oldMAC })
	}
	for _, spec := range strings.Split(os.Getenv("PRIV_PEER"), ",") {
		name, ip, ok := strings.Cut(strings.TrimSpace(spec), "=")
		if !ok {
			continue
		}
		pn, ok := privNetNamed(name)
		a, err := netip.ParseAddr(ip)
		if !ok || err != nil {
			t.Fatalf("PRIV_PEER: %q", spec)
		}
		var to netip.Addr
		for _, w := range want {
			if w.net == name && (!to.IsValid() || w.ip.String() < to.String()) {
				to = w.ip
			}
		}
		p := pn.path(ctx, a, to)
		t.Logf("%s to %s: %+v", name, ip, p)
		if !p.OK {
			t.Errorf("%s to %s: the way is not known: %+v", name, ip, p)
		}
	}
}
