package main

import (
	"context"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

type tnIf struct{ iface, addr string }

// tnDiscoverUse gives tailnetDiscover these interface addresses, in this
// order, and a resolver that names only what names holds.
func tnDiscoverUse(t *testing.T, ifs []tnIf, names map[string]string) {
	t.Helper()
	ia, nm := tailnetIfAddrs, tailnetNameOf
	t.Cleanup(func() { tailnetIfAddrs, tailnetNameOf = ia, nm })
	tailnetIfAddrs = func() []tailnetIfAddr {
		out := make([]tailnetIfAddr, 0, len(ifs))
		for _, i := range ifs {
			out = append(out, tailnetIfAddr{i.iface, netip.MustParseAddr(i.addr)})
		}
		return out
	}
	tailnetNameOf = func(_ context.Context, ip string) string { return names[ip] }
}

func tnDiscover(t *testing.T) (string, string, bool) {
	t.Helper()
	return tailnetDiscover(context.Background())
}

// NetBird's utun100 and Cloudflare Mesh's 100.96/12 come first on a Mac; the
// LocalAPI says which address is Tailscale's, even against the resolver (here
// naming the first, as it would a peer's address).
func TestTailnetDiscoverTakesTailscalesOwnAddress(t *testing.T) {
	f := &tsFake{status: tsStatusDoc("Running")}
	tsUse(t, f)
	tnDiscoverUse(t, []tnIf{{"utun100", "100.90.1.2"}, {"utun6", "100.96.0.9"}, {"utun7", "100.91.179.57"}},
		map[string]string{"100.90.1.2": "peer.tail1234.ts.net"})
	ip, host, ok := tnDiscover(t)
	if !ok || ip != "100.91.179.57" || host != "" {
		t.Fatalf("got %q %q %v, want Tailscale's own address and no name", ip, host, ok)
	}
	if len(f.asked) != 1 || f.asked[0] != "GET /localapi/v0/status" || f.statusQ[0] != "peers=false" {
		t.Fatalf("asked %v %v", f.asked, f.statusQ)
	}
}

func TestTailnetDiscoverOnlyOtherNetworks(t *testing.T) {
	// Tailscale runs with its address on no interface here: nothing to
	// listen on, and NetBird's is not taken instead.
	tsUse(t, &tsFake{status: tsStatusDoc("Running")})
	tnDiscoverUse(t, []tnIf{{"utun100", "100.90.1.2"}}, nil)
	if ip, _, ok := tnDiscover(t); ok {
		t.Fatalf("took %s, which Tailscale did not give as its own", ip)
	}
	// In userspace networking even the same number on another network's
	// interface is not Tailscale's.
	doc := tsStatusDoc("Running")
	doc["TUN"] = false
	tsUse(t, &tsFake{status: doc})
	tnDiscoverUse(t, []tnIf{{"utun100", "100.91.179.57"}}, nil)
	if ip, _, ok := tnDiscover(t); ok {
		t.Fatalf("took %s while Tailscale runs in userspace", ip)
	}
}

// A LocalAPI that hangs (lsof finding the App Store app's token) holds a poll
// no longer than tailnetSelfWait, and no second ask starts while it hangs.
func TestTailnetDiscoverLocalAPIHangs(t *testing.T) {
	tsUse(t, &tsFake{status: tsStatusDoc("Running")})
	release := make(chan struct{})
	var asks atomic.Int32
	tsLocalToken = func() string { asks.Add(1); <-release; return "" }
	wait := tailnetSelfWait
	tailnetSelfWait = 100 * time.Millisecond
	t.Cleanup(func() {
		tailnetSelfWait = wait
		for tailnetSelfBusy.Load() {
			time.Sleep(time.Millisecond)
		}
	})
	tnDiscoverUse(t, []tnIf{{"utun100", "100.90.1.2"}, {"tailscale0", "100.91.179.57"}}, nil)
	for i := 0; i < 2; i++ {
		start := time.Now()
		ip, _, ok := tnDiscover(t)
		if !ok || ip != "100.91.179.57" {
			t.Fatalf("poll %d: got %q %v, want the fallback's tailscale0", i, ip, ok)
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("poll %d waited %v", i, d)
		}
	}
	close(release)
	if n := asks.Load(); n != 1 {
		t.Fatalf("%d asks while one hung", n)
	}
}

func TestTailnetDiscoverTailscaleNotUp(t *testing.T) {
	tsUse(t, &tsFake{status: tsStatusDoc("Stopped")})
	tnDiscoverUse(t, []tnIf{{"tailscale0", "100.91.179.57"}}, map[string]string{"100.91.179.57": "web-1.tail1234.ts.net"})
	if ip, _, ok := tnDiscover(t); ok {
		t.Fatalf("took %s while the LocalAPI says Tailscale is stopped", ip)
	}
}

// With no LocalAPI to ask (a socket not in its usual place, or one that
// refuses), Tailscale's resolver or an interface only Tailscale makes decides,
// and a bare utun no longer does.
func TestTailnetDiscoverWithoutLocalAPI(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fake     *tsFake
		ifs      []tnIf
		names    map[string]string
		ip, host string
	}{
		{"a utun alone", nil, []tnIf{{"utun100", "100.90.1.2"}}, nil, "", ""},
		{"a utun the resolver names", nil, []tnIf{{"utun100", "100.90.1.2"}, {"utun5", "100.91.179.57"}},
			map[string]string{"100.91.179.57": "web-1.tail1234.ts.net"}, "100.91.179.57", "web-1.tail1234.ts.net"},
		{"Linux", nil, []tnIf{{"wt0", "100.90.1.2"}, {"tailscale0", "100.91.179.57"}}, nil, "100.91.179.57", ""},
		{"Tailscale's interface before a name", nil, []tnIf{{"utun100", "100.90.1.2"}, {"tailscale0", "100.91.179.57"}},
			map[string]string{"100.90.1.2": "peer.tail1234.ts.net"}, "100.91.179.57", ""},
		{"Windows, refused", &tsFake{statusCode: http.StatusForbidden}, []tnIf{{"CloudflareWARP", "100.96.0.9"}, {"Tailscale", "100.91.179.57"}}, nil, "100.91.179.57", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tsUse(t, tc.fake)
			tnDiscoverUse(t, tc.ifs, tc.names)
			ip, host, ok := tnDiscover(t)
			if ok != (tc.ip != "") || ip != tc.ip || host != tc.host {
				t.Fatalf("got %q %q %v, want %q %q", ip, host, ok, tc.ip, tc.host)
			}
		})
	}
}
