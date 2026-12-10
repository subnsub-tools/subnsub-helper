package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"runtime"
	"strings"
)

// ── NetBird ────────────────────────────────────────────────────────────
//
// Asked through its own command line, netbird status --json, which speaks to
// the NetBird service over its socket (/var/run/netbird.sock, open to every
// user; a named pipe on Windows). It says this machine's NetBird address
// (netbirdIp) and, for each peer, its address, whether it is Connected, the
// connection's type ("P2P" or "Relayed", through NetBird's relay or a TURN
// server) and the latency ICE measured. Since NetBird 0.83 the peers are told
// only to the user who signed in with netbird up and to root: to anyone else
// the way is not known, the road still is.

func netbirdPlaces() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{"/usr/local/bin/netbird", "/opt/homebrew/bin/netbird", "/Applications/NetBird.app/Contents/MacOS/netbird"}
	case "windows":
		return []string{`C:\Program Files\NetBird\netbird.exe`}
	}
	return []string{"/usr/bin/netbird", "/usr/local/bin/netbird"}
}

type nbStatus struct {
	IP    string `json:"netbirdIp"`
	Peers struct {
		Details []struct {
			IP       string `json:"netbirdIp"`
			Status   string `json:"status"`
			ConnType string `json:"connectionType"`
			Latency  int64  `json:"latency"`
		} `json:"details"`
	} `json:"peers"`
}

func netbirdAsk(ctx context.Context) (nbStatus, bool) {
	bin := privFind("netbird", netbirdPlaces())
	if bin == "" {
		return nbStatus{}, false
	}
	b, err := privRun(ctx, bin, "status", "--json")
	if err != nil {
		return nbStatus{}, false
	}
	var st nbStatus
	if json.Unmarshal(b, &st) != nil {
		return nbStatus{}, false
	}
	return st, true
}

var nbState privCache[nbStatus]

func netbirdOwn(ctx context.Context, _ []privIfAddr) []netip.Addr {
	st, ok := nbState.get(ctx, netbirdAsk)
	if !ok {
		return nil
	}
	if a, ok := privAddrOf(st.IP); ok {
		return []netip.Addr{a}
	}
	return nil
}

// netbirdPath: NetBird is one network to a machine, so to says nothing more.
func netbirdPath(ctx context.Context, from, _ netip.Addr) privPath {
	st, ok := nbState.get(ctx, netbirdAsk)
	if !ok {
		return privPath{Why: "absent"}
	}
	for _, p := range st.Peers.Details {
		if a, ok := privAddrOf(p.IP); !ok || a != from {
			continue
		}
		if !strings.EqualFold(p.Status, "Connected") {
			break
		}
		ms := float64(p.Latency) / 1e6
		switch strings.ToLower(p.ConnType) {
		case "p2p":
			return privVia("direct", ms)
		case "relayed":
			return privVia("relay", ms)
		}
		break
	}
	return privPath{Why: "unknown"}
}
