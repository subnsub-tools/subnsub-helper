package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// ── EasyTier ───────────────────────────────────────────────────────────
//
// Asked through its own command line, easytier-cli, which speaks to the
// running easytier-core over its RPC port on this machine (127.0.0.1:15888,
// or the next free one up to 15899 when that is taken; no key). One question,
// "peer" in JSON, says it all: this machine's own row (cost "Local") with its
// virtual address, and a row per peer with its address, its cost ("p2p", or
// "relay(N)" through N hops of other nodes) and the latency EasyTier measured.
// Each easytier-core is asked on its own port, and one core running several
// networks answers for each under its instance; a peer is looked up in the
// instance that holds the address the browser came to. A machine whose
// easytier-cli is not where it is usually put, or a GUI that keeps its RPC
// port closed, has no road here.

const (
	etRPCFirst = 15888
	etRPCLast  = 15899
)

func easytierPlaces() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{"/opt/homebrew/bin/easytier-cli", "/usr/local/bin/easytier-cli", "/opt/easytier/easytier-cli"}
	case "windows":
		return []string{`C:\Program Files\EasyTier\easytier-cli.exe`}
	}
	return []string{"/usr/local/bin/easytier-cli", "/usr/bin/easytier-cli", "/opt/easytier/easytier-cli"}
}

// etText is a field the CLI writes as text and might write as a number.
type etText string

func (t *etText) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*t = etText(s)
		return nil
	}
	var f json.Number
	if err := json.Unmarshal(b, &f); err != nil {
		return nil
	}
	*t = etText(f.String())
	return nil
}

type etPeer struct {
	IPv4  etText `json:"ipv4"`
	CIDR  etText `json:"cidr"`
	Cost  etText `json:"cost"`
	LatMS etText `json:"lat_ms"`
}

func (p etPeer) addr() (netip.Addr, bool) {
	if a, ok := privAddrOf(string(p.IPv4)); ok {
		return a, true
	}
	return privAddrOf(string(p.CIDR))
}

// etParse reads "peer" in JSON: one instance's rows, or with several
// instances in one core, each instance's rows under "result".
func etParse(b []byte) ([][]etPeer, bool) {
	b = bytes.TrimSpace(b)
	var raw []json.RawMessage
	if json.Unmarshal(b, &raw) != nil {
		return nil, false
	}
	var out [][]etPeer
	var flat []etPeer
	for _, item := range raw {
		var wrapped struct {
			Result []etPeer `json:"result"`
		}
		if json.Unmarshal(item, &wrapped) == nil && wrapped.Result != nil {
			out = append(out, wrapped.Result)
			continue
		}
		var p etPeer
		if json.Unmarshal(item, &p) == nil && p.Cost != "" {
			flat = append(flat, p)
		}
	}
	if len(flat) > 0 {
		out = append(out, flat)
	}
	return out, true
}

// etPortOpen says whether something listens on this machine's port.
var etPortOpen = func(port int) bool {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 300*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// easytierAsk: every instance on every RPC port that answers.
func easytierAsk(ctx context.Context) ([][]etPeer, bool) {
	bin := privFind("easytier-cli", easytierPlaces())
	if bin == "" {
		return nil, false
	}
	var out [][]etPeer
	for p := etRPCFirst; p <= etRPCLast; p++ {
		if ctx.Err() != nil || !etPortOpen(p) {
			continue
		}
		b, err := privRun(ctx, bin, "-p", "127.0.0.1:"+strconv.Itoa(p), "-o", "json", "peer")
		if err != nil {
			continue
		}
		if insts, ok := etParse(b); ok {
			for _, rows := range insts {
				if len(rows) > 0 {
					out = append(out, rows)
				}
			}
		}
	}
	return out, len(out) > 0
}

var etPeers privCache[[][]etPeer]

func etIsLocal(p etPeer) bool { return strings.EqualFold(strings.TrimSpace(string(p.Cost)), "Local") }

func easytierOwn(ctx context.Context, _ []privIfAddr) []netip.Addr {
	insts, ok := etPeers.get(ctx, easytierAsk)
	if !ok {
		return nil
	}
	var out []netip.Addr
	for _, rows := range insts {
		for _, p := range rows {
			if etIsLocal(p) {
				if a, ok := p.addr(); ok {
					out = append(out, a)
				}
			}
		}
	}
	return out
}

func easytierPath(ctx context.Context, from, to netip.Addr) privPath {
	insts, ok := etPeers.get(ctx, easytierAsk)
	if !ok {
		return privPath{Why: "absent"}
	}
	var rows []etPeer
	for _, inst := range insts {
		for _, p := range inst {
			if a, ok := p.addr(); ok && etIsLocal(p) && a == to {
				rows = inst
			}
		}
	}
	for _, p := range rows {
		if a, ok := p.addr(); !ok || a != from {
			continue
		}
		cost := strings.ToLower(strings.TrimSpace(string(p.Cost)))
		ms, _ := strconv.ParseFloat(strings.TrimSpace(string(p.LatMS)), 64)
		switch {
		case cost == "local":
			return privPath{Why: "local"}
		case cost == "p2p":
			return privVia("direct", ms)
		case strings.HasPrefix(cost, "relay"):
			return privVia("relay", ms)
		}
		return privPath{Why: "unknown"}
	}
	return privPath{Why: "unknown"}
}
