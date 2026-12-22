package main

// mesh links — how long it takes from this computer to each of its peers and
// back, for the page that draws the road between two computers and offers the
// ways it could go (mesh.go). Measured when a page asks (mesh-links, a signed
// command over the tunnel like the others) and at no other time: this
// computer keeps no tunnel to a peer up for the sake of a number.
//
// The answer comes at once, from what was measured in the last minute, and
// names the peers being measured now; the page asks again a moment later.
// A measure is the best of a few pings over the tunnel to that peer
// (magicsock's own, which also says whether the path is direct or through a
// DERP relay), from this computer's key for that peer.

import (
	"context"
	"encoding/json"
	"math"
	"sync"
	"time"
)

const (
	// A measure younger than this is given as it is.
	meshLinkFresh = 60 * time.Second
	// Pings to one peer for one measure. The first ones often go through a
	// relay while the direct path is still being found.
	meshLinkPings = 5
	// Peers measured at once.
	meshLinkAtOnce = 4
)

// Between one ping and the next, and how long one is waited for. A test
// shortens them.
var (
	meshLinkGap  = 600 * time.Millisecond
	meshLinkWait = 5 * time.Second
)

// meshLink is one measure.
type meshLink struct {
	// Milliseconds there and back; 0 with Err.
	Ms float64 `json:"ms"`
	// "direct" or "derp".
	Road string `json:"road,omitempty"`
	// When, unix seconds.
	At int64 `json:"at"`
	// "unreachable" when no ping came back.
	Err string `json:"err,omitempty"`

	addr string
}

var meshLinks struct {
	sync.Mutex
	m    map[string]meshLink
	busy map[string]bool
	sem  chan struct{}
}

// runMeshLinks answers with the measures held for the peers Cmd lists (a JSON
// array of agent ids), and starts measuring those it has none for, or an old
// one: {"links": {agent: {ms, road, at}}, "pending": [agent, …], "live":
// {agent: {o, i}}}. A peer this computer may not dial is in neither of the
// first two; live names every peer a stream is open with (mesh_live.go).
func runMeshLinks(c consoleCmd) consoleResult {
	res := consoleResult{ID: c.ID, Kind: c.Kind, Code: -1}
	if !meshCommandGate(&res) {
		return res
	}
	var want []string
	if json.Unmarshal([]byte(c.Cmd), &want) != nil || len(want) > meshMaxPeers {
		res.Error = "bad-args"
		return res
	}
	peers := map[string]meshPeer{}
	live := meshLive()
	for _, p := range meshPeers() {
		if p.Addr != "" && live(p) {
			peers[p.Agent] = p
		}
	}
	links := map[string]meshLink{}
	pending := []string{}
	now := time.Now()
	meshLinks.Lock()
	if meshLinks.m == nil {
		meshLinks.m, meshLinks.busy = map[string]meshLink{}, map[string]bool{}
		meshLinks.sem = make(chan struct{}, meshLinkAtOnce)
	}
	// What is no longer a peer, or has moved, is forgotten.
	for agent, l := range meshLinks.m {
		if p, ok := peers[agent]; !ok || p.Addr != l.addr {
			delete(meshLinks.m, agent)
		}
	}
	seen := map[string]bool{}
	for _, agent := range want {
		p, ok := peers[agent]
		if !ok || seen[agent] {
			continue
		}
		seen[agent] = true
		l, have := meshLinks.m[agent]
		if have {
			links[agent] = l
		}
		if have && now.Sub(time.Unix(l.At, 0)) < meshLinkFresh {
			continue
		}
		pending = append(pending, agent)
		if !meshLinks.busy[agent] {
			meshLinks.busy[agent] = true
			go meshMeasure(p)
		}
	}
	meshLinks.Unlock()
	// And the roads the streams with its peers are on now (mesh_live.go).
	b, _ := json.Marshal(map[string]any{"links": links, "pending": pending, "live": liveNow()})
	res.Code, res.Out = 0, string(b)
	return res
}

// meshMeasure pings one peer and keeps the best that came back. One at a
// time for a peer (busy), so no more wait for a turn than there are peers;
// and the peer is looked at again when the turn comes, since its entry may
// have been taken away, moved or lost its signer while this waited.
func meshMeasure(p meshPeer) {
	meshLinks.sem <- struct{}{}
	if cur, ok := meshPeerByAgent(p.Agent); !ok || cur.Addr != p.Addr || cur.Key != p.Key || cur.ID != p.ID || !cur.live() {
		<-meshLinks.sem
		meshLinks.Lock()
		delete(meshLinks.busy, p.Agent)
		meshLinks.Unlock()
		return
	}
	out := meshLink{Err: "unreachable", addr: p.Addr}
	if pc, _, err := meshClientFor(p); err == nil {
		best := math.Inf(1)
		for i := 0; i < meshLinkPings; i++ {
			if i > 0 {
				time.Sleep(meshLinkGap)
			}
			ctx, cancel := context.WithTimeout(context.Background(), meshLinkWait)
			r, err := pc.cl.DiscoPing(ctx)
			cancel()
			if err != nil || r == nil || r.Err != "" {
				continue
			}
			road := "derp"
			if r.Endpoint != "" {
				road = "direct"
			}
			ms := r.LatencySeconds * 1000
			// A direct path, once found, is the road from then on: a relayed
			// ping before it says nothing of it, however quick it was.
			if road != out.Road && (road == "direct" || out.Road == "") {
				out.Road, best = road, math.Inf(1)
			}
			if road == out.Road && ms < best {
				best = ms
			}
		}
		pc.release()
		if !math.IsInf(best, 1) {
			// A ping that came back is never said to have taken nothing:
			// 0 is what an unreachable computer reads (two helpers on one
			// machine answer inside a tenth of a millisecond, and inside
			// one tick of a coarse clock).
			out.Ms, out.Err = math.Max(math.Round(best*10)/10, 0.1), ""
		} else {
			out.Road = ""
		}
	}
	out.At = time.Now().Unix()
	<-meshLinks.sem
	meshLinks.Lock()
	meshLinks.m[p.Agent] = out
	delete(meshLinks.busy, p.Agent)
	meshLinks.Unlock()
}
