package main

// put route — the scores' roads (mesh_route.go) for what out sends: its
// streams between the owner's Macs (put.go: the Shelf, History, the screen,
// a lent microphone or camera) and this Mac's requests to its primary
// (host.go: hosted files, the copy of History, the Shelf's list, settings).
// User 2026-12-30: everything that relies on the network takes the road the
// scores say, not out's update alone.
//
// WHAT IS ADDED. One more road for each, beside the ones they had: a mesh
// stream through the computers the scores chose (mesh_stream.go), asking the
// destination for "put" or for "host" in place of a port. The session is the
// mesh's own, TLS between the two ends, each proving its identity; the
// computers in between pass bytes and see no more than a relay does. out's
// bytes inside a put stream are encrypted by out as before.
//
// WHEN IT IS TAKEN. Only where the scores chose a road to that computer
// through others (ten points over the road straight there, three rounds in a
// row: mesh_route.go). So only among computers of the signed network that
// measure, and never on a battery or a phone. With no such road, everything
// goes as it did.
//
// AGAINST THE TAILNET. A put stream took the tailnet first, and the scores
// say nothing of that road: they measure the tunnel. So, each round, for the
// peers that have a chosen road, this Mac's Tailscale pings the peer
// (putPathTailnet), and the tailnet keeps its place where it gets there
// directly, or in no more time than the chosen road takes. Otherwise the
// chosen road is first. Where the tailnet was first and did not carry the
// stream, the chosen road is next, before the tunnel straight there.
//
// WHO IS ANSWERED. "put": a caller that is a put peer here (putPeers, the
// same list the tunnel's door reads), by its agent id as the mesh's session
// proved it. "host": on the primary, a member whose host key counts
// (hostMembersLive). Neither needs a rule, and no rule can give them: they
// are not ports. A helper from before this answers not-allowed, which is
// remembered for an hour, and the roads it knows are used.
//
// A stream on the chosen road ends as a mesh stream does (the entries it
// stands on changed, measuring switched off) and as a put stream does (the
// peer taken off the list).

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"
)

const (
	meshSvcPut  = "put"
	meshSvcHost = "host"
	// The road's name as out is told it.
	putRouteCarried = "carried"
	// How long a tailnet reading counts, and a refusal is remembered.
	putRouteFresh   = 3 * time.Minute
	putRouteRefused = time.Hour
	// Tailnet pings at once in a round, and how long one may take.
	putRoutePingAtOnce = 4
	putRoutePingWait   = 5 * time.Second
)

// How long the chosen road gets to open before the others are tried. A test
// shortens it.
var putRouteWait = 6 * time.Second

// putRouteNote is what a round found of the tailnet's road to a peer, beside
// what the chosen road takes.
type putRouteNote struct {
	at     time.Time
	tnOK   bool
	direct bool
	tnMs   float64
	pathMs float64
}

var putRoute struct {
	sync.Mutex
	notes   map[string]putRouteNote
	refused map[string]time.Time // svc + " " + agent
	busy    bool
}

// putRoutePing is the tailnet's road to a peer, read now. A test puts its
// own in its place.
var putRoutePing = putPathTailnet

// putRouteVia is the road the scores chose to the computer, or nil: straight
// there, by the roads it had.
func putRouteVia(agent string) (meshPeer, []string) {
	d, ok := meshPeerByAgent(agent)
	if !ok || !d.live() || len(d.id) == 0 || !meshReleasePeer(d) {
		return meshPeer{}, nil
	}
	return d, meshRouteAuto(agent)
}

func putRouteRefusedNow(svc, agent string) bool {
	putRoute.Lock()
	defer putRoute.Unlock()
	at, ok := putRoute.refused[svc+" "+agent]
	return ok && time.Since(at) < putRouteRefused
}

func putRouteRefuse(svc, agent string) {
	putRoute.Lock()
	defer putRoute.Unlock()
	if putRoute.refused == nil {
		putRoute.refused = map[string]time.Time{}
	}
	for k, at := range putRoute.refused {
		if time.Since(at) >= putRouteRefused {
			delete(putRoute.refused, k)
		}
	}
	putRoute.refused[svc+" "+agent] = time.Now()
}

// putRouteTailnetFirst: the tailnet keeps its place before the chosen road.
// Read not long ago, it gets there directly or in no more time; not read
// yet, it keeps its place where this Mac knows the peer's door there.
func putRouteTailnetFirst(agent string) bool {
	putRoute.Lock()
	n, ok := putRoute.notes[agent]
	putRoute.Unlock()
	if !ok || time.Since(n.at) > putRouteFresh {
		return putTnFor(agent) != ""
	}
	if !n.tnOK {
		return false
	}
	return n.direct || n.pathMs <= 0 || n.tnMs <= n.pathMs
}

// putRouteRound reads the tailnet's road to each peer that has a chosen
// road, after a round of scores (mesh_probe.go). It does not hold the round
// up: the pings go on beside it, and a round that finds the one before
// still pinging leaves it to that one.
func putRouteRound(links []meshQualityLink) {
	type want struct {
		agent  string
		pathMs float64
	}
	var wants []want
	for _, l := range links {
		via := meshRouteAuto(l.Agent)
		if len(via) == 0 {
			continue
		}
		w := want{agent: l.Agent}
		for _, p := range l.Paths {
			if slices.Equal(p.Via, via) {
				w.pathMs = p.Ms
				break
			}
		}
		wants = append(wants, w)
	}
	putRoute.Lock()
	for agent := range putRoute.notes {
		if !slices.ContainsFunc(wants, func(w want) bool { return w.agent == agent }) {
			delete(putRoute.notes, agent)
		}
	}
	if len(wants) == 0 || putRoute.busy {
		putRoute.Unlock()
		return
	}
	putRoute.busy = true
	putRoute.Unlock()
	go func() {
		defer func() {
			putRoute.Lock()
			putRoute.busy = false
			putRoute.Unlock()
		}()
		sem := make(chan struct{}, putRoutePingAtOnce)
		var wg sync.WaitGroup
		for _, w := range wants {
			wg.Add(1)
			go func(w want) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				ctx, cancel := context.WithTimeout(context.Background(), putRoutePingWait)
				b := putRoutePing(ctx, w.agent)
				cancel()
				n := putRouteNote{at: time.Now(), pathMs: w.pathMs}
				if b != nil && b.OK {
					n.tnOK, n.tnMs = true, b.MS
					// "router": this Mac's router is on the tailnet for it,
					// and the path past the router cannot be seen from here.
					n.direct = b.Via == "direct"
				}
				putRoute.Lock()
				if putRoute.notes == nil {
					putRoute.notes = map[string]putRouteNote{}
				}
				putRoute.notes[w.agent] = n
				putRoute.Unlock()
			}(w)
		}
		wg.Wait()
	}()
}

// putRouteOpen opens ask on d by the chosen road via, within putRouteWait:
// the session, and what lets go of it (once, whoever calls). Without one, a
// code where the destination itself answered no, and "" where the road did
// not get there: the road is then forgotten until the scores choose again.
func putRouteOpen(d meshPeer, via []string, ask meshSvcAsk) (net.Conn, func(), string) {
	if len(via) == 0 || putRouteRefusedNow(ask.Svc, d.Agent) || !meshStreamStart() {
		return nil, nil, ""
	}
	type opened struct {
		o    *meshOpened
		code string
		sent bool
	}
	done := make(chan opened, 1)
	go func() {
		var sent bool
		o, code := meshOpenAskAt(d.Agent, via, ask, &sent)
		done <- opened{o, code, sent}
	}()
	wait := time.NewTimer(putRouteWait)
	defer wait.Stop()
	select {
	case r := <-done:
		if r.o == nil {
			meshStreamEnd()
			switch {
			case !r.sent:
				if meshRouteFell(r.code) {
					meshRouteDrop(d.Agent, via)
				}
				return nil, nil, ""
			case r.code == "not-allowed":
				// A helper from before this road, or one that does not hold
				// this computer for it.
				putRouteRefuse(ask.Svc, d.Agent)
				return nil, nil, ""
			}
			return nil, nil, r.code
		}
		still := func() bool {
			now, ok := meshPeerByAgent(d.Agent)
			return ok && meshReleasePeer(now) && meshMeasuring() && r.o.still()
		}
		untrack := meshTrack(still, []string{d.Agent, via[0]}, r.o.conn)
		var once sync.Once
		end := func() {
			once.Do(func() {
				untrack()
				r.o.conn.Close()
				r.o.release()
				meshStreamEnd()
			})
		}
		if !still() {
			end()
			return nil, nil, ""
		}
		return r.o.conn, end, ""
	case <-wait.C:
		go func() {
			if r := <-done; r.o != nil {
				r.o.conn.Close()
				r.o.release()
			}
			meshStreamEnd()
		}()
		meshRouteDrop(d.Agent, via)
		return nil, nil, ""
	}
}

// ── put's streams ────────────────────────────────────────────────────────

// putOpenCarried is putOpen's try by the chosen road: whether the stream was
// carried there (and is over), or refused by put there (code, said to out).
// Neither: the other roads are tried.
func putOpenCarried(c net.Conn, r *bufio.Reader, p putPeer, d meshPeer, via []string) (carried bool, code string) {
	nc, end, code := putRouteOpen(d, via, meshSvcAsk{Svc: meshSvcPut})
	if nc == nil {
		// What put there said, and the tunnel would hear the same.
		if code == "put-not-running" {
			return false, code
		}
		return false, ""
	}
	defer end()
	putCarry(c, r, nc, bufio.NewReader(nc), p, putRouteCarried)
	return true, ""
}

// putPeerAdmitted is the peer the tunnel's door would let in for put, by its
// agent id.
func putPeerAdmitted(agent string) (putPeer, bool) {
	for _, p := range putPeers() {
		if p.Agent == agent {
			return p, true
		}
	}
	return putPeer{}, false
}

// putAnswerCarried is this Mac as the destination of a put stream that came
// by a mesh stream: the caller is the mesh peer origin, by its identity, and
// must be a put peer here too.
func putAnswerCarried(tc net.Conn, origin, door meshPeer) {
	fail := func(code string) { meshWriteLine(tc, meshSvcAnswer{Error: code}) }
	p, ok := putPeerAdmitted(origin.Agent)
	if !ok {
		fail("not-allowed")
		return
	}
	still := func() bool {
		now, ok := putPeerAdmitted(origin.Agent)
		if !ok || now.node != p.node {
			return false
		}
		o, has := meshPeerByAgent(origin.Agent)
		if !has || !o.live() || o.ID != origin.ID {
			return false
		}
		_, has = meshPeerForNode(door.node)
		return has
	}
	if !putStreamStart() {
		fail("busy")
		return
	}
	defer putStreamEnd()
	header, _ := json.Marshal(map[string]string{"from": p.Agent, "name": p.Name})
	local := putTakeAccept(append(header, '\n'))
	if local == nil {
		fail("put-not-running")
		return
	}
	defer local.Close()
	untrack := liveWith(putTrack(p.Agent, local, tc), p.Agent, liveTunnel, false)
	defer untrack()
	unmesh := meshTrack(still, []string{origin.Agent, door.Agent}, tc, local)
	defer unmesh()
	if !still() {
		fail("not-allowed")
		return
	}
	if meshWriteLine(tc, meshSvcAnswer{OK: true}) != nil {
		return
	}
	tc.SetDeadline(time.Time{})
	putPipe(local, local, tc, tc)
}

// ── the primary's host door ──────────────────────────────────────────────

// meshPeerByAddr is the mesh peer at a tunnel address: the primary, as a
// member knows it (host-at).
func meshPeerByAddr(addr string) (meshPeer, bool) {
	if addr == "" {
		return meshPeer{}, false
	}
	for _, p := range meshPeers() {
		if p.Addr == addr {
			return p, true
		}
	}
	return meshPeer{}, false
}

// hostDialCarried is a connection to the primary's host door by the chosen
// road, or nil where there is none: the tunnel straight there is dialed.
func hostDialCarried(addr string) net.Conn {
	p, ok := meshPeerByAddr(addr)
	if !ok {
		return nil
	}
	d, via := putRouteVia(p.Agent)
	nc, end, _ := putRouteOpen(d, via, meshSvcAsk{Svc: meshSvcHost})
	if nc == nil {
		return nil
	}
	return &releaseConn{Conn: nc, release: end}
}

// hostMemberLive: the member's host key counts on this primary now.
func hostMemberLive(agent string) bool {
	for _, e := range hostMembersLive() {
		if e.Agent == agent {
			return true
		}
	}
	return false
}

// oneConn is a listener that gives one connection and then waits until that
// one is closed: http.Server on a session that is already there.
type oneConn struct {
	c     net.Conn
	given bool
	mu    sync.Mutex
	gone  chan struct{}
	once  sync.Once
}

type oneConnConn struct {
	net.Conn
	l *oneConn
}

func (c *oneConnConn) Close() error {
	err := c.Conn.Close()
	c.l.once.Do(func() { close(c.l.gone) })
	return err
}

func (l *oneConn) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.given {
		l.given = true
		l.mu.Unlock()
		return &oneConnConn{Conn: l.c, l: l}, nil
	}
	l.mu.Unlock()
	<-l.gone
	return nil, net.ErrClosed
}

func (l *oneConn) Close() error   { return nil }
func (l *oneConn) Addr() net.Addr { return l.c.LocalAddr() }

// hostAnswerCarried is the primary as the destination of a member's
// requests that came by a mesh stream: the host door (hostServe) and
// nothing else, for the member the session proved, request after request
// until either end closes.
func (h *directHandler) hostAnswerCarried(tc net.Conn, origin, door meshPeer) {
	fail := func(code string) { meshWriteLine(tc, meshSvcAnswer{Error: code}) }
	if h == nil || !hostMemberLive(origin.Agent) {
		fail("not-allowed")
		return
	}
	still := func() bool {
		if !hostMemberLive(origin.Agent) {
			return false
		}
		o, has := meshPeerByAgent(origin.Agent)
		if !has || !o.live() || o.ID != origin.ID {
			return false
		}
		_, has = meshPeerForNode(door.node)
		return has
	}
	untrack := meshTrack(still, []string{origin.Agent, door.Agent}, tc)
	defer untrack()
	if !still() {
		fail("not-allowed")
		return
	}
	if meshWriteLine(tc, meshSvcAnswer{OK: true}) != nil {
		return
	}
	tc.SetDeadline(time.Time{})
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !still() {
				h.refuse(w, http.StatusForbidden, "not-allowed")
				return
			}
			if !directMethodOK(r) {
				h.refuse(w, http.StatusMethodNotAllowed, "unknown-frame")
				return
			}
			h.hostServe(w, r, origin.Agent)
		}),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       hostKeep + time.Minute,
	}
	srv.Serve(&oneConn{c: tc, gone: make(chan struct{})})
}
