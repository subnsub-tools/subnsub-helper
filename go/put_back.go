package main

// put called back: a stream to a Mac that has no door on the tailnet but
// reaches this Mac's door there (its router is on the tailnet and carries it,
// put_tailnet.go) used to go by tailcat, since nobody can call such a Mac by
// the tailnet. It can call, though. So this Mac asks it, through the tunnel,
// to call this Mac's door, and opens the stream on the session it comes in
// by: the same Noise session as at the door, each side proving its key, and
// the same stream inside it, with the two ends the other way round (user
// 2026-12-29: m2 to mbp went through a relay at 345 ms while mbp, by its
// router, was 82 ms from m2).
//
// THE ASK goes by the tunnel, as a peer's key may: GET /v1/put/back?id=…,
// naming this Mac's door (Put-Tailnet). 200: the peer is calling. 404: it has
// a door of its own, or does not get to this one. A helper that does not
// know the ask refuses it as it refuses everything but the stream (403).
//
// THE CALL comes to the door like any other (putTailnetServe), and asks for
// GET /v1/put/back?id=… with Upgrade: put-back instead of the stream. The id
// is one this Mac made for that peer a moment ago and waits on; any other is
// refused. From there the Mac that called serves the stream (putServeConn)
// and this one asks for it, as it would at the peer's door.
//
// FALLING BACK. The ask has putBackAskWait to be answered and the call
// putBackWait to come in; then the stream goes by tailcat in the time left.
// A peer that said no, or did not come, is not asked again for putBackRest
// (one that does not know the ask: putBackRestOld).

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	putBackPath    = "/v1/put/back"
	putBackUpgrade = "put-back"
	putBackRest    = time.Minute
	putBackRestOld = 10 * time.Minute
	// Calls back under way at once on the Mac that is asked; more are refused.
	putBackCalls = 8
)

// How long the ask has to be answered, and the call to come in, counted
// from the ask; a test shortens them.
var (
	putBackAskWait = 4 * time.Second
	putBackWait    = 6 * time.Second
)

// putBackConn is a session handed from the door to the open that waited:
// done lets go of the door's tracking of it, which the open does once its
// own holds the session, so that the peer's removal finds it all along.
type putBackConn struct {
	c    net.Conn
	r    *bufio.Reader
	done func()
}

var putBack struct {
	sync.Mutex
	wait map[string]chan putBackConn // agent id + " " + id → who waits
	rest map[string]time.Time        // agent id → not asked before this
}

var putBackBusy atomic.Int32

// errPutBackNone: the peer was not asked, said no, or did not come.
var errPutBackNone = errors.New("the peer did not call back")

func putBackIDOK(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func putBackRestFor(agent string, d time.Duration) {
	putBack.Lock()
	defer putBack.Unlock()
	if putBack.rest == nil {
		putBack.rest = map[string]time.Time{}
	}
	putBack.rest[agent] = time.Now().Add(d)
}

// putBackAsk asks the peer through the tunnel to call this Mac's door, by a
// deadline: the status of its answer, or 0 when none came. A test puts its
// own in its place.
var putBackAsk = func(pc *putClient, self, id string, by time.Time) int {
	ctx, cancel := context.WithDeadline(context.Background(), by)
	nc, err := pc.cl.DialTCPPort(ctx, directPort)
	cancel()
	if err != nil {
		return 0
	}
	defer nc.Close()
	nc.SetDeadline(by)
	ask := "GET " + putBackPath + "?id=" + id + " HTTP/1.1\r\nHost: tailcat\r\nConnection: close\r\n" + putTnHeader + ": " + self + "\r\n\r\n"
	if _, err := io.WriteString(nc, ask); err != nil {
		return 0
	}
	status, _, _, _, err := putReadHeadAs(bufio.NewReader(nc), "")
	if err != nil {
		return 0
	}
	return status
}

// putBackOpen opens the stream to a peer by having it call this Mac's door:
// the connection and its reader once the peer's put has taken the stream; a
// refusal's code when its put said no, or "unreachable" when its answer began
// and broke off (as putConnectTailnetAt); errPutBackNone when no call came,
// and tailcat is to carry the stream. end forgets the tracking of a
// connection that is returned, and is the caller's to call when the stream
// is over.
func putBackOpen(pc *putClient, p putPeer, deadline time.Time) (nc net.Conn, nr *bufio.Reader, code string, end func(), err error) {
	none := func() (net.Conn, *bufio.Reader, string, func(), error) {
		return nil, nil, "", nil, errPutBackNone
	}
	self := putTnSelf()
	if tailnetOff() || self == "" || p.node.IsZero() || p.tnOnly {
		return none()
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return none()
	}
	id := hex.EncodeToString(raw[:])
	k := p.Agent + " " + id
	ch := make(chan putBackConn, 1)
	putBack.Lock()
	if time.Now().Before(putBack.rest[p.Agent]) {
		putBack.Unlock()
		return none()
	}
	if putBack.wait == nil {
		putBack.wait = map[string]chan putBackConn{}
	}
	putBack.wait[k] = ch
	putBack.Unlock()

	start := time.Now()
	askBy, by := start.Add(putBackAskWait), start.Add(putBackWait)
	if deadline.Before(askBy) {
		askBy = deadline
	}
	if deadline.Before(by) {
		by = deadline
	}
	asked := make(chan int, 1)
	go func() { asked <- putBackAsk(pc, self, id, askBy) }()
	t := time.NewTimer(time.Until(by))
	defer t.Stop()
	var got putBackConn
	came := false
	rest := putBackRest
wait:
	for {
		select {
		case got = <-ch:
			came = true
			break wait
		case st := <-asked:
			asked = nil
			if st == http.StatusOK {
				continue
			}
			if st == http.StatusForbidden {
				rest = putBackRestOld
			}
			break wait
		case <-t.C:
			break wait
		}
	}
	if !came {
		putBack.Lock()
		_, waiting := putBack.wait[k]
		delete(putBack.wait, k)
		putBack.Unlock()
		if waiting {
			putBackRestFor(p.Agent, rest)
			return none()
		}
		// The door took the entry: the call is in its hands and comes.
		got = <-ch
	}
	if got.c == nil {
		return none()
	}
	// The stream's answer has putTnWait to begin, as at the peer's door, so
	// that tailcat has the rest.
	askBy = time.Now().Add(putTnWait)
	if deadline.Before(askBy) {
		askBy = deadline
	}
	got.c.SetDeadline(askBy)
	nc, nr, code, err = putTnAsk(got.c, got.r)
	if err != nil || code != "" {
		got.done()
		if err != nil {
			putBackRestFor(p.Agent, putBackRest)
			return none()
		}
		return nil, nil, code, nil, nil
	}
	// This side's own tracking takes the session before the door's lets go
	// of it; and the peer's entry is read again once it is held, for one
	// removed or rekeyed meanwhile.
	end = putTrack(p.Agent, nc)
	got.done()
	if cur, ok := putPeerByAgent(p.Agent); !ok || cur.node != p.node {
		end()
		nc.Close()
		return nil, nil, "unknown-peer", nil, nil
	}
	nc.SetDeadline(deadline)
	return nc, nr, "", end, nil
}

// putBackServe answers the ask on the tunnel: whether this Mac calls the
// peer's door, which it does apart from the answer.
func (h *directHandler) putBackServe(w http.ResponseWriter, r *http.Request, p putPeer) {
	id := r.URL.Query().Get("id")
	if r.Method != http.MethodGet || !putBackIDOK(id) {
		h.refuse(w, http.StatusBadRequest, "bad-request")
		return
	}
	// A Mac with a door of its own is called there; one with the tailnet off
	// calls nobody by it.
	if tailnetOff() || putTnSelf() != "" || p.node.IsZero() || p.tnOnly {
		h.refuse(w, http.StatusNotFound, "no-road")
		return
	}
	// A seat first: finding out whether the door is got to costs a
	// connection too.
	if putBackBusy.Add(1) > putBackCalls {
		putBackBusy.Add(-1)
		h.refuse(w, http.StatusServiceUnavailable, "busy")
		return
	}
	putTnLearn(p.Agent, r.Header.Get(putTnHeader))
	addr := putTnFor(p.Agent)
	if addr == "" {
		putBackBusy.Add(-1)
		h.refuse(w, http.StatusNotFound, "no-road")
		return
	}
	go func() {
		defer putBackBusy.Add(-1)
		putBackCall(p, agentID(), addr, id)
	}()
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusOK)
}

// putBackCall calls the peer's door for the stream the peer asked this Mac
// to come for, and serves that stream on the session. self is this Mac's
// agent id.
func putBackCall(p putPeer, self, addr, id string) {
	deadline := time.Now().Add(putTnHandshakeWait)
	sc, err := putTnDial(p, self, addr, deadline)
	if err != nil {
		putTnFailed(p.Agent)
		return
	}
	if _, err := io.WriteString(sc, "GET "+putBackPath+"?id="+id+" HTTP/1.1\r\nHost: tailnet\r\nUpgrade: "+putBackUpgrade+"\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		sc.Close()
		return
	}
	br := bufio.NewReader(sc)
	status, upgraded, _, _, err := putReadHeadAs(br, putBackUpgrade)
	if err != nil || status != http.StatusSwitchingProtocols || !upgraded {
		sc.Close()
		return
	}
	// From here the peer's removal ends this connection (putCut); and its
	// entry is read again, for one removed or rekeyed while it shook hands.
	untrack := liveWith(putTrack(p.Agent, sc), p.Agent, liveTailnet, false)
	if cur, ok := putPeerByAgent(p.Agent); !ok || cur.node != p.node {
		untrack()
		sc.Close()
		return
	}
	putServeConn(bufConn{sc, br}, p, untrack)
}

// putBackAsks: the request on a session at the door is a call back, not the
// stream.
func putBackAsks(method, path, upgrade string) bool {
	return method == http.MethodGet && strings.EqualFold(upgrade, putBackUpgrade) &&
		(path == putBackPath || strings.HasPrefix(path, putBackPath+"?"))
}

// putBackArrived hands a session that came to the door as a call back to
// the open that waits for it, or refuses it when none does. done lets go of
// the door's tracking of the session.
func putBackArrived(conn net.Conn, br *bufio.Reader, p putPeer, path string, done func(), refuse func(int, string)) {
	id := ""
	if u, err := url.ParseRequestURI(path); err == nil {
		id = u.Query().Get("id")
	}
	k := p.Agent + " " + id
	putBack.Lock()
	ch := putBack.wait[k]
	delete(putBack.wait, k)
	putBack.Unlock()
	if ch == nil || !putBackIDOK(id) {
		refuse(http.StatusNotFound, "not-waited-for")
		return
	}
	// Whoever waited is told, whatever becomes of the session: it took the
	// entry's being gone to mean that the call is coming.
	if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: "+putBackUpgrade+"\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		done()
		conn.Close()
		ch <- putBackConn{}
		return
	}
	ch <- putBackConn{conn, br, done}
}
