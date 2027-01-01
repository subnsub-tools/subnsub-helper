package main

// put over the tailnet: when two of the owner's Macs are on the same Tailscale
// network, out's streams between them go through it first — the operating
// system's Tailscale carries them, directly where it can — and through tailcat
// when that does not answer (user 2026-11-22: the tailnet first, tailcat when it
// does not get through).
//
// THE DOOR. The tailnet road (tailnet.go) takes POST /tn/put with Upgrade:
// put-tn and Put-From naming the caller's agent id. Nothing there rests on the
// network: the connection becomes a Noise IK session (controlbase, as
// Tailscale's own control protocol has it) in which each side proves the key
// the tunnel knows it by. The caller's static key is the one it dials this Mac
// from (its put-peers entry here); this Mac's is the one it dials the caller
// from (putKeyFor), which the caller's own list holds for it. A caller whose
// key is not its entry's is let go before anything reaches out. Inside the
// session the stream is put's as on the tunnel: GET /v1/put/stream with
// Upgrade: put, answered as putServe answers it (putServeConn).
//
// WHERE THE OTHER MAC LISTENS. put-peers holds tunnel addresses only. Each
// helper names its tailnet road in the put upgrade, both ways (Put-Tailnet:
// ip:port), and the other keeps it in memory for that peer. The tunnel is
// authenticated, and an address that is not the peer's gets nowhere anyway:
// the session there would not prove the peer's key. So the first stream
// after a helper starts goes by tailcat, and the next ones try the tailnet.
//
// A MAC BEHIND A ROUTER ON THE TAILNET. A Mac with no Tailscale of its own can
// still be where a tailnet address is reached: its router is on the tailnet
// and carries the LAN there (user 2026-11-22: why tailcat and not the tailnet —
// this Mac goes to m2 through the router, and the router goes there directly).
// Such a Mac has no door of its own, so the others never call it by the
// tailnet, but it calls theirs: the door asks nothing of where a caller comes
// from, only its key. So that a Mac with no such router does not lose
// putTnWait on every stream, the peer's door is tried apart from any stream
// (putTnProbe: a TCP connection to it, when the address is learned and every
// putTnReachEvery after, putTnWatchDoors), and streams go there only while it
// last answered. What was found out more than putTnReachFresh ago (this Mac
// slept, or the address is new) is not believed: the stream knocks at the
// door itself first, for at most putTnQuickWait. Until 2026-11-26 an old "no"
// was believed until the next stream found out again, and that stream went by
// tailcat meanwhile (user 2026-11-26: a screen went through DERP while the
// tailnet, through the router, answered in about 60 ms).
//
// FALLING BACK. The tailnet gets putTnWait to have the stream's answer begun;
// then the stream goes by tailcat in the time left, as it always did. A peer
// whose tailnet did not answer is not tried there again for putTnRest.

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/control/controlbase"
	"tailscale.com/types/key"

	"subnsubmonitor/transport"
)

const (
	putTnPath    = "/tn/put"
	putTnUpgrade = "put-tn"
	// The header each side names its tailnet road in, and the one the caller
	// names itself in at the door.
	putTnHeader     = "Put-Tailnet"
	putTnFromHeader = "Put-From"
	// The Noise session's protocol version: this one.
	putTnVersion = 1
	// How long the tailnet has to have the stream's answer begun, and how long
	// a peer whose tailnet did not answer is left to tailcat.
	putTnRest = time.Minute
	// Handshakes at the door at once; more are refused.
	putTnHandshakes = 8
	// The door's handshake and the stream's request, at most this long.
	putTnHandshakeWait = 5 * time.Second
	// From a Mac that is not on a tailnet itself: how long a peer's door has
	// to take a connection, how often it is tried apart from any stream, how
	// long what it did is believed by a stream, and how long a stream waits
	// at a door knocked at again because what was known is older than that.
	putTnProbeWait  = 3 * time.Second
	putTnReachEvery = 30 * time.Second
	putTnReachFresh = 2 * putTnReachEvery
	putTnQuickWait  = time.Second
	// How long a door that took a connection counts as one this Mac gets to
	// while tries at it fail: a try lost on a bad line says nothing of the
	// network's rules, and a peer taken off for it has its streams ended.
	putTnReachHold = 2 * putTnReachFresh
	// How often bytes come in on a session by the door are kept as seen.
	putTnLiveEvery = 15 * time.Second
)

// putTnWait is the tailnet's time to answer before tailcat is tried; a test
// shortens it.
var putTnWait = 2 * time.Second

var putTn struct {
	sync.Mutex
	addr map[string]string    // agent id → its tailnet road, as it said it
	rest map[string]time.Time // agent id → not tried on the tailnet before this
	// agent id → whether its door took a connection from this Mac, which is
	// not on a tailnet itself, and when that was last tried.
	reach map[string]putTnReach
}

var putTnBusy atomic.Int32

// putTnSelf is this Mac's tailnet road as the other helper is told it, or ""
// where it has none.
func putTnSelf() string {
	if tailnetOff() {
		return ""
	}
	r := tailnetRoadNow()
	if r == nil || r.IP == "" || r.Port <= 0 {
		return ""
	}
	return net.JoinHostPort(r.IP, strconv.Itoa(r.Port))
}

// putTnValid is v, an address on a tailnet (Tailscale's 100.64.0.0/10, the
// road's IPv4) and a port, or "" when it is not one.
func putTnValid(v string) string {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(v))
	if err != nil || ap.Port() == 0 || !ap.Addr().Is4() {
		return ""
	}
	if !netip.MustParsePrefix("100.64.0.0/10").Contains(ap.Addr()) {
		return ""
	}
	return ap.String()
}

type putTnReach struct {
	addr   string
	ok     bool
	at     time.Time
	trying bool
	// When the door last took a connection, or bytes last came in from it.
	okAt time.Time
}

// putTnLearn keeps what a peer said of its tailnet road; a word that is not
// an address keeps what was known.
func putTnLearn(agent, v string) {
	a := putTnValid(v)
	if agent == "" || a == "" {
		return
	}
	putTn.Lock()
	if putTn.addr == nil {
		putTn.addr = map[string]string{}
	}
	if putTn.addr[agent] != a {
		// A new address is tried at once.
		delete(putTn.rest, agent)
	}
	putTn.addr[agent] = a
	putTn.Unlock()
	if !tailnetOff() && putTnSelf() == "" {
		// Whether this Mac gets there at all is found out before a stream asks,
		// and found out again while the helper runs.
		putTn.Lock()
		putTnReachableLocked(agent)
		putTn.Unlock()
		putTnWatchDoors()
	}
}

var putTnWatching sync.Once

// putTnWatchDoors has the doors of the peers this Mac knows a tailnet road
// of tried every putTnReachEvery or so while this Mac is not on a tailnet
// itself, so that a stream finds what was found out a moment ago.
func putTnWatchDoors() {
	putTnWatching.Do(func() {
		go func() {
			tick := time.NewTicker(putTnReachEvery / 2)
			defer tick.Stop()
			for range tick.C {
				if tailnetOff() || putTnSelf() != "" {
					continue
				}
				putTn.Lock()
				for agent := range putTn.addr {
					putTnReachableLocked(agent)
				}
				putTn.Unlock()
			}
		}()
	})
}

// putTnFor is where the peer listens on the tailnet, when this Mac knows
// where, the peer has not just failed there, and this Mac is on a tailnet or
// gets to that door without being on one: as last seen, when that was within
// putTnReachFresh, or else as a knock now finds.
func putTnFor(agent string) string {
	if tailnetOff() {
		return ""
	}
	self := putTnSelf()
	putTn.Lock()
	addr := putTn.addr[agent]
	if addr == "" || time.Now().Before(putTn.rest[agent]) {
		putTn.Unlock()
		return ""
	}
	if self != "" {
		putTn.Unlock()
		return addr
	}
	r := putTn.reach[agent]
	putTn.Unlock()
	// The door found open and the door dialed are the same one: what was
	// found out counts only for the address it was found out at.
	if r.addr == addr && !r.at.IsZero() && time.Since(r.at) < putTnReachFresh {
		if r.ok {
			return addr
		}
		return ""
	}
	if putTnKnockNow(agent, addr) {
		return addr
	}
	return ""
}

// putTnKnockNow knocks at the peer's door for a stream, for at most
// putTnQuickWait, and keeps what it found while that is still the peer's
// address.
func putTnKnockNow(agent, addr string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), putTnQuickWait)
	defer cancel()
	_, err := putTnKnock(ctx, addr)
	putTn.Lock()
	defer putTn.Unlock()
	if putTn.addr[agent] != addr {
		return false
	}
	r := putTn.reach[agent]
	if r.addr != addr {
		r = putTnReach{addr: addr}
	}
	r.ok, r.at = err == nil, time.Now()
	if r.ok {
		r.okAt = r.at
	}
	if putTn.reach == nil {
		putTn.reach = map[string]putTnReach{}
	}
	putTn.reach[agent] = r
	return r.ok
}

// putTnReachable is putTnReachableLocked for a caller that does not hold
// putTn.
func putTnReachable(agent string) bool {
	putTn.Lock()
	defer putTn.Unlock()
	return putTnReachableLocked(agent)
}

// putTnReachableLocked says whether the peer's door last took a connection
// from this Mac, and has it tried again, apart from the caller, when that is
// not known of the address the peer now has or was found out putTnReachEvery
// ago. The caller holds putTn.
func putTnReachableLocked(agent string) bool {
	addr := putTn.addr[agent]
	if addr == "" {
		return false
	}
	r := putTn.reach[agent]
	if r.addr != addr {
		r = putTnReach{addr: addr}
	}
	if !r.trying && time.Since(r.at) >= putTnReachEvery {
		r.trying = true
		go putTnProbe(agent, addr)
	}
	if putTn.reach == nil {
		putTn.reach = map[string]putTnReach{}
	}
	putTn.reach[agent] = r
	return r.ok
}

// putTnProbe tries the peer's door once and keeps what it did.
func putTnProbe(agent, addr string) {
	_, err := putTnKnock(context.Background(), addr)
	putTn.Lock()
	defer putTn.Unlock()
	if putTn.reach == nil || putTn.reach[agent].addr != addr {
		return
	}
	r := putTnReach{addr: addr, ok: err == nil, at: time.Now(), okAt: putTn.reach[agent].okAt}
	if r.ok {
		r.okAt = r.at
	}
	putTn.reach[agent] = r
}

// putTnKnock is a TCP connection to a door, made and let go: how long it
// took, which is the way there and back once.
func putTnKnock(ctx context.Context, addr string) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, putTnProbeWait)
	defer cancel()
	start := time.Now()
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return 0, err
	}
	took := time.Since(start)
	c.Close()
	return took, nil
}

func putTnFailed(agent string) {
	putTn.Lock()
	defer putTn.Unlock()
	if putTn.rest == nil {
		putTn.rest = map[string]time.Time{}
	}
	putTn.rest[agent] = time.Now().Add(putTnRest)
	// Not on a tailnet itself, this Mac does not go back there until the door
	// is seen to take a connection again.
	if r, ok := putTn.reach[agent]; ok {
		r.ok, r.at = false, time.Now()
		putTn.reach[agent] = r
	}
}

// putMachineKeys are the put keys as the Noise session takes them: the same
// Curve25519 keys, under controlbase's types.
func putMachinePrivate(k key.NodePrivate) (key.MachinePrivate, error) {
	raw := k.Raw32()
	var m key.MachinePrivate
	err := m.UnmarshalText([]byte("privkey:" + hex.EncodeToString(raw[:])))
	return m, err
}

func putMachinePublic(k key.NodePublic) key.MachinePublic {
	raw := k.Raw32()
	var m key.MachinePublic
	if m.UnmarshalText([]byte("mkey:"+hex.EncodeToString(raw[:]))) != nil {
		return key.MachinePublic{}
	}
	return m
}

// bufConn is a connection read through the reader that read its first bytes.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// errPutTnSkip: no tailnet stream was tried (no road, or none known).
var errPutTnSkip = errors.New("no tailnet road to the peer")

// putTnDial opens a Noise session with the peer at its tailnet door, by
// deadline, which stays set on the session (controlbase clears its own).
// self is this Mac's agent id.
func putTnDial(p putPeer, self, addr string, deadline time.Time) (net.Conn, error) {
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	priv, err := putKeyFor(p.Agent)
	if err != nil {
		return nil, err
	}
	mp, err := putMachinePrivate(priv)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return nil, err
	}
	raw.SetDeadline(deadline)
	head := "POST " + putTnPath + " HTTP/1.1\r\nHost: tailnet\r\nUpgrade: " + putTnUpgrade + "\r\nConnection: Upgrade\r\n" +
		putTnFromHeader + ": " + self + "\r\nContent-Length: 0\r\n\r\n"
	if _, err := io.WriteString(raw, head); err != nil {
		raw.Close()
		return nil, err
	}
	br := bufio.NewReader(raw)
	status, upgraded, _, _, err := putReadHeadAs(br, putTnUpgrade)
	if err != nil || status != http.StatusSwitchingProtocols || !upgraded {
		raw.Close()
		if err == nil {
			err = fmt.Errorf("tailnet door answered %d", status)
		}
		return nil, err
	}
	sc, err := controlbase.Client(ctx, bufConn{raw, br}, mp, putMachinePublic(p.node), putTnVersion)
	if err != nil {
		raw.Close()
		return nil, err
	}
	sc.SetDeadline(deadline)
	return sc, nil
}

// putConnectTailnet opens the stream to the peer through the tailnet, as
// putConnect does through tailcat: the connection and its reader once the
// other side has taken it; a refusal's code when the peer's put said no, or
// "unreachable" when its answer began and broke off (the stream may have
// reached put there: not tried again by tailcat); an error when the tailnet
// did not carry it (tailcat is tried then). self is this Mac's agent id.
func putConnectTailnet(p putPeer, self string, deadline time.Time) (net.Conn, *bufio.Reader, string, error) {
	addr := putTnFor(p.Agent)
	if addr == "" {
		return nil, nil, "", errPutTnSkip
	}
	tnDeadline := time.Now().Add(putTnWait)
	if deadline.Before(tnDeadline) {
		tnDeadline = deadline
	}
	return putConnectTailnetAt(p, self, addr, tnDeadline)
}

// putConnectTailnetAt is putConnectTailnet at a door already known, by a
// deadline that is the caller's to choose: the whole open's for a peer
// that has no other road (put.go, putOpen).
func putConnectTailnetAt(p putPeer, self, addr string, tnDeadline time.Time) (net.Conn, *bufio.Reader, string, error) {
	if addr == "" || p.node.IsZero() {
		return nil, nil, "", errPutTnSkip
	}
	sc, err := putTnDial(p, self, addr, tnDeadline)
	if err != nil {
		return nil, nil, "", err
	}
	return putTnAsk(&putTnLive{Conn: sc, agent: p.Agent, addr: addr}, nil)
}

// putTnAsk asks for the stream on a session with the peer, whichever side
// called (put_back.go), and answers as putConnectTailnet does. nr is the
// reader that has read from the session so far, or nil.
func putTnAsk(sc net.Conn, nr *bufio.Reader) (net.Conn, *bufio.Reader, string, error) {
	if _, err := io.WriteString(sc, "GET "+putStreamPath+" HTTP/1.1\r\nHost: tailnet\r\nUpgrade: put\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		sc.Close()
		return nil, nil, "", err
	}
	if nr == nil {
		nr = bufio.NewReader(sc)
	}
	if _, err := nr.Peek(1); err != nil {
		sc.Close()
		return nil, nil, "", err
	}
	// An answer has begun: whatever happens now, it is the answer.
	status, upgraded, code, _, err := putReadHeadAs(nr, "put")
	if err != nil {
		sc.Close()
		return nil, nil, "unreachable", nil
	}
	if status != http.StatusSwitchingProtocols || !upgraded {
		sc.Close()
		if code == "" {
			code = "refused"
		}
		// The peer's put answered: tailcat would hear the same.
		return nil, nil, code, nil
	}
	return sc, nr, "", nil
}

// putTailnetServe is the door on the tailnet road: a listed peer that proves
// its key gets the stream to put here, as through the tunnel.
func putTailnetServe(w http.ResponseWriter, r *http.Request) {
	if tailnetOff() || !strings.EqualFold(r.Header.Get("Upgrade"), putTnUpgrade) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	agent := r.Header.Get(putTnFromHeader)
	p, ok := putPeerByAgent(agent)
	if !ok || p.node.IsZero() {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	// A seat at the door, held through the handshake and the stream's request.
	if putTnBusy.Add(1) > putTnHandshakes {
		putTnBusy.Add(-1)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer putTnBusy.Add(-1)
	priv, err := putKeyFor(p.Agent)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	mp, err := putMachinePrivate(priv)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	conn.SetDeadline(time.Now().Add(putTnHandshakeWait))
	if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: "+putTnUpgrade+"\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		conn.Close()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), putTnHandshakeWait)
	defer cancel()
	sc, err := controlbase.Server(ctx, bufConn{conn, brw.Reader}, mp, nil)
	if err != nil {
		conn.Close()
		return
	}
	// The caller is who it said only if its key is that peer's.
	if sc.Peer() != putMachinePublic(p.node) {
		sc.Close()
		return
	}
	// Come from the peer's own address on the base network (or, from a peer
	// behind a router, from any address of the network's), it came by that
	// network, which therefore lets it through. A peer by that network alone
	// is taken from nowhere else: another way to this port (a neighbour on
	// the same wire, a forwarder) asks none of the network's rules.
	fromBase := putTnFromDoor(r.RemoteAddr, p.tnAddr)
	if p.tnOnly && !fromBase {
		sc.Close()
		return
	}
	if fromBase {
		putTnCameIn(p.Agent)
	}
	// From here the peer's removal ends this connection (putCut); and its entry
	// is read again, for one removed or rekeyed while it shook hands.
	var conn2 net.Conn = sc
	if fromBase {
		conn2 = &putTnLive{Conn: sc, agent: p.Agent, in: true}
	}
	untrack := liveWith(putTrack(p.Agent, conn2), p.Agent, liveTailnet, false)
	if cur, ok := putPeerByAgent(p.Agent); !ok || cur.node != p.node {
		untrack()
		sc.Close()
		return
	}
	putServeConn(conn2, p, untrack)
}

// ── proof that the base network lets a peer through ─────────────────────
//
// A stream between two Macs on one base network goes by the door, so the
// network's rules are asked by its going. What a Mac asks of its primary
// (a link for a Shelf item, History, the lists) goes by the tunnel, which
// asks none: so for a pair the policy's rules do not allow, each side
// first wants to have seen the network let the Mac through to the
// primary's door, not long ago. Every Mac knocks at the door of every peer
// on a base network with it, each time the network is read (net.go,
// netRefresh: every minute): a session in which both prove their keys,
// let go at once. The side that knocked keeps when it got through, the
// door when a peer came in from its own address there. A rule of the
// network's taken away is in force here once the last proof is
// putTnProofFresh old.

const putTnProofFresh = 3 * time.Minute

var putTnProof struct {
	sync.Mutex
	in, out map[string]time.Time
	trying  map[string]bool
}

// putTnFromDoor: the connection came from the address the peer's door is
// at, which on a tailnet is the peer's own and nobody else's to send from.
// A peer with no door (it is on the tailnet by its router) comes from the
// router's address there: any address of a tailnet's, which nothing off
// the tailnet can hold a connection from, since the answers go there.
func putTnFromDoor(remote, door string) bool {
	from, err := netip.ParseAddrPort(remote)
	if err != nil {
		return false
	}
	if door == "" {
		return tailnetCGNAT.Contains(from.Addr().Unmap())
	}
	at, err := netip.ParseAddrPort(door)
	if err != nil {
		return false
	}
	return from.Addr().Unmap() == at.Addr().Unmap()
}

func putTnCameIn(agent string) { putTnProofNote(agent, true) }

func putTnWentOut(agent string) { putTnProofNote(agent, false) }

// putTnProofNote keeps a proof, and has the tunnel admit the peer at once
// where this is the first after none (put.go, putPeers).
func putTnProofNote(agent string, in bool) {
	putTnProof.Lock()
	had := putTnProofHasLocked(agent)
	if putTnProof.in == nil {
		putTnProof.in, putTnProof.out = map[string]time.Time{}, map[string]time.Time{}
	}
	if in {
		putTnProof.in[agent] = time.Now()
	} else {
		putTnProof.out[agent] = time.Now()
	}
	putTnProof.Unlock()
	if had {
		return
	}
	for _, p := range putStoredPeers() {
		if p.Agent == agent && !p.node.IsZero() {
			if _, based := putBaseOf(agent); based {
				admitNow(p.node)
			}
		}
	}
}

// putTnProofHas: a proof either way, not long ago. Whether the peer is on
// a base network with this Mac at all is the caller's to know.
func putTnProofHas(agent string) bool {
	putTnProof.Lock()
	defer putTnProof.Unlock()
	return putTnProofHasLocked(agent)
}

func putTnProofHasLocked(agent string) bool {
	if at, ok := putTnProof.in[agent]; ok && time.Since(at) < putTnProofFresh {
		return true
	}
	at, ok := putTnProof.out[agent]
	return ok && time.Since(at) < putTnProofFresh
}

// putTnProven: the peer is on a base network with this Mac, and that
// network was seen to let the pair through not long ago, one way or the
// other: the peer came in by it, or this Mac got through to its door.
func putTnProven(agent string) bool {
	if _, ok := putBaseOf(agent); !ok {
		return false
	}
	return putTnProofHas(agent)
}

// putTnReachNow are the peers whose doors this Mac, on no tailnet itself,
// got to not long ago: by its router, which is on their tailnet. What its
// card says of it (net.go, Reach). A door stays one of them for
// putTnReachHold after it last took a connection or sent bytes.
func putTnReachNow() []string {
	if tailnetOff() || putTnSelf() != "" {
		return nil
	}
	putTn.Lock()
	defer putTn.Unlock()
	var out []string
	for a, r := range putTn.reach {
		if r.addr == putTn.addr[a] && !r.okAt.IsZero() && time.Since(r.okAt) < putTnReachHold {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

// putTnProvenIn: the peer is on a base network with this Mac and came in
// by it not long ago. putTnProvenOut: this Mac got through to the peer's
// door there not long ago.
func putTnProvenIn(agent string) bool {
	if _, ok := putBaseOf(agent); !ok {
		return false
	}
	putTnProof.Lock()
	defer putTnProof.Unlock()
	at, ok := putTnProof.in[agent]
	return ok && time.Since(at) < putTnProofFresh
}

func putTnProvenOut(agent string) bool {
	if _, ok := putBaseOf(agent); !ok {
		return false
	}
	putTnProof.Lock()
	defer putTnProof.Unlock()
	at, ok := putTnProof.out[agent]
	return ok && time.Since(at) < putTnProofFresh
}

// putTnLive is a keyed session with the peer by the door. Bytes that come
// in on it came by the base network, which therefore lets the pair through
// now: they are kept as a knock that got through is, so that a stream that
// is carrying something is not ended because knocks beside it were lost.
// A session nothing comes in on proves nothing.
type putTnLive struct {
	net.Conn
	agent string
	// The peer called, from its own address there; else the door dialed.
	in   bool
	addr string
	last atomic.Int64
}

func (c *putTnLive) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		now := time.Now().UnixNano()
		if was := c.last.Load(); now-was >= int64(putTnLiveEvery) && c.last.CompareAndSwap(was, now) {
			putTnSeen(c.agent, c.in, c.addr)
		}
	}
	return n, err
}

// putTnSeen keeps that bytes came in from the peer by the door: a proof,
// and for a Mac that is on the network by its router, a door it gets to.
func putTnSeen(agent string, in bool, addr string) {
	putTnProofNote(agent, in)
	if in || addr == "" {
		return
	}
	putTn.Lock()
	if r, ok := putTn.reach[agent]; ok && r.addr == addr {
		r.okAt = time.Now()
		putTn.reach[agent] = r
	}
	putTn.Unlock()
}

// putTnProve knocks at the peer's door once, with keys, and keeps that it
// got through; one knock for a peer at a time.
func putTnProve(p putPeer, door string) {
	if tailnetOff() || door == "" || p.node.IsZero() {
		return
	}
	putTnProof.Lock()
	if putTnProof.trying[p.Agent] {
		putTnProof.Unlock()
		return
	}
	if putTnProof.trying == nil {
		putTnProof.trying = map[string]bool{}
	}
	putTnProof.trying[p.Agent] = true
	putTnProof.Unlock()
	defer func() {
		putTnProof.Lock()
		delete(putTnProof.trying, p.Agent)
		putTnProof.Unlock()
	}()
	sc, err := putTnDial(p, agentID(), door, time.Now().Add(putTnHandshakeWait))
	if err != nil {
		return
	}
	sc.Close()
	putTnWentOut(p.Agent)
}

// putReadAsk reads the stream's request on the session — at most putHeadMax
// bytes of it, and nothing past it — for its method, path and upgrade.
func putReadAsk(r *bufio.Reader) (method, path, upgrade string, err error) {
	total := 0
	line := func() (string, error) {
		var b []byte
		for {
			c, err := r.ReadByte()
			if err != nil {
				return "", err
			}
			total++
			if total > putHeadMax {
				return "", errors.New("request head too long")
			}
			if c == '\n' {
				return strings.TrimRight(string(b), "\r"), nil
			}
			b = append(b, c)
		}
	}
	first, err := line()
	if err != nil {
		return "", "", "", err
	}
	parts := strings.Split(first, " ")
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/1.") {
		return "", "", "", errors.New("not an HTTP request")
	}
	for {
		l, err := line()
		if err != nil {
			return "", "", "", err
		}
		if l == "" {
			break
		}
		if i := strings.IndexByte(l, ':'); i > 0 && strings.EqualFold(strings.TrimSpace(l[:i]), "Upgrade") {
			upgrade = strings.TrimSpace(l[i+1:])
		}
	}
	return parts[0], parts[1], upgrade, nil
}

// putServeConn is putServe on a connection of its own (the tailnet's Noise
// session): the request for the stream, then the stream to put here. done
// lets go of the connection's tracking so far, once the stream's own holds it
// or it is over.
func putServeConn(conn net.Conn, p putPeer, done func()) {
	conn.SetDeadline(time.Now().Add(putTnHandshakeWait))
	br := bufio.NewReader(conn)
	method, path, upgrade, err := putReadAsk(br)
	refuse := func(status int, code string) {
		defer done()
		var body []byte
		if f, err := transport.New(transport.TypeError, agentID(), "", transport.Error{Code: code}); err == nil {
			body, _ = transport.Encode(f)
		}
		fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", status, http.StatusText(status), len(body))
		conn.Write(body)
		conn.Close()
	}
	if err != nil {
		done()
		conn.Close()
		return
	}
	if putBackAsks(method, path, upgrade) {
		// The peer calls because this Mac asked it to (put_back.go).
		putBackArrived(conn, br, p, path, done, refuse)
		return
	}
	if path != putStreamPath || method != http.MethodGet || !strings.EqualFold(upgrade, "put") {
		refuse(http.StatusForbidden, "not-allowed")
		return
	}
	if !putStreamStart() {
		refuse(http.StatusServiceUnavailable, "busy")
		return
	}
	header, _ := json.Marshal(map[string]string{"from": p.Agent, "name": p.Name})
	local := putTakeAccept(append(header, '\n'))
	if local == nil {
		putStreamEnd()
		refuse(http.StatusServiceUnavailable, "put-not-running")
		return
	}
	conn.SetDeadline(time.Time{})
	untrack := liveWith(putTrack(p.Agent, local, conn), p.Agent, liveTailnet, false)
	done()
	if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: put\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		untrack()
		putStreamEnd()
		conn.Close()
		local.Close()
		return
	}
	go func() {
		defer putStreamEnd()
		defer untrack()
		// What the peer sent after its request, read with it, goes first.
		putPipe(local, local, conn, br)
	}()
}
