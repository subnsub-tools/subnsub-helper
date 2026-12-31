package main

// mesh streams — the door another helper comes to, the way out to another
// helper, and the session between the two ends (mesh.go says who and why).
//
// THE DOOR is one path on the tunnel, /v1/mesh/stream, upgraded as put's
// stream is. A peer's key opens it and nothing else here. Without a route the
// stream is for this computer; with one (X-Mesh-Route: the agent ids still
// ahead, the destination last) this computer carries it to the first of them,
// if the peer at the door may ask "carry" and this machine carries at all.
// Each helper on the way judges the one before it; nobody judges a route as a
// whole, and nobody needs to: carrying gives the bytes passage and no more.
//
// THE SESSION is what gives a port. Once the stream reaches its destination
// the two ends make a TLS 1.3 session through it, each presenting its mesh
// identity; the destination looks the caller up by that key, the caller
// accepts only the destination it meant. Then one line asks ({"svc":"ssh"}),
// one line answers ({"ok":true} or {"ok":false,"error":"<code>"}), and the
// rest is the port's bytes. A direct stream makes the same session: one way
// in, whoever carried it.
//
// A stream ends when either end closes it, when its peer's entry changes or
// goes, and within a few seconds of a switch here or a key unpinned
// (meshSweep).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

const (
	meshStreamPath  = "/v1/mesh/stream"
	meshUpgrade     = "mesh"
	meshRouteHeader = "X-Mesh-Route"
	// Streams at once on this machine: arriving, leaving and carried.
	meshMaxStreams = 64
	meshDialWait   = 20 * time.Second
	meshShakeWait  = 15 * time.Second
	meshLineMax    = 1 << 10
	meshClientIdle = 10 * time.Minute
)

// How often the streams' grounds are looked at again (meshSweep). A test
// shortens it.
var meshSweepEvery = 5 * time.Second

// How long a client kept from an earlier stream gets before it is given up
// for a fresh one (meshConnect). A test shortens it.
var meshReusedWait = 5 * time.Second

// ── the streams this machine has a hand in ───────────────────────────────

type meshTracked struct {
	agents []string
	conns  []net.Conn
	// Whether what let the stream be opened still holds.
	ok func() bool
}

var meshStreams struct {
	sync.Mutex
	n        int
	all      map[*meshTracked]struct{}
	sweeping bool
	// No stream is taken: this helper is about to start again, with none in
	// hand (meshStreamsHold).
	held bool
}

func meshStreamStart() bool {
	meshStreams.Lock()
	defer meshStreams.Unlock()
	if meshStreams.held || meshStreams.n >= meshMaxStreams {
		return false
	}
	meshStreams.n++
	return true
}

// meshStreamsHold: with no stream in hand, none is taken from here on, until
// meshStreamsFree. For a helper that starts again by its own choice
// (udp_auto.go): a stream opened in the moment before would be cut. Whether
// it holds: not with a stream in hand.
func meshStreamsHold() bool {
	meshStreams.Lock()
	defer meshStreams.Unlock()
	if meshStreams.n != 0 {
		return false
	}
	meshStreams.held = true
	return true
}

func meshStreamsFree() {
	meshStreams.Lock()
	meshStreams.held = false
	meshStreams.Unlock()
}

func meshStreamEnd() {
	meshStreams.Lock()
	meshStreams.n--
	meshStreams.Unlock()
}

// meshTrack notes a stream, the peers it concerns and what it stands on; the
// func it returns forgets it.
func meshTrack(ok func() bool, agents []string, conns ...net.Conn) func() {
	t := &meshTracked{agents: agents, conns: conns, ok: ok}
	meshStreams.Lock()
	if meshStreams.all == nil {
		meshStreams.all = map[*meshTracked]struct{}{}
	}
	meshStreams.all[t] = struct{}{}
	if !meshStreams.sweeping {
		meshStreams.sweeping = true
		go meshSweep()
	}
	meshStreams.Unlock()
	return func() {
		meshStreams.Lock()
		delete(meshStreams.all, t)
		meshStreams.Unlock()
	}
}

func meshCloseWhere(match func(*meshTracked) bool) {
	meshStreams.Lock()
	var cut []*meshTracked
	for t := range meshStreams.all {
		if match(t) {
			cut = append(cut, t)
		}
	}
	meshStreams.Unlock()
	for _, t := range cut {
		for _, c := range t.conns {
			c.Close()
		}
	}
}

// meshCut ends every stream that concerns a peer and drops its client.
func meshCut(agent string) {
	meshCloseWhere(func(t *meshTracked) bool { return slices.Contains(t.agents, agent) })
	meshDropClient(agent)
}

// meshSweep ends the streams whose grounds have gone: the console turned
// off, carrying turned off, the signing key unpinned. An entry changed or
// removed ends its streams at once (meshCut); this is for what no command
// announces.
func meshSweep() {
	t := time.NewTicker(meshSweepEvery)
	defer t.Stop()
	for range t.C {
		meshCloseWhere(func(t *meshTracked) bool { return !t.ok() })
	}
}

// ── bytes ────────────────────────────────────────────────────────────────

// meshBuf is a connection whose first bytes were read already, with a head
// before them.
type meshBuf struct {
	net.Conn
	r io.Reader
}

func (b *meshBuf) Read(p []byte) (int, error) { return b.r.Read(p) }

func (b *meshBuf) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("no half close")
}

// How long the direction still open may say nothing once the other has
// finished (meshPipe), in nanoseconds. A test shortens it while streams from
// the test before may still be reading it.
var meshDrainIdle atomic.Int64

func init() { meshDrainIdle.Store(int64(2 * time.Minute)) }

func meshDrainBy() time.Time { return time.Now().Add(time.Duration(meshDrainIdle.Load())) }

// meshCopy is io.Copy between two ends of a stream which, once the other
// direction has finished (lone), gives src no longer than meshDrainIdle
// between one read and the next.
func meshCopy(dst, src net.Conn, lone *atomic.Bool) error {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if lone.Load() {
				src.SetReadDeadline(meshDrainBy())
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

// meshPipe carries bytes both ways between the two ends of a stream. One
// side finishing its writing is passed on as that and no more, so an answer
// still on its way arrives; an error on either side ends both. The direction
// left open is not waited on for ever: a caller that has gone and a port
// that says nothing would otherwise hold the stream, and its place in the
// count, until this helper stopped.
func meshPipe(a, b net.Conn) {
	var lone atomic.Bool
	done := make(chan struct{}, 2)
	one := func(dst, src net.Conn) {
		err := meshCopy(dst, src, &lone)
		half := false
		if err == nil {
			if cw, ok := dst.(interface{ CloseWrite() error }); ok && cw.CloseWrite() == nil {
				half = true
				// dst is where the other direction reads from.
				lone.Store(true)
				dst.SetReadDeadline(meshDrainBy())
			}
		}
		if !half {
			a.Close()
			b.Close()
		}
		done <- struct{}{}
	}
	go one(b, a)
	go one(a, b)
	<-done
	<-done
	a.Close()
	b.Close()
}

func meshReadLine(r io.Reader) ([]byte, error) {
	var line []byte
	var b [1]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, err
		}
		if b[0] == '\n' {
			return line, nil
		}
		if len(line) >= meshLineMax {
			return nil, errors.New("line too long")
		}
		line = append(line, b[0])
	}
}

func meshWriteLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// ── the session between the two ends ─────────────────────────────────────

var meshCertState struct {
	sync.Mutex
	pub  ed25519.PublicKey
	cert tls.Certificate
}

// meshCert is this computer's identity as TLS presents it: a certificate it
// signs itself, whose key is all the other end reads.
func meshCert() (tls.Certificate, error) {
	ident, err := meshIdentity()
	if err != nil {
		return tls.Certificate{}, err
	}
	pub := ident.Public().(ed25519.PublicKey)
	meshCertState.Lock()
	defer meshCertState.Unlock()
	if meshCertState.pub.Equal(pub) && len(meshCertState.cert.Certificate) > 0 {
		return meshCertState.cert, nil
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "subnsub-helper"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2126, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, ident)
	if err != nil {
		return tls.Certificate{}, err
	}
	meshCertState.pub = pub
	meshCertState.cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: ident}
	return meshCertState.cert, nil
}

// meshIdentityOf is the key the other end of a session proved it holds.
func meshIdentityOf(cs tls.ConnectionState) ed25519.PublicKey {
	if len(cs.PeerCertificates) == 0 {
		return nil
	}
	pub, _ := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	return pub
}

var errMeshIdentity = errors.New("mesh: the other end is not the computer named")

type meshSvcAsk struct {
	Svc string `json:"svc"`
	// With "release" only: the release host asked for (mesh_release.go).
	Host string `json:"host,omitempty"`
}

type meshSvcAnswer struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// meshLocalAddrs: where a port of this machine is dialed. A test puts its
// own in its place.
var meshLocalAddrs = func(port int) []string {
	p := strconv.Itoa(port)
	return []string{net.JoinHostPort("127.0.0.1", p), net.JoinHostPort("::1", p)}
}

func meshDialLocal(port int) (net.Conn, error) {
	var last error
	for _, a := range meshLocalAddrs(port) {
		c, err := net.DialTimeout("tcp", a, 2*time.Second)
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// meshAnswer is this computer as a stream's destination: the session, who is
// asking, what for, and then the port. door is the peer whose key brought
// the stream here: the caller itself, or the last helper that carried it.
// h is the door it came in by, for what is answered there (put_route.go).
func meshAnswer(h *directHandler, c net.Conn, door meshPeer) {
	defer c.Close()
	cert, err := meshCert()
	if err != nil {
		return
	}
	tc := tls.Server(c, &tls.Config{
		Certificates:           []tls.Certificate{cert},
		ClientAuth:             tls.RequireAnyClientCert,
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	})
	c.SetDeadline(time.Now().Add(meshShakeWait))
	if tc.Handshake() != nil {
		return
	}
	line, err := meshReadLine(tc)
	if err != nil {
		return
	}
	fail := func(code string) { meshWriteLine(tc, meshSvcAnswer{Error: code}) }
	var ask meshSvcAsk
	if json.Unmarshal(line, &ask) != nil {
		fail("bad-frame")
		return
	}
	// One answer for a caller no entry names, a service its entry does not
	// name and a service that is not a port: none of them learns which.
	origin, known := meshPeerByID(meshIdentityOf(tc.ConnectionState()))
	if known && ask.Svc == meshSvcQuality {
		// Not a port either: this computer's scores, for one that measures.
		meshAnswerQuality(tc, origin, door)
		return
	}
	if known && ask.Svc == meshSvcRelease {
		// Not a port here: a way to where this helper's releases are
		// published, for a computer that measures as this one does.
		meshAnswerRelease(tc, c, origin, door, ask.Host)
		return
	}
	if known && ask.Svc == meshSvcPut {
		// Not a port: out here, for one of the owner's Macs whose stream
		// took the road the scores chose (put_route.go).
		putAnswerCarried(tc, origin, door)
		return
	}
	if known && ask.Svc == meshSvcHost {
		// Not a port: the primary's host door, for a member (put_route.go).
		h.hostAnswerCarried(tc, origin, door)
		return
	}
	if !known || !meshSvcOpens(ask.Svc) || !origin.may(ask.Svc) {
		fail("not-allowed")
		return
	}
	if !meshServing() {
		fail("console-off")
		return
	}
	// What the stream stands on: the caller's entry as it was read, and the
	// peer that brought the stream still a peer. The session took a while,
	// and either may have gone in it.
	ok := func() bool {
		o, has := meshPeerByAgent(origin.Agent)
		if !has || !o.live() || o.ID != origin.ID || !o.may(ask.Svc) || !meshServing() {
			return false
		}
		_, has = meshPeerForNode(door.node)
		return has
	}
	if !ok() {
		fail("not-allowed")
		return
	}
	if ask.Svc == meshSvcSSH {
		// Answered here, not by the machine's sshd: the rule that let the
		// caller ask is its login (mesh_ssh_unix.go).
		if !meshSSHHere {
			fail("refused")
			return
		}
		untrack := liveWith(meshTrack(ok, []string{origin.Agent, door.Agent}, tc), origin.Agent, liveMeshRoad(origin.Agent, origin.Agent == door.Agent), false)
		defer untrack()
		if !ok() {
			fail("not-allowed")
			return
		}
		if meshWriteLine(tc, meshSvcAnswer{OK: true}) != nil {
			return
		}
		c.SetDeadline(time.Time{})
		meshSSHServe(tc)
		return
	}
	port, _ := meshTCPPort(ask.Svc)
	local, err := meshDialLocal(port)
	if err != nil {
		fail("refused")
		return
	}
	defer local.Close()
	untrack := liveWith(meshTrack(ok, []string{origin.Agent, door.Agent}, tc, local), origin.Agent, liveMeshRoad(origin.Agent, origin.Agent == door.Agent), false)
	defer untrack()
	// Looked at again now that the stream is one meshCut would find: an
	// entry changed while the port was being dialed found nothing to end,
	// and nothing has gone to the port yet.
	if !ok() {
		fail("not-allowed")
		return
	}
	if meshWriteLine(tc, meshSvcAnswer{OK: true}) != nil {
		return
	}
	c.SetDeadline(time.Time{})
	meshPipe(tc, local)
}

// ── the door ─────────────────────────────────────────────────────────────

// meshParseRoute reads the agent ids still ahead of a stream, the
// destination last. Empty: the stream is for this computer.
func meshParseRoute(h string) ([]string, bool) {
	h = strings.TrimSpace(h)
	if h == "" {
		return nil, true
	}
	route := strings.Split(h, ",")
	if len(route) > meshMaxCarriers {
		return nil, false
	}
	self := agentID()
	for i, a := range route {
		if !putAgentRE.MatchString(a) || a == self || slices.Contains(route[:i], a) {
			return nil, false
		}
	}
	return route, true
}

// meshServe is all a peer's key may ask for: a stream, to here or onward.
func (h *directHandler) meshServe(w http.ResponseWriter, r *http.Request, p meshPeer) {
	if r.URL.Path != meshStreamPath || r.Method != http.MethodGet || !strings.EqualFold(r.Header.Get("Upgrade"), meshUpgrade) {
		h.refuse(w, http.StatusForbidden, "not-allowed")
		return
	}
	route, ok := meshParseRoute(r.Header.Get(meshRouteHeader))
	if !ok {
		h.refuse(w, http.StatusBadRequest, "bad-route")
		return
	}
	if !meshStreamStart() {
		h.refuse(w, http.StatusServiceUnavailable, "busy")
		return
	}
	if len(route) > 0 {
		h.meshCarry(w, p, route)
		return
	}
	conn, early, err := meshHijack(w)
	if err != nil {
		meshStreamEnd()
		h.refuse(w, http.StatusInternalServerError, "unavailable")
		return
	}
	// What this machine sends the peer is timed where its switch for UDP is
	// automatic (udp_auto.go).
	conn = udpMetered(conn, p.Agent, false, h.meshStraight(p))
	go func() {
		defer meshStreamEnd()
		meshAnswer(h, &meshBuf{Conn: conn, r: io.MultiReader(bytes.NewReader(early), conn)}, p)
	}()
}

// meshStraight says how to ask whether this machine's tunnel sends straight
// to the peer at the door now, and not through the relay (udp_auto.go).
func (h *directHandler) meshStraight(p meshPeer) func() bool {
	return func() bool {
		if h == nil || h.carrier == nil {
			return false
		}
		straight, ok := h.carrier.PeerDirect(p.node)
		return ok && straight
	}
}

// meshHijack takes the connection, answers the upgrade, and returns it with
// what the peer sent after its request, read with it.
func meshHijack(w http.ResponseWriter) (net.Conn, []byte, error) {
	return hijackAs(w, meshUpgrade)
}

func hijackAs(w http.ResponseWriter, upgrade string) (net.Conn, []byte, error) {
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return nil, nil, err
	}
	conn.SetDeadline(time.Time{})
	if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: "+upgrade+"\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		conn.Close()
		return nil, nil, err
	}
	var early []byte
	if n := brw.Reader.Buffered(); n > 0 {
		b, _ := brw.Reader.Peek(n)
		early = append([]byte(nil), b...)
	}
	return conn, early, nil
}

// meshCarry takes a stream from the peer at the door to the next helper on
// its route: for a peer that may ask it, on a machine that carries, to a
// computer this one may dial. What goes through is the two ends' session;
// this machine reads none of it. The caller counted the stream.
func (h *directHandler) meshCarry(w http.ResponseWriter, p meshPeer, route []string) {
	fail := func(status int, code string) {
		meshStreamEnd()
		h.refuse(w, status, code)
	}
	next, ok := meshPeerByAgent(route[0])
	// By the owner's rule and this machine's carry switch, or, with neither,
	// between computers that measure as this one does (mesh_route.go).
	byRule := p.may(meshSvcCarry) && meshCarrying()
	if !byRule && !(ok && meshCarriesFor(p, next)) {
		if p.may(meshSvcCarry) {
			fail(http.StatusForbidden, "carry-off")
		} else {
			fail(http.StatusForbidden, "not-allowed")
		}
		return
	}
	if !ok || next.Addr == "" || !next.live() || next.Agent == p.Agent {
		fail(http.StatusBadGateway, "no-route")
		return
	}
	nc, nr, release, code, err := meshConnect(next, route[1:], time.Now().Add(meshDialWait))
	if err != nil {
		fail(http.StatusGatewayTimeout, "unreachable")
		return
	}
	if code != "" {
		fail(http.StatusBadGateway, code)
		return
	}
	conn, early, err := meshHijack(w)
	if err != nil {
		nc.Close()
		release()
		fail(http.StatusInternalServerError, "unavailable")
		return
	}
	// What is carried back to the peer at the door is this machine's
	// sending too (udp_auto.go); the way on was timed by meshConnect.
	conn = udpMetered(conn, p.Agent, false, h.meshStraight(p))
	still := func() bool {
		d, has := meshPeerForNode(p.node)
		n, there := meshPeerByAgent(next.Agent)
		if !has || !there || !n.live() || n.Addr != next.Addr {
			return false
		}
		return d.may(meshSvcCarry) && meshCarrying() || meshCarriesFor(d, n)
	}
	untrack := meshTrack(still, []string{p.Agent, next.Agent}, conn, nc)
	if !still() {
		// Changed while the next helper was being dialed, before there was
		// a stream for meshCut to end.
		conn.Close()
		nc.Close()
	}
	go func() {
		defer meshStreamEnd()
		defer release()
		defer untrack()
		putPipe(conn, io.MultiReader(bytes.NewReader(early), conn), nc, nr)
	}()
}

// ── the way out ──────────────────────────────────────────────────────────

type meshClient struct {
	agent  string
	addr   string
	cl     putTunnel
	users  int
	last   time.Time
	closed bool
	// "direct", "derp", or "" until a ping has said.
	via string
	// Connections in a row that the tunnel did not carry (meshGiveUp).
	fails int
}

var meshClients struct {
	sync.Mutex
	m       map[string]*meshClient
	reaping bool
}

// meshDial makes a client; a test puts its own in its place.
var meshDial = realMeshDial

func realMeshDial(addr string, priv key.NodePrivate) putTunnel {
	return &tailcat.Client{Server: tailcat.ConnBlob(addr), Key: priv, Logf: logger.Discard, DERPMapURL: derpMapURL()}
}

// meshClientFor is the peer's client, under the key for that peer, kept
// between streams so that the next one finds the tunnel up; reused says it
// was kept from earlier rather than made now.
func meshClientFor(p meshPeer) (pc *meshClient, reused bool, err error) {
	priv, err := meshKeyFor(p.Agent)
	if err != nil {
		return nil, false, err
	}
	meshClients.Lock()
	defer meshClients.Unlock()
	if meshClients.m == nil {
		meshClients.m = map[string]*meshClient{}
	}
	pc = meshClients.m[p.Agent]
	if pc != nil && pc.addr != p.Addr {
		if pc.users == 0 {
			meshCloseLocked(pc)
		}
		pc = nil
	}
	reused = pc != nil
	if pc == nil {
		pc = &meshClient{agent: p.Agent, addr: p.Addr, cl: meshDial(p.Addr, priv)}
		meshClients.m[p.Agent] = pc
		go pc.learnRoute()
	}
	pc.users++
	pc.last = time.Now()
	if !meshClients.reaping {
		meshClients.reaping = true
		go meshReap()
	}
	return pc, reused, nil
}

func (pc *meshClient) release() {
	meshClients.Lock()
	defer meshClients.Unlock()
	pc.users--
	pc.last = time.Now()
	// Dropped or replaced while in use: closed now that nobody is.
	if pc.users == 0 && meshClients.m[pc.agent] != pc {
		meshCloseLocked(pc)
	}
}

func (pc *meshClient) route() string {
	meshClients.Lock()
	defer meshClients.Unlock()
	return pc.via
}

// learnRoute asks magicsock how a ping came back, and asks again while the
// client lives: a path that starts on DERP often goes direct a few seconds
// later.
func (pc *meshClient) learnRoute() {
	for i := 0; i < 6; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		r, err := pc.cl.DiscoPing(ctx)
		cancel()
		via := ""
		if err == nil && r != nil {
			via = "derp"
			if r.Endpoint != "" {
				via = "direct"
			}
		}
		meshClients.Lock()
		alive := meshClients.m[pc.agent] == pc
		if via != "" {
			pc.via = via
		}
		meshClients.Unlock()
		if !alive || via == "direct" {
			return
		}
		time.Sleep(10 * time.Second)
	}
}

func meshDropClient(agent string) {
	meshClients.Lock()
	defer meshClients.Unlock()
	if pc := meshClients.m[agent]; pc != nil {
		delete(meshClients.m, agent)
		if pc.users == 0 {
			meshCloseLocked(pc)
		}
	}
}

// meshCloseLocked closes a client once. Caller holds meshClients.
func meshCloseLocked(pc *meshClient) {
	if !pc.closed {
		pc.closed = true
		pc.cl.Close()
	}
}

// meshGiveUp is told that a client's tunnel did not carry a new connection,
// and gives the client up if nothing else rides on it, or if this is the
// second in a row: one connection that did not form is not proof against a
// tunnel other streams are using, and closing a client ends them all. It
// reports whether the client was given up.
func meshGiveUp(pc *meshClient) bool {
	meshClients.Lock()
	defer meshClients.Unlock()
	pc.fails++
	if pc.users > 1 && pc.fails < 2 {
		return false
	}
	if meshClients.m[pc.agent] == pc {
		delete(meshClients.m, pc.agent)
	}
	meshCloseLocked(pc)
	return true
}

// meshForgetClients gives every client up: called when this machine wakes
// (outageTick), since a relay session does not outlive a sleep and a client
// may not notice.
func meshForgetClients() {
	meshClients.Lock()
	defer meshClients.Unlock()
	for agent, pc := range meshClients.m {
		delete(meshClients.m, agent)
		meshCloseLocked(pc)
	}
}

// meshReap closes the clients nobody has used for a while.
func meshReap() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for range t.C {
		meshClients.Lock()
		for agent, pc := range meshClients.m {
			if pc.users == 0 && time.Since(pc.last) > meshClientIdle {
				delete(meshClients.m, agent)
				meshCloseLocked(pc)
			}
		}
		meshClients.Unlock()
	}
}

// meshAsk opens the door of the peer's helper through the client, with the
// route still ahead: the connection and its reader once the other side has
// taken it; a refusal's code (the connection closed) when it answered with
// no; an error when it did not. The error wraps errPutSilent only when the
// tunnel carried no connection by connectBy: that is the tunnel's failure.
// An answer that does not come by deadline is not, since a helper carrying
// the stream onward answers only once the one after it has.
func meshAsk(pc *meshClient, rest []string, connectBy, deadline time.Time) (net.Conn, *bufio.Reader, string, error) {
	ctx, cancel := context.WithDeadline(context.Background(), connectBy)
	nc, err := pc.cl.DialTCPPort(ctx, directPort)
	cancel()
	if err != nil {
		return nil, nil, "", fmt.Errorf("%w: %v", errPutSilent, err)
	}
	meshClients.Lock()
	pc.fails = 0
	meshClients.Unlock()
	nc.SetDeadline(deadline)
	ask := "GET " + meshStreamPath + " HTTP/1.1\r\nHost: tailcat\r\nUpgrade: " + meshUpgrade + "\r\nConnection: Upgrade\r\n"
	if len(rest) > 0 {
		ask += meshRouteHeader + ": " + strings.Join(rest, ",") + "\r\n"
	}
	if _, err := io.WriteString(nc, ask+"\r\n"); err != nil {
		nc.Close()
		return nil, nil, "", err
	}
	nr := bufio.NewReader(nc)
	status, upgraded, code, _, err := putReadHeadAs(nr, meshUpgrade)
	if err != nil {
		nc.Close()
		return nil, nil, "", err
	}
	if status != http.StatusSwitchingProtocols || !upgraded {
		nc.Close()
		if code == "" {
			code = "refused-door"
		}
		return nil, nil, code, nil
	}
	nc.SetDeadline(time.Time{})
	return nc, nr, "", nil
}

// meshConnect opens a stream through the peer's helper: to it, or with rest
// through it to the last of rest. The func it returns lets the client go
// when the stream is over. A code: some helper on the way said no.
func meshConnect(p meshPeer, rest []string, deadline time.Time) (net.Conn, *bufio.Reader, func(), string, error) {
	pc, reused, err := meshClientFor(p)
	if err != nil {
		return nil, nil, nil, "unavailable", nil
	}
	connectBy := deadline
	if reused {
		if d := time.Now().Add(meshReusedWait); d.Before(connectBy) {
			connectBy = d
		}
	}
	nc, nr, code, err := meshAsk(pc, rest, connectBy, deadline)
	if errors.Is(err, errPutSilent) {
		// A client kept from an earlier stream can have lost its tunnel
		// without knowing it (put.go putOpen): given up where nothing else
		// rides on it, and a fresh one tried once in the time left.
		gone := meshGiveUp(pc)
		pc.release()
		if !reused || !gone {
			return nil, nil, nil, "", err
		}
		if pc, _, err = meshClientFor(p); err != nil {
			return nil, nil, nil, "unavailable", nil
		}
		if nc, nr, code, err = meshAsk(pc, rest, deadline, deadline); errors.Is(err, errPutSilent) {
			meshGiveUp(pc)
		}
	}
	if err != nil {
		pc.release()
		return nil, nil, nil, "", err
	}
	if code != "" {
		pc.release()
		return nil, nil, nil, code, nil
	}
	// Timed, as a stream taken at the door is (udp_auto.go); this one goes
	// by the client's own tunnel, whose road its pings found (learnRoute).
	return udpMetered(nc, p.Agent, true, func() bool { return pc.route() == "direct" }), nr, pc.release, "", nil
}

// meshOpened is a port on another computer, opened from this one.
type meshOpened struct {
	// The session with the other end: the port's bytes.
	conn net.Conn
	// Lets the tunnel go when the stream is over.
	release func()
	// How the first leg goes: "direct", "derp", "carried", or "".
	route string
	// Whether the entries the stream was opened on are still the ones
	// held: the destination's, with the identity that answered, and the
	// first helper's, with the address dialed.
	still func() bool
}

// meshOpen opens svc on the computer dst, through the helpers via names in
// order, or straight to it with none. A code when it could not: this
// machine's or another's reason.
func meshOpen(dst string, via []string, svc string) (*meshOpened, string) {
	if !meshSvcOpens(svc) {
		if !meshOn() {
			return nil, "mesh-off"
		}
		return nil, "bad-service"
	}
	return meshOpenAsk(dst, via, meshSvcAsk{Svc: svc})
}

// meshOpenAsk is meshOpen with the request as it goes to the other end.
func meshOpenAsk(dst string, via []string, ask meshSvcAsk) (*meshOpened, string) {
	var sent bool
	return meshOpenAskAt(dst, via, ask, &sent)
}

// meshOpenAskAt also says whether the request had gone to the destination
// when it failed: before that the road failed, after it the destination
// answered (or may have begun to).
func meshOpenAskAt(dst string, via []string, ask meshSvcAsk, sent *bool) (*meshOpened, string) {
	if !meshOn() {
		return nil, "mesh-off"
	}
	d, ok := meshPeerByAgent(dst)
	if !ok || !d.live() {
		return nil, "unknown-peer"
	}
	if len(d.id) == 0 {
		return nil, "no-identity"
	}
	hops := append(append([]string(nil), via...), dst)
	if len(via) > meshMaxCarriers {
		return nil, "bad-route"
	}
	self := agentID()
	for i, a := range hops {
		if !putAgentRE.MatchString(a) || a == self || slices.Contains(hops[:i], a) {
			return nil, "bad-route"
		}
	}
	first, ok := meshPeerByAgent(hops[0])
	if !ok || !first.live() || first.Addr == "" {
		return nil, "no-route"
	}
	cert, err := meshCert()
	if err != nil {
		return nil, "unavailable"
	}
	held := func(was meshPeer) bool {
		now, ok := meshPeerByAgent(was.Agent)
		return ok && now.live() && meshGrounds(now) == meshGrounds(was)
	}
	still := func() bool { return meshOn() && held(d) && held(first) }
	nc, nr, release, code, err := meshConnect(first, hops[1:], time.Now().Add(meshDialWait))
	if err != nil {
		return nil, "unreachable"
	}
	if code != "" {
		return nil, code
	}
	fail := func(code string) (*meshOpened, string) {
		nc.Close()
		release()
		return nil, code
	}
	tc := tls.Client(&meshBuf{Conn: nc, r: nr}, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		// No name and no authority: the other end is known by its key, and
		// by nothing else.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if id := meshIdentityOf(cs); len(id) == 0 || !id.Equal(d.id) {
				return errMeshIdentity
			}
			return nil
		},
	})
	nc.SetDeadline(time.Now().Add(meshShakeWait))
	if err := tc.Handshake(); err != nil {
		if errors.Is(err, errMeshIdentity) {
			return fail("bad-identity")
		}
		return fail("unreachable")
	}
	*sent = true
	if meshWriteLine(tc, ask) != nil {
		return fail("unreachable")
	}
	line, err := meshReadLine(tc)
	if err != nil {
		return fail("unreachable")
	}
	var ans meshSvcAnswer
	if json.Unmarshal(line, &ans) != nil {
		return fail("bad-frame")
	}
	if !ans.OK {
		if ans.Error == "" {
			ans.Error = "not-allowed"
		}
		return fail(ans.Error)
	}
	nc.SetDeadline(time.Time{})
	route := "carried"
	if len(via) == 0 {
		route = ""
		meshClients.Lock()
		if pc := meshClients.m[first.Agent]; pc != nil {
			route = pc.via
		}
		meshClients.Unlock()
	}
	return &meshOpened{conn: tc, release: release, route: route, still: still}, ""
}
