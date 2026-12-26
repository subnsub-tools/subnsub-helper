package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"subnsubmonitor/transport"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

// meshFixture is a machine with a pinned key, the console on and one
// allowlisted browser. Every other computer in a test is this process too:
// a tunnel made for a peer leads back to this machine's own door, arriving
// under the key it was made with, as it would at that peer.
type meshFixture struct {
	home    string
	h       *directHandler
	browser key.NodePublic
	pub     ed25519.PublicKey
	priv    ed25519.PrivateKey
	n       int

	mu      sync.Mutex
	tunnels []*loopTunnel
	// The tunnels made from now on answer nothing.
	deadNext bool
}

func meshReset() {
	meshState.Lock()
	meshState.loaded, meshState.peers = false, nil
	meshState.net, meshState.netOn = nil, false
	meshState.Unlock()
	meshSeedState.Lock()
	meshSeedState.seed = nil
	meshSeedState.Unlock()
	meshCertState.Lock()
	meshCertState.pub, meshCertState.cert.Certificate = nil, nil
	meshCertState.Unlock()
	meshForgetClients()
	meshCloseWhere(func(*meshTracked) bool { return true })
}

func newMeshFixture(t *testing.T) *meshFixture {
	t.Helper()
	if !meshSupported {
		t.Skip("no mesh on this system")
	}
	home := scratchHome(t)
	t.Setenv(consoleEnvVar, "1")
	t.Setenv(meshEnvVar, "")
	meshReset()
	f := &meshFixture{home: home, h: newDirectHandler(), browser: key.NewNode().Public()}
	if err := allowClient(f.browser.String()); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	f.pub, f.priv = pub, priv
	if err := trustKey(base64.StdEncoding.EncodeToString(pub)); err != nil {
		t.Fatal(err)
	}
	wasDial, wasWait, wasSweep, wasDrain := meshDial, meshReusedWait, meshSweepEvery, meshDrainIdle.Load()
	meshDial = func(addr string, priv key.NodePrivate) putTunnel {
		lt := &loopTunnel{f: f, peer: priv.Public()}
		f.mu.Lock()
		lt.dead = f.deadNext
		f.tunnels = append(f.tunnels, lt)
		f.mu.Unlock()
		return lt
	}
	meshSweepEvery = 50 * time.Millisecond
	t.Cleanup(func() {
		meshDial, meshReusedWait, meshSweepEvery = wasDial, wasWait, wasSweep
		meshDrainIdle.Store(wasDrain)
		meshReset()
	})
	return f
}

// loopTunnel is a tailcat client whose other end is this machine's door,
// reached as the key the client was made with.
type loopTunnel struct {
	f    *meshFixture
	peer key.NodePublic
	// dead: the tunnel answers nothing, as one whose relay session is gone.
	dead bool

	mu   sync.Mutex
	srv  *httptest.Server
	shut bool
	// The connections made through it: closing a tailcat client ends them.
	conns []net.Conn
}

func (l *loopTunnel) DialTCPPort(ctx context.Context, port uint16) (net.Conn, error) {
	if l.dead {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	l.mu.Lock()
	if l.shut {
		l.mu.Unlock()
		return nil, errors.New("closed")
	}
	if l.srv == nil {
		l.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			l.f.h.ServeHTTP(w, r.WithContext(transport.WithPeer(r.Context(), l.peer)))
		}))
	}
	addr := strings.TrimPrefix(l.srv.URL, "http://")
	l.mu.Unlock()
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.shut {
		c.Close()
		return nil, errors.New("closed")
	}
	l.conns = append(l.conns, c)
	return c, nil
}

func (l *loopTunnel) DiscoPing(ctx context.Context) (*ipnstate.PingResult, error) {
	if l.dead {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &ipnstate.PingResult{Endpoint: "192.0.2.1:1", LatencySeconds: 0.0123}, nil
}

func (l *loopTunnel) Close() error {
	l.mu.Lock()
	srv, conns := l.srv, l.conns
	l.srv, l.conns, l.shut = nil, nil, true
	l.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
	if srv != nil {
		srv.CloseClientConnections()
		go srv.Close()
	}
	return nil
}

func (f *meshFixture) command(t *testing.T, kind, target, cmd string) consoleResult {
	t.Helper()
	return f.commandAs(t, f.priv, kind, target, cmd)
}

func (f *meshFixture) commandAs(t *testing.T, priv ed25519.PrivateKey, kind, target, cmd string) consoleResult {
	t.Helper()
	f.n++
	c := signedCmd(t, priv, agentID(), consoleCmd{ID: fmt.Sprintf("m%x-%d", uniqueNano(), f.n), Kind: kind, Target: target, Cmd: cmd})
	fr, _ := transport.New(transport.TypeCommand, "", c.ID, transport.Command{Kind: c.Kind, Cmd: c.Cmd, Target: c.Target, Sig: c.Sig, At: c.IssuedAt})
	body, _ := transport.Encode(fr)
	req := httptest.NewRequest(http.MethodPost, "/v1/command", strings.NewReader(string(body)))
	req = req.WithContext(transport.WithPeer(req.Context(), f.browser))
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: status %d: %s", kind, rec.Code, rec.Body.String())
	}
	out, err := transport.Decode(rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	var res consoleResult
	if err := json.Unmarshal(out.Body, &res); err != nil {
		t.Fatal(err)
	}
	return res
}

// selfID is this process's mesh identity, base64: what every "other
// computer" in a test proves at the end of a stream.
func (f *meshFixture) selfID(t *testing.T) string {
	t.Helper()
	ident, err := meshIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(ident.Public().(ed25519.PublicKey))
}

// dialKey is the key this process dials agent from: the key that peer would
// see at its door, and so the key its entry here names.
func (f *meshFixture) dialKey(t *testing.T, agent string) string {
	t.Helper()
	priv, err := meshKeyFor(agent)
	if err != nil {
		t.Fatal(err)
	}
	return nodeText(priv.Public())
}

func (f *meshFixture) peer(t *testing.T, agent string, a meshPeerArgs) consoleResult {
	t.Helper()
	b, _ := json.Marshal(a)
	return f.command(t, "mesh-peer", agent, string(b))
}

// echoPort is a port on this machine's loopback that says back what it is
// sent, and ends its side when the other has.
func echoPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func deadPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// The page computes the same digest; this vector is the one both pin.
func TestMeshEntryDigestVector(t *testing.T) {
	p := meshPeer{Agent: "macStudy01", Name: "Study", Addr: "tc-addr", Key: "nodekey:00", ID: "aWQ=", In: []string{"ssh", "tcp:3000"}}
	if got := meshEntryDigest(p); got != "3d95b56f500122bf" {
		t.Fatalf("digest %q", got)
	}
	p.Via = []string{"macHop0001", "macHop0002"}
	if got := meshEntryDigest(p); got != "ce723e16c9a26a4a" {
		t.Fatalf("digest with a road %q", got)
	}
	a, b := p, p
	b.In = []string{"ssh"}
	if meshEntryDigest(a) == meshEntryDigest(b) {
		t.Fatal("the services are not in the digest")
	}
}

func TestMeshServiceNames(t *testing.T) {
	for _, s := range []string{"ssh", "carry", "tcp:1", "tcp:22", "tcp:65535"} {
		if !meshSvcOK(s) {
			t.Errorf("%q refused", s)
		}
	}
	for _, s := range []string{"", "SSH", "tcp", "tcp:", "tcp:0", "tcp:65536", "tcp:022", "tcp:+22", "tcp: 22", "udp:53", "tcp:*", "relay"} {
		if meshSvcOK(s) {
			t.Errorf("%q taken", s)
		}
	}
	for _, s := range []string{"ssh", "tcp:22"} {
		if !meshSvcOpens(s) {
			t.Fatalf("a stream may not be asked for %q", s)
		}
	}
	if meshSvcOpens("carry") || meshSvcOpens("") {
		t.Fatal("carry is not something a stream opens")
	}
	if s, ok := meshSvcArg("3000"); !ok || s != "tcp:3000" {
		t.Fatalf("a port number: %q %v", s, ok)
	}
	if _, ok := meshSvcArg("carry"); ok {
		t.Fatal("carry asked for as a port")
	}
}

func TestMeshPeerCommands(t *testing.T) {
	f := newMeshFixture(t)
	addr := testPutAddr(t)
	node := key.NewNode().Public()
	id := base64.StdEncoding.EncodeToString(make([]byte, 32))

	// mesh-key: this machine's identity, a key per destination, nothing held.
	r := f.command(t, "mesh-key", "", `["macStudy01","macOther01","bad id",""]`)
	if r.Code != 0 {
		t.Fatal(r)
	}
	var k struct {
		ID      string            `json:"id"`
		Keys    map[string]string `json:"keys"`
		Held    map[string]string `json:"held"`
		Serving bool              `json:"serving"`
		Carry   bool              `json:"carry"`
	}
	if err := json.Unmarshal([]byte(r.Out), &k); err != nil {
		t.Fatal(err)
	}
	if k.ID != f.selfID(t) || len(k.Keys) != 2 || k.Keys["macStudy01"] == k.Keys["macOther01"] || len(k.Held) != 0 || !k.Serving || k.Carry {
		t.Fatalf("mesh-key: %+v", k)
	}
	if k.Keys["macStudy01"] != f.dialKey(t, "macStudy01") {
		t.Fatal("the key given is not the key dialed from")
	}

	// An entry, and its digest back.
	r = f.peer(t, "macStudy01", meshPeerArgs{Name: "Study", Addr: addr, Key: nodeText(node), ID: id, In: []string{"tcp:3000", "ssh", "ssh"}})
	if r.Code != 0 || len(r.Out) != 16 {
		t.Fatal(r)
	}
	p, ok := meshPeerByAgent("macStudy01")
	if !ok || p.Name != "Study" || strings.Join(p.In, ",") != "ssh,tcp:3000" || !p.live() || !p.by.Equal(f.pub) {
		t.Fatalf("held: %+v", p)
	}
	if r.Out != meshEntryDigest(p) {
		t.Fatal("the digest answered is not the entry's")
	}
	if got := activeMeshNodes(); len(got) != 1 || got[0] != node {
		t.Fatalf("admitted: %v", got)
	}
	fi, err := os.Stat(filepath.Join(configDir(), meshPeersFile))
	if err != nil || !ownerOnly(filepath.Join(configDir(), meshPeersFile), fi) {
		t.Fatalf("the list's file: %v %v", fi, err)
	}
	// Read again from the file by a process that has just started.
	meshState.Lock()
	meshState.loaded, meshState.peers = false, nil
	meshState.Unlock()
	if p2, ok := meshPeerByAgent("macStudy01"); !ok || meshEntryDigest(p2) != r.Out || !p2.live() || p2.node != node {
		t.Fatalf("after a restart: %+v", p2)
	}

	// What is refused.
	for name, a := range map[string]meshPeerArgs{
		"nothing to it":      {Name: "x"},
		"a service unknown":  {Name: "x", Key: nodeText(key.NewNode().Public()), In: []string{"shell"}},
		"a bad address":      {Name: "x", Addr: "not an address"},
		"a bad key":          {Name: "x", Key: "nodekey:zz"},
		"a bad identity":     {Name: "x", ID: "AAAA"},
		"another's key":      {Name: "x", Key: nodeText(node)},
		"a road through it":  {Name: "x", Addr: addr, Via: []string{"macOther01"}},
		"a road through me":  {Name: "x", Addr: addr, Via: []string{agentID()}},
		"a road named twice": {Name: "x", Addr: addr, Via: []string{"macHop0001", "macHop0001"}},
		"a road too long":    {Name: "x", Addr: addr, Via: []string{"macHop0001", "macHop0002", "macHop0003", "macHop0004"}},
		"another's identity": {Name: "x", ID: id},
	} {
		if r := f.peer(t, "macOther01", a); r.Code == 0 || r.Error != "bad-args" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if r := f.peer(t, agentID(), meshPeerArgs{Name: "me", Addr: addr}); r.Error != "bad-target" {
		t.Errorf("this machine as its own peer: %+v", r)
	}

	// A second entry; mesh-peers keeps the ones listed.
	if r := f.peer(t, "macOther01", meshPeerArgs{Name: "Other", Addr: addr}); r.Code != 0 {
		t.Fatal(r)
	}
	if got := activeMeshNodes(); len(got) != 1 {
		t.Fatalf("an entry without a key admitted one: %v", got)
	}
	if r := f.command(t, "mesh-peers", "", `["macOther01"]`); r.Code != 0 || r.Out != "1" {
		t.Fatal(r)
	}
	if _, ok := meshPeerByAgent("macStudy01"); ok {
		t.Fatal("an entry not listed was kept")
	}
	// Removed with an empty command.
	if r := f.command(t, "mesh-peer", "macOther01", ""); r.Code != 0 || r.Out != "" {
		t.Fatal(r)
	}
	if len(meshPeers()) != 0 {
		t.Fatal("an entry outlived its removal")
	}
}

// mesh-narrow takes services off an entry and changes its road, keeping the
// address, the keys and the signer; it adds nothing, and makes no entry.
func TestMeshNarrow(t *testing.T) {
	f := newMeshFixture(t)
	pub2, priv2, _ := ed25519.GenerateKey(nil)
	if err := trustKey(base64.StdEncoding.EncodeToString(pub2)); err != nil {
		t.Fatal(err)
	}
	node := key.NewNode().Public()
	addr := testPutAddr(t)
	b, _ := json.Marshal(meshPeerArgs{Name: "Study", Addr: addr, Key: nodeText(node), In: []string{"ssh", "tcp:3000", "carry"}})
	first := f.commandAs(t, priv2, "mesh-peer", "macStudy01", string(b))
	if first.Code != 0 {
		t.Fatal(first)
	}
	// What it does not hold is not given; what is not listed goes.
	r := f.command(t, "mesh-narrow", "macStudy01", `{"in":["tcp:3000","tcp:9999"],"v":["macHop0001"]}`)
	p, ok := meshPeerByAgent("macStudy01")
	if r.Code != 0 || !ok || strings.Join(p.In, ",") != "tcp:3000" || strings.Join(p.Via, ",") != "macHop0001" {
		t.Fatalf("narrowed: %+v %+v", r, p)
	}
	if p.Addr != addr || p.Key != nodeText(node) || !p.by.Equal(pub2) {
		t.Fatalf("the entry's grounds changed: %+v", p)
	}
	if r.Out != meshEntryDigest(p) || r.Out == first.Out {
		t.Fatal("the digest answered is not the narrowed entry's")
	}
	// Said again, nothing changes.
	if again := f.command(t, "mesh-narrow", "macStudy01", `{"in":["tcp:3000"],"v":["macHop0001"]}`); again.Code != 0 || again.Out != r.Out {
		t.Fatalf("said again: %+v", again)
	}
	// Nothing listed: the peer may ask nothing, and is still dialled.
	if r := f.command(t, "mesh-narrow", "macStudy01", `{}`); r.Code != 0 {
		t.Fatal(r)
	}
	if p, _ := meshPeerByAgent("macStudy01"); len(p.In) != 0 || len(p.Via) != 0 || p.Addr != addr {
		t.Fatalf("narrowed to nothing: %+v", p)
	}
	// No entry: none is made.
	if r := f.command(t, "mesh-narrow", "macOther01", `{"in":["ssh"]}`); r.Code != 0 || r.Out != "" || len(meshPeers()) != 1 {
		t.Fatalf("no entry: %+v", r)
	}
	// A road through this computer, or a bad one, is refused.
	for _, cmd := range []string{`{"v":["` + agentID() + `"]}`, `{"v":["macStudy01"]}`, `{"v":["a","b","c","d"]}`, `[1]`} {
		if r := f.command(t, "mesh-narrow", "macStudy01", cmd); r.Error != "bad-args" {
			t.Errorf("%s: %+v", cmd, r)
		}
	}
	if r := f.command(t, "mesh-narrow", agentID(), `{}`); r.Error != "bad-target" {
		t.Errorf("this machine: %+v", r)
	}
	// An entry whose signer is gone stays dormant.
	if err := untrustKey(base64.StdEncoding.EncodeToString(pub2)); err != nil {
		t.Fatal(err)
	}
	if r := f.command(t, "mesh-narrow", "macStudy01", `{}`); r.Code != 0 {
		t.Fatal(r)
	}
	if p, _ := meshPeerByAgent("macStudy01"); p.live() || len(activeMeshNodes()) != 0 {
		t.Fatal("narrowing brought a dormant entry back")
	}
}

// An entry is its signer's: with that key unpinned it admits nobody, is not
// named as held, and comes back to life when a key still pinned sends it.
func TestMeshEntryNeedsItsSigner(t *testing.T) {
	f := newMeshFixture(t)
	pub2, priv2, _ := ed25519.GenerateKey(nil)
	if err := trustKey(base64.StdEncoding.EncodeToString(pub2)); err != nil {
		t.Fatal(err)
	}
	node := key.NewNode().Public()
	a := meshPeerArgs{Name: "Study", Addr: testPutAddr(t), Key: nodeText(node), In: []string{"ssh"}}
	b, _ := json.Marshal(a)
	if r := f.commandAs(t, priv2, "mesh-peer", "macStudy01", string(b)); r.Code != 0 {
		t.Fatal(r)
	}
	if _, ok := meshPeerForNode(node); !ok {
		t.Fatal("the peer is not admitted")
	}
	if err := untrustKey(base64.StdEncoding.EncodeToString(pub2)); err != nil {
		t.Fatal(err)
	}
	if _, ok := meshPeerForNode(node); ok || len(activeMeshNodes()) != 0 {
		t.Fatal("an entry outlived its signer")
	}
	r := f.command(t, "mesh-key", "", "[]")
	if r.Code != 0 || !strings.Contains(r.Out, `"held":{}`) {
		t.Fatalf("an entry without a signer named as held: %+v", r)
	}
	if r := f.command(t, "mesh-peer", "macStudy01", string(b)); r.Code != 0 {
		t.Fatal(r)
	}
	if p, ok := meshPeerForNode(node); !ok || !p.by.Equal(f.pub) {
		t.Fatal("sent again by a pinned key, the entry does not count")
	}
}

func TestMeshCommandsAreTheTunnelsAlone(t *testing.T) {
	for _, kind := range []string{"mesh-key", "mesh-peer", "mesh-peers", "mesh-narrow", "mesh-links", "mesh-udp"} {
		if why := mailboxRefusal(consoleCmd{Kind: kind}); why != "tunnel-only" {
			t.Errorf("%s by the relay: %q", kind, why)
		}
		if delegatedKind(kind) {
			t.Errorf("%s may be signed by a delegated key", kind)
		}
	}
	f := newMeshFixture(t)
	has := false
	for _, c := range directCaps() {
		has = has || c == transport.CapMesh
	}
	if !has {
		t.Fatal("the hello does not name mesh")
	}
	t.Setenv(meshEnvVar, "off")
	for _, c := range directCaps() {
		if c == transport.CapMesh {
			t.Fatal("the hello names mesh with MON_MESH=off")
		}
	}
	if r := f.command(t, "mesh-key", "", "[]"); r.Error != "unsupported" {
		t.Fatalf("mesh-key with MON_MESH=off: %+v", r)
	}
}

// A peer's key opens the stream and nothing else this helper serves.
func TestMeshPeerDoor(t *testing.T) {
	f := newMeshFixture(t)
	node := key.NewNode().Public()
	f.peer(t, "macStudy01", meshPeerArgs{Name: "Study", Key: nodeText(node), In: []string{"ssh"}})
	call := func(method, path string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req.WithContext(transport.WithPeer(req.Context(), node)))
		return rec
	}
	for _, c := range []struct{ method, path string }{
		{"GET", "/v1/hello"}, {"GET", "/v1/snapshot"}, {"GET", "/v1/events"}, {"POST", "/v1/command"},
		{"GET", "/v1/files/file"}, {"GET", "/v1/pty/out?t=x"}, {"GET", meshStreamPath}, {"GET", putStreamPath},
	} {
		if rec := call(c.method, c.path, nil); rec.Code != http.StatusForbidden || errCodeOf(rec) != "not-allowed" {
			t.Errorf("%s %s as a peer: %d %s", c.method, c.path, rec.Code, rec.Body.String())
		}
	}
	up := map[string]string{"Upgrade": meshUpgrade}
	for _, route := range []string{"a b", agentID(), "macOne0001,macOne0001", "macOne0001,macTwo0001,macThr0001,macFou0001"} {
		up[meshRouteHeader] = route
		if rec := call("GET", meshStreamPath, up); rec.Code != http.StatusBadRequest || errCodeOf(rec) != "bad-route" {
			t.Errorf("route %q: %d %s", route, rec.Code, rec.Body.String())
		}
	}
	// Onward without the entry saying carry, and then with carrying off here.
	up[meshRouteHeader] = "macOther01"
	if rec := call("GET", meshStreamPath, up); rec.Code != http.StatusForbidden || errCodeOf(rec) != "not-allowed" {
		t.Fatalf("carried for a peer that may not ask: %d %s", rec.Code, rec.Body.String())
	}
	f.peer(t, "macStudy01", meshPeerArgs{Name: "Study", Key: nodeText(node), In: []string{"carry"}})
	if rec := call("GET", meshStreamPath, up); rec.Code != http.StatusForbidden || errCodeOf(rec) != "carry-off" {
		t.Fatalf("carried with the switch off: %d %s", rec.Code, rec.Body.String())
	}
	if err := setMeshCarry(true); err != nil {
		t.Fatal(err)
	}
	if rec := call("GET", meshStreamPath, up); rec.Code != http.StatusBadGateway || errCodeOf(rec) != "no-route" {
		t.Fatalf("carried to a computer this one holds no entry for: %d %s", rec.Code, rec.Body.String())
	}
	// A browser on the list is not a peer, and a key nobody named is nobody.
	for _, k := range []key.NodePublic{f.browser, key.NewNode().Public()} {
		req := httptest.NewRequest("GET", meshStreamPath, nil)
		req.Header.Set("Upgrade", meshUpgrade)
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req.WithContext(transport.WithPeer(req.Context(), k)))
		if rec.Code == http.StatusSwitchingProtocols || rec.Code == http.StatusOK {
			t.Fatalf("a stream for a key that is not a peer's: %d", rec.Code)
		}
	}
	meshStreams.Lock()
	n := meshStreams.n
	meshStreams.Unlock()
	if n != 0 {
		t.Fatalf("%d streams counted with none open", n)
	}
}

// open asks for a port as this machine's own command line would have the
// helper ask, and fails the test on a code other than want.
func (f *meshFixture) open(t *testing.T, dst string, via []string, svc, want string) (net.Conn, func()) {
	t.Helper()
	o, code := meshOpen(dst, via, svc)
	if code != want {
		if o != nil {
			o.conn.Close()
			o.release()
		}
		t.Fatalf("open %s %v %s: code %q, want %q", dst, via, svc, code, want)
	}
	if code != "" {
		return nil, nil
	}
	if !o.still() {
		t.Fatalf("open %s %v %s: opened on entries that are not held", dst, via, svc)
	}
	return o.conn, func() { o.conn.Close(); o.release() }
}

func echoes(t *testing.T, c net.Conn, word string) {
	t.Helper()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, word); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(word))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != word {
		t.Fatalf("back: %q %v", got, err)
	}
	c.SetDeadline(time.Time{})
}

func endsSoon(t *testing.T, c net.Conn, what string) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [1]byte
	if _, err := c.Read(b[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the stream outlived %s (%v)", what, err)
	}
}

// A port on another computer, straight there: given to the computer the
// entry names for it, and to no other service, console or key.
func TestMeshStreamGivesAPort(t *testing.T) {
	f := newMeshFixture(t)
	port, dead := echoPort(t), deadPort(t)
	svc := "tcp:" + strconv.Itoa(port)
	entry := meshPeerArgs{Name: "Other", Addr: testPutAddr(t), Key: f.dialKey(t, "macOther01"), ID: f.selfID(t),
		In: []string{svc, "tcp:" + strconv.Itoa(dead)}}
	if r := f.peer(t, "macOther01", entry); r.Code != 0 {
		t.Fatal(r)
	}
	c, done := f.open(t, "macOther01", nil, svc, "")
	echoes(t, c, "ping")
	// One side done writing is passed on, and the answer still arrives.
	io.WriteString(c, "last")
	c.(interface{ CloseWrite() error }).CloseWrite()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if rest, err := io.ReadAll(c); err != nil || string(rest) != "last" {
		t.Fatalf("after the half close: %q %v", rest, err)
	}
	done()

	f.open(t, "macOther01", nil, "tcp:"+strconv.Itoa(dead), "refused")
	f.open(t, "macOther01", nil, "tcp:1", "not-allowed")
	f.open(t, "macOther01", nil, "carry", "bad-service")
	f.open(t, "macNobody1", nil, svc, "unknown-peer")
	f.open(t, "macOther01", []string{agentID()}, svc, "bad-route")
	f.open(t, "macOther01", []string{"macNobody1"}, svc, "no-route")

	t.Setenv(consoleEnvVar, "0")
	f.open(t, "macOther01", nil, svc, "console-off")
	t.Setenv(consoleEnvVar, "1")

	// The computer that answers is not the one the entry names.
	other := entry
	other.ID = base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))
	if r := f.peer(t, "macOther01", other); r.Code != 0 {
		t.Fatal(r)
	}
	f.open(t, "macOther01", nil, svc, "bad-identity")
	// Without an address this machine may not dial it; without an identity
	// it could not tell who answered.
	noAddr := entry
	noAddr.Addr = ""
	f.peer(t, "macOther01", noAddr)
	f.open(t, "macOther01", nil, svc, "no-route")
	noID := entry
	noID.ID = ""
	f.peer(t, "macOther01", noID)
	f.open(t, "macOther01", nil, svc, "no-identity")
}

// What a stream stands on is looked at again while it runs.
func TestMeshStreamEndsWithItsGrounds(t *testing.T) {
	f := newMeshFixture(t)
	svc := "tcp:" + strconv.Itoa(echoPort(t))
	entry := meshPeerArgs{Name: "Other", Addr: testPutAddr(t), Key: f.dialKey(t, "macOther01"), ID: f.selfID(t), In: []string{svc}}
	start := func() (net.Conn, func()) {
		t.Helper()
		if r := f.peer(t, "macOther01", entry); r.Code != 0 {
			t.Fatal(r)
		}
		c, done := f.open(t, "macOther01", nil, svc, "")
		echoes(t, c, "ping")
		return c, done
	}
	// The entry changed: at once.
	c, done := start()
	less := entry
	less.In = nil
	f.peer(t, "macOther01", less)
	endsSoon(t, c, "its service being taken off the entry")
	done()
	// The console turned off: within a sweep.
	c, done = start()
	t.Setenv(consoleEnvVar, "0")
	endsSoon(t, c, "the console being turned off")
	done()
	t.Setenv(consoleEnvVar, "1")
	// The entry removed.
	c, done = start()
	f.command(t, "mesh-peers", "", "[]")
	endsSoon(t, c, "its entry")
	done()
	// The signer unpinned.
	pub2, _, _ := ed25519.GenerateKey(nil)
	trustKey(base64.StdEncoding.EncodeToString(pub2))
	c, done = start()
	if err := untrustKey(base64.StdEncoding.EncodeToString(f.pub)); err != nil {
		t.Fatal(err)
	}
	endsSoon(t, c, "the key that signed its entry")
	done()
	deadline := time.Now().Add(5 * time.Second)
	for {
		meshStreams.Lock()
		n, held := meshStreams.n, len(meshStreams.all)
		meshStreams.Unlock()
		if n == 0 && held == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d streams counted, %d tracked, with all ended", n, held)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A port reached through other helpers: each carries for the one before it,
// and the destination gives the port to the computer that asked, whoever
// brought the stream.
func TestMeshStreamCarried(t *testing.T) {
	f := newMeshFixture(t)
	svc := "tcp:" + strconv.Itoa(echoPort(t))
	addr := testPutAddr(t)
	// The destination: named by its identity, dialed by the carriers.
	if r := f.peer(t, "macOther01", meshPeerArgs{Name: "Other", Addr: addr, Key: f.dialKey(t, "macOther01"), ID: f.selfID(t), In: []string{svc}}); r.Code != 0 {
		t.Fatal(r)
	}
	// Two carriers: dialed, and at their doors allowed to ask carry.
	for _, a := range []string{"macCarry01", "macCarry02"} {
		if r := f.peer(t, a, meshPeerArgs{Name: a, Addr: addr, Key: f.dialKey(t, a), In: []string{"carry"}}); r.Code != 0 {
			t.Fatal(r)
		}
	}
	f.open(t, "macOther01", []string{"macCarry01"}, svc, "carry-off")
	if err := setMeshCarry(true); err != nil {
		t.Fatal(err)
	}
	c, done := f.open(t, "macOther01", []string{"macCarry01"}, svc, "")
	echoes(t, c, "one carrier")
	done()
	c, done = f.open(t, "macOther01", []string{"macCarry01", "macCarry02"}, svc, "")
	echoes(t, c, "two carriers")
	// Carrying turned off on the way: the stream ends within a sweep.
	if err := setMeshCarry(false); err != nil {
		t.Fatal(err)
	}
	endsSoon(t, c, "carrying being turned off")
	done()
	setMeshCarry(true)
	// A carrier that may not ask carry of the next is refused there, and
	// the refusal comes back to the one that asked.
	f.peer(t, "macCarry02", meshPeerArgs{Name: "macCarry02", Addr: addr, Key: f.dialKey(t, "macCarry02")})
	f.open(t, "macOther01", []string{"macCarry02", "macCarry01"}, svc, "not-allowed")
	// The destination does not give the port to a caller its entries do not
	// name, though a carrier it knows brought the stream.
	f.peer(t, "macOther01", meshPeerArgs{Name: "Other", Addr: addr, Key: f.dialKey(t, "macOther01"), ID: f.selfID(t)})
	f.open(t, "macOther01", []string{"macCarry01"}, svc, "not-allowed")
	// More carriers than a stream may cross.
	f.open(t, "macOther01", []string{"macCarry01", "macCarry02", "macCarry03", "macCarry04"}, svc, "bad-route")
}

// A client kept from an earlier stream whose tunnel is gone is replaced.
func TestMeshStaleClientReplaced(t *testing.T) {
	f := newMeshFixture(t)
	meshReusedWait = 200 * time.Millisecond
	svc := "tcp:" + strconv.Itoa(echoPort(t))
	f.peer(t, "macOther01", meshPeerArgs{Name: "Other", Addr: testPutAddr(t), Key: f.dialKey(t, "macOther01"), ID: f.selfID(t), In: []string{svc}})
	c, done := f.open(t, "macOther01", nil, svc, "")
	echoes(t, c, "first")
	done()
	f.mu.Lock()
	if len(f.tunnels) != 1 {
		f.mu.Unlock()
		t.Fatalf("%d clients made for one stream", len(f.tunnels))
	}
	f.tunnels[0].dead = true
	f.mu.Unlock()
	c, done = f.open(t, "macOther01", nil, svc, "")
	echoes(t, c, "second")
	done()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.tunnels) != 2 {
		t.Fatalf("%d clients after a stale one", len(f.tunnels))
	}
}

// One connection that does not form is not proof against a tunnel a stream
// is using: the client stays, and the stream with it. A second in a row is.
func TestMeshBusyClientKept(t *testing.T) {
	f := newMeshFixture(t)
	meshReusedWait = 200 * time.Millisecond
	svc := "tcp:" + strconv.Itoa(echoPort(t))
	f.peer(t, "macOther01", meshPeerArgs{Name: "Other", Addr: testPutAddr(t), Key: f.dialKey(t, "macOther01"), ID: f.selfID(t), In: []string{svc}})
	c, done := f.open(t, "macOther01", nil, svc, "")
	defer done()
	echoes(t, c, "in use")
	f.mu.Lock()
	f.tunnels[0].dead = true
	f.mu.Unlock()
	f.open(t, "macOther01", nil, svc, "unreachable")
	echoes(t, c, "still in use")
	f.mu.Lock()
	n := len(f.tunnels)
	f.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d clients: one slow connection replaced a tunnel in use", n)
	}
	// The second in a row: the tunnel is given up, the stream on it ends,
	// and a fresh client opens the port.
	c2, done2 := f.open(t, "macOther01", nil, svc, "")
	echoes(t, c2, "fresh")
	done2()
	endsSoon(t, c, "its tunnel being given up")
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.tunnels) != 2 {
		t.Fatalf("%d clients after two connections failed", len(f.tunnels))
	}
}

// A caller that has finished and a port that says nothing do not hold a
// stream for ever.
func TestMeshStreamDrainIsBounded(t *testing.T) {
	f := newMeshFixture(t)
	meshDrainIdle.Store(int64(200 * time.Millisecond))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	held := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		io.Copy(io.Discard, c)
		// Read to the end, and then silence: neither a byte nor a close.
		held <- c
	}()
	svc := "tcp:" + strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	f.peer(t, "macOther01", meshPeerArgs{Name: "Other", Addr: testPutAddr(t), Key: f.dialKey(t, "macOther01"), ID: f.selfID(t), In: []string{svc}})
	c, done := f.open(t, "macOther01", nil, svc, "")
	defer done()
	io.WriteString(c, "and that is all")
	c.(interface{ CloseWrite() error }).CloseWrite()
	endsSoon(t, c, "a port that says nothing")
	select {
	case l := <-held:
		l.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("the port was not told the caller had finished")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		meshStreams.Lock()
		n := meshStreams.n
		meshStreams.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d streams still counted", n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The road the page chose is the one a stream takes when the command line
// names none, and changing it ends nothing that is open.
func TestMeshDefaultRoad(t *testing.T) {
	needsPutSocket(t)
	f := newMeshFixture(t)
	if err := setMeshCarry(true); err != nil {
		t.Fatal(err)
	}
	svc := "tcp:" + strconv.Itoa(echoPort(t))
	addr := testPutAddr(t)
	dst := meshPeerArgs{Name: "Other", Addr: addr, Key: f.dialKey(t, "macOther01"), ID: f.selfID(t), In: []string{svc}, Via: []string{"macHop0001"}}
	f.peer(t, "macOther01", dst)
	f.peer(t, "macHop0001", meshPeerArgs{Name: "Hop", Addr: testPutAddr(t), Key: f.dialKey(t, "macHop0001"), In: []string{meshSvcCarry}})
	meshLocal.Lock()
	meshLocal.on = false
	meshLocal.Unlock()
	os.Chmod(filepath.Dir(meshSockPath()), 0o755)
	startMeshSocket()

	c, _, out := dialMesh(t, `{"op":"peers"}`)
	c.Close()
	if s := fmt.Sprint(out["peers"]); !strings.Contains(s, "via:[macHop0001]") {
		t.Fatalf("the command line is not told the road: %v", out)
	}
	c, r, out := dialMesh(t, `{"op":"open","agent":"macOther01","svc":"`+svc+`"}`)
	defer c.Close()
	if out["ok"] != true || out["route"] != "carried" {
		t.Fatalf("with no road named: %v", out)
	}
	c2, _, out2 := dialMesh(t, `{"op":"open","agent":"macOther01","svc":"`+svc+`","direct":true}`)
	c2.Close()
	if out2["ok"] != true || out2["route"] == "carried" {
		t.Fatalf("--direct: %v", out2)
	}
	// Another road and another name: the stream that is open goes on.
	dst.Via, dst.Name = nil, "Renamed"
	if res := f.peer(t, "macOther01", dst); res.Code != 0 {
		t.Fatal(res)
	}
	io.WriteString(c, "still here")
	c.(*net.UnixConn).CloseWrite()
	if got, err := io.ReadAll(r); err != nil || string(got) != "still here" {
		t.Fatalf("after the road changed: %q %v", got, err)
	}
	c3, _, out3 := dialMesh(t, `{"op":"open","agent":"macOther01","svc":"`+svc+`"}`)
	c3.Close()
	if out3["ok"] != true || out3["route"] == "carried" {
		t.Fatalf("after the road was taken away: %v", out3)
	}
}

// mesh-links: nothing at once, the measure a moment later, and none for a
// computer this one may not dial.
func TestMeshLinks(t *testing.T) {
	f := newMeshFixture(t)
	wasGap, wasWait := meshLinkGap, meshLinkWait
	meshLinkGap, meshLinkWait = time.Millisecond, 30*time.Millisecond
	t.Cleanup(func() {
		meshLinks.Lock()
		for len(meshLinks.busy) > 0 {
			meshLinks.Unlock()
			time.Sleep(5 * time.Millisecond)
			meshLinks.Lock()
		}
		meshLinkGap, meshLinkWait = wasGap, wasWait
		meshLinks.m, meshLinks.busy = nil, nil
		meshLinks.Unlock()
	})
	f.peer(t, "macOther01", meshPeerArgs{Name: "Other", Addr: testPutAddr(t), Key: f.dialKey(t, "macOther01")})
	f.peer(t, "macNoDial1", meshPeerArgs{Name: "No dial", Key: nodeText(key.NewNode().Public())})
	type answer struct {
		Links   map[string]meshLink `json:"links"`
		Pending []string            `json:"pending"`
	}
	ask := func() answer {
		t.Helper()
		r := f.command(t, "mesh-links", "", `["macOther01","macNoDial1","macNobody1","macOther01"]`)
		if r.Code != 0 {
			t.Fatal(r)
		}
		var a answer
		if err := json.Unmarshal([]byte(r.Out), &a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := ask()
	if len(a.Links) != 0 || len(a.Pending) != 1 || a.Pending[0] != "macOther01" {
		t.Fatalf("the first answer: %+v", a)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(a.Pending) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("never measured: %+v", a)
		}
		time.Sleep(10 * time.Millisecond)
		a = ask()
	}
	l := a.Links["macOther01"]
	if len(a.Links) != 1 || l.Ms != 12.3 || l.Road != "direct" || l.Err != "" || l.At == 0 {
		t.Fatalf("the measure: %+v", a)
	}
	if r := f.command(t, "mesh-links", "", `{"not":"a list"}`); r.Error != "bad-args" {
		t.Fatalf("bad arguments: %+v", r)
	}
	// A peer that answers nothing.
	meshLinks.Lock()
	delete(meshLinks.m, "macOther01")
	meshLinks.Unlock()
	meshForgetClients()
	f.mu.Lock()
	f.deadNext = true
	f.mu.Unlock()
	a = ask()
	deadline = time.Now().Add(5 * time.Second)
	for len(a.Pending) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("never given up: %+v", a)
		}
		time.Sleep(10 * time.Millisecond)
		a = ask()
	}
	if l := a.Links["macOther01"]; l.Err != "unreachable" || l.Ms != 0 || l.Road != "" {
		t.Fatalf("a peer that answers nothing: %+v", a)
	}
}

func TestMeshFind(t *testing.T) {
	peers := []meshWho{{Agent: "abc12345", Name: "Mac Studio"}, {Agent: "abd99999", Name: "mini"}, {Agent: "zzz00000", Name: "Mac Mini"}}
	for q, want := range map[string]string{
		"abc12345": "abc12345", "mac-studio": "abc12345", "MAC STUDIO": "abc12345", "mini": "abd99999",
		"zzz": "zzz00000", "mac-s": "abc12345",
	} {
		if p, err := meshFind(peers, q); err != nil || p.Agent != want {
			t.Errorf("%q: %v %v", q, p, err)
		}
	}
	for _, q := range []string{"mac", "ab", "", "nobody"} {
		if p, err := meshFind(peers, q); err == nil {
			t.Errorf("%q chose %v", q, p)
		}
	}
}

func dialMesh(t *testing.T, ask string) (net.Conn, *bufio.Reader, map[string]any) {
	t.Helper()
	c, err := sockDial(meshSockPath(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(30 * time.Second))
	io.WriteString(c, ask+"\n")
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil {
		t.Fatalf("%s: %v", ask, err)
	}
	var out map[string]any
	json.Unmarshal([]byte(line), &out)
	return c, r, out
}

// The socket a command line asks through: who is there, without an address
// or a key, and a port, the socket then being the stream.
// `peers` prints what the running helper answers, and what the files say
// where no helper answers.
func TestPeersAsksTheRunningHelper(t *testing.T) {
	needsPutSocket(t)
	f := newMeshFixture(t)
	f.peer(t, "macOther01", meshPeerArgs{Name: "Other", Addr: testPutAddr(t), Key: f.dialKey(t, "macOther01"), ID: f.selfID(t), In: []string{"ssh"}})
	if v := meshCLIView(); !v.OK || len(v.Peers) != 1 || v.Peers[0].Agent != "macOther01" {
		t.Fatalf("with no helper running: %+v", v)
	}
	os.Remove(meshSockPath())
	ln, _, err := sockListen(meshSockPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); os.Remove(meshSockPath()) })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			bufio.NewReader(c).ReadString('\n')
			io.WriteString(c, `{"ok":true,"self":{"agent":"me"},"peers":[{"agent":"fromTheHelper"}],"on":false,"off":true}`+"\n")
			c.Close()
		}
	}()
	if v := meshCLIView(); !v.OK || len(v.Peers) != 1 || v.Peers[0].Agent != "fromTheHelper" || !v.Off || v.On {
		t.Fatalf("with a helper answering: %+v", v)
	}
	ln.Close()
	os.Remove(meshSockPath())
	if v := meshCLIView(); !v.OK || len(v.Peers) != 1 || v.Peers[0].Agent != "macOther01" || v.Off {
		t.Fatalf("after the helper stopped: %+v", v)
	}
}

func TestMeshLocalSocket(t *testing.T) {
	needsPutSocket(t)
	f := newMeshFixture(t)
	svc := "tcp:" + strconv.Itoa(echoPort(t))
	addr := testPutAddr(t)
	f.peer(t, "macOther01", meshPeerArgs{Name: "Other", Addr: addr, Key: f.dialKey(t, "macOther01"), ID: f.selfID(t), In: []string{svc}})
	meshLocal.Lock()
	meshLocal.on = false
	meshLocal.Unlock()
	os.Chmod(filepath.Dir(meshSockPath()), 0o755)
	startMeshSocket()
	fi, err := os.Stat(meshSockPath())
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket %v %v", fi, err)
	}
	if di, _ := os.Stat(filepath.Dir(meshSockPath())); di.Mode().Perm() != 0o700 {
		t.Fatalf("directory %v", di.Mode())
	}
	c, _, out := dialMesh(t, `{"op":"peers"}`)
	c.Close()
	peers, _ := out["peers"].([]any)
	if out["ok"] != true || len(peers) != 1 || out["on"] != true || out["serving"] != true || out["carry"] != false {
		t.Fatalf("peers: %v", out)
	}
	if s := fmt.Sprint(out); strings.Contains(s, addr) || strings.Contains(s, "nodekey") || strings.Contains(s, f.selfID(t)) {
		t.Fatalf("an address or a key reached the command line: %v", out)
	}
	c, _, out = dialMesh(t, `{"op":"open","agent":"macNobody1","svc":"ssh"}`)
	c.Close()
	if out["ok"] != false || out["error"] != "unknown-peer" {
		t.Fatalf("open an unknown computer: %v", out)
	}
	c, _, out = dialMesh(t, `{"op":"fly"}`)
	c.Close()
	if out["error"] != "unknown-op" {
		t.Fatalf("unknown op: %v", out)
	}
	c, r, out := dialMesh(t, `{"op":"open","agent":"macOther01","svc":"`+svc+`"}`)
	defer c.Close()
	if out["ok"] != true || out["route"] != "direct" && out["route"] != "" {
		t.Fatalf("open: %v", out)
	}
	io.WriteString(c, "through the socket")
	c.(*net.UnixConn).CloseWrite()
	if got, err := io.ReadAll(r); err != nil || string(got) != "through the socket" {
		t.Fatalf("back: %q %v", got, err)
	}
}

// Two carriers over a real DERP: a port asked for through this machine's own
// door, straight and then carried (one process plays every computer).
func TestE2EMeshOverTailcat(t *testing.T) {
	if os.Getenv("MON_E2E") == "" {
		t.Skip("set MON_E2E=1 to run against a real DERP")
	}
	f := newMeshFixture(t)
	meshDial = func(addr string, priv key.NodePrivate) putTunnel {
		return realMeshDial(addr, priv)
	}
	state := filepath.Join(t.TempDir(), "state")
	page := key.NewNode().Public()
	tc, err := transport.StartTailcat(transport.TailcatConfig{
		StateDir: state,
		Port:     directPort,
		Allowed:  func() []key.NodePublic { return append([]key.NodePublic{page}, activeMeshNodes()...) },
		Handler:  f.h,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	setDirectAdmit(func(k key.NodePublic) {
		if !tc.Known(k) {
			tc.AddAllowed(k)
		}
	})
	t.Cleanup(func() { setDirectAdmit(nil) })
	svc := "tcp:" + strconv.Itoa(echoPort(t))
	if r := f.peer(t, "macOther01", meshPeerArgs{Name: "Other", Addr: tc.ConnBlob(), Key: f.dialKey(t, "macOther01"), ID: f.selfID(t), In: []string{svc}}); r.Code != 0 {
		t.Fatal(r)
	}
	if r := f.peer(t, "macCarry01", meshPeerArgs{Name: "Carry", Addr: tc.ConnBlob(), Key: f.dialKey(t, "macCarry01"), In: []string{"carry"}}); r.Code != 0 {
		t.Fatal(r)
	}
	setMeshCarry(true)
	t0 := time.Now()
	c, done := f.open(t, "macOther01", nil, svc, "")
	t.Logf("straight: open took %s", time.Since(t0))
	echoes(t, c, "straight there")
	done()
	t0 = time.Now()
	c, done = f.open(t, "macOther01", []string{"macCarry01"}, svc, "")
	t.Logf("carried: open took %s", time.Since(t0))
	echoes(t, c, "carried there")
	done()
}

// With the owner's passkey pinned, a browser's key keeps an entry or takes
// from it over the tunnel, and widens nothing: that comes in the policy,
// under the passkey's list (net.go).
func TestMeshPeerWidensNothingWithAPasskeyPinned(t *testing.T) {
	f := newMeshFixture(t)
	node, other := key.NewNode().Public(), key.NewNode().Public()
	addr := testPutAddr(t)
	entry := func(k key.NodePublic, in ...string) meshPeerArgs {
		return meshPeerArgs{Name: "Study", Addr: addr, Key: nodeText(k), In: in}
	}
	if r := f.peer(t, "macStudy01", entry(node, "ssh", "tcp:3000")); r.Code != 0 {
		t.Fatal(r)
	}
	pk := newP256Passkey(t, elliptic.P256())
	if err := pinPasskey(pk.line); err != nil {
		t.Fatal(err)
	}
	if r := f.peer(t, "macStudy01", entry(node, "ssh", "tcp:3000")); r.Code != 0 {
		t.Fatalf("the entry as it stands: %+v", r)
	}
	if r := f.peer(t, "macStudy01", entry(node, "ssh")); r.Code != 0 {
		t.Fatalf("a service taken off: %+v", r)
	}
	for what, r := range map[string]consoleResult{
		"a service put back": f.peer(t, "macStudy01", entry(node, "ssh", "tcp:3000")),
		"another key":        f.peer(t, "macStudy01", entry(other, "ssh")),
		"a new computer":     f.peer(t, "macOther01", entry(other, "ssh")),
	} {
		if r.Code == 0 || r.Error != "needs-passkey" {
			t.Errorf("%s: %+v", what, r)
		}
	}
	if p, ok := meshPeerByAgent("macStudy01"); !ok || strings.Join(p.In, ",") != "ssh" || len(meshPeers()) != 1 {
		t.Fatalf("held afterwards: %+v", meshPeers())
	}
	if r := f.command(t, "mesh-peer", "macStudy01", ""); r.Code != 0 || len(meshPeers()) != 0 {
		t.Fatalf("the entry removed: %+v", r)
	}
}
