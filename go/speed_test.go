package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"subnsubmonitor/transport"

	"tailscale.com/types/key"
)

func speedCall(t *testing.T, h http.Handler, peer *key.NodePublic, method, target string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	if peer != nil {
		req = req.WithContext(transport.WithPeer(req.Context(), *peer))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// A browser on the list: a round trip, the bytes it asked for, and its
// upload counted.
func TestSpeedEndpoints(t *testing.T) {
	f := newFilesFixture(t)
	rec := speedCall(t, f.h, &f.peer, "GET", "/v1/speed/ping", nil)
	if rec.Code != 200 || rec.Body.String() != "{}" {
		t.Fatalf("ping: %d %q", rec.Code, rec.Body.String())
	}
	rec = speedCall(t, f.h, &f.peer, "GET", "/v1/speed/down?n=200000", nil)
	if rec.Code != 200 || rec.Body.Len() != 200000 || rec.Header().Get("Content-Length") != "200000" {
		t.Fatalf("down: %d %d", rec.Code, rec.Body.Len())
	}
	// Past the buffer's end it goes round again.
	rec = speedCall(t, f.h, &f.peer, "GET", "/v1/speed/down?n="+strconv.Itoa(speedBufSize*2+5), nil)
	if rec.Code != 200 || rec.Body.Len() != speedBufSize*2+5 {
		t.Fatalf("down past the buffer: %d %d", rec.Code, rec.Body.Len())
	}
	for _, q := range []string{"", "n=-1", "n=x", "n=" + strconv.FormatInt(speedDownMax+1, 10)} {
		if rec := speedCall(t, f.h, &f.peer, "GET", "/v1/speed/down?"+q, nil); rec.Code != 400 || errCodeOf(rec) != "bad-args" {
			t.Errorf("down %q: %d %s", q, rec.Code, rec.Body.String())
		}
	}
	rec = speedCall(t, f.h, &f.peer, "POST", "/v1/speed/up?n=70000", make([]byte, 70000))
	var got struct {
		N  int64   `json:"n"`
		Ms float64 `json:"ms"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.N != 70000 {
		t.Fatalf("up: %d %s", rec.Code, rec.Body.String())
	}
	// The wrong method on each.
	for _, c := range []struct{ m, p string }{{"POST", "/v1/speed/ping"}, {"POST", "/v1/speed/down?n=1"}, {"GET", "/v1/speed/up"}} {
		if rec := speedCall(t, f.h, &f.peer, c.m, c.p, nil); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: %d", c.m, c.p, rec.Code)
		}
	}
	// The hello names it to a browser on the list.
	rec = speedCall(t, f.h, &f.peer, "GET", "/v1/hello", nil)
	fr, _ := transport.Decode(rec.Body.Bytes())
	var hello transport.Hello
	json.Unmarshal(fr.Body, &hello)
	if !containsStr(hello.Caps, transport.CapSpeed) || !containsStr(hello.Caps, transport.CapSpeedPeer) || !containsStr(hello.Caps, transport.CapSpeedNet) {
		t.Fatalf("hello caps: %v", hello.Caps)
	}
}

// A key that is let in but not on the list — a portable copy — is not
// given the bytes.
func TestSpeedNotForEveryKey(t *testing.T) {
	f := newFilesFixture(t)
	stranger := key.NewNode().Public()
	h := newDirectHandler()
	if rec := speedCall(t, h, &stranger, "GET", "/v1/speed/ping", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("a key not on the list: %d", rec.Code)
	}
	_ = f
}

func signSpeedGrant(f *filesFixture, node key.NodePublic, roots ...string) grantCert {
	now := time.Now()
	c := grantCert{V: 1, ID: newGrantID(), Agent: agentID(), NK: node.String(), Caps: "speed", Roots: roots,
		IAT: now.Unix(), EXP: now.Add(15 * time.Minute).Unix()}
	c.By = base64.StdEncoding.EncodeToString(f.priv.Public().(ed25519.PublicKey))
	c.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(f.priv, grantSigningInput(c)))
	return c
}

// A grant to measure names no path and reaches the Speed tab's three and
// nothing of the files; a grant to read reaches none of the three.
func TestSpeedGrantDoor(t *testing.T) {
	f := newGrantFixture(t)
	node := key.NewNode().Public()
	if r := f.enrol(t, signSpeedGrant(f, node, f.home)); r.Error != "bad-grant" {
		t.Fatalf("a speed grant naming a path: %+v", r)
	}
	g := signSpeedGrant(f, node)
	if r := f.enrol(t, g); r.Code != 0 {
		t.Fatalf("a speed grant: %+v", r)
	}
	if !containsKey(activeGrantNodes(), node) {
		t.Fatal("a speed grant does not let its key in")
	}
	if rec := f.grantCall(t, node, "GET", "/v1/speed/ping", nil); rec.Code != 200 {
		t.Fatalf("ping under a speed grant: %d %s", rec.Code, rec.Body.String())
	}
	rec := speedCall(t, f.h, &node, "GET", "/v1/speed/down?n=1000", nil)
	if rec.Code != 200 || rec.Body.Len() != 1000 {
		t.Fatalf("down under a speed grant: %d %d", rec.Code, rec.Body.Len())
	}
	if rec := speedCall(t, f.h, &node, "POST", "/v1/speed/up", make([]byte, 999)); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"n":999`) {
		t.Fatalf("up under a speed grant: %d %s", rec.Code, rec.Body.String())
	}
	for _, p := range []string{"/v1/files/grant/open", "/v1/files/grant/walk"} {
		rec := f.grantCall(t, node, "POST", p, map[string]string{"id": g.ID, "path": f.home, "in": f.home})
		if rec.Code != http.StatusForbidden || errCodeOf(rec) != "not-allowed" {
			t.Errorf("%s under a speed grant: %d %s", p, rec.Code, rec.Body.String())
		}
	}
	for _, c := range []struct{ m, p string }{{"GET", "/v1/snapshot"}, {"POST", "/v1/files/put?s=x&o=0"}, {"GET", "/v1/music"}} {
		if rec := f.grantCall(t, node, c.m, c.p, nil); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s under a speed grant: %d", c.m, c.p, rec.Code)
		}
	}
	// It ends itself.
	if rec := f.grantCall(t, node, "POST", "/v1/files/grant/done", map[string]string{"id": g.ID}); rec.Code != 200 {
		t.Fatalf("done: %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.grantCall(t, node, "GET", "/v1/speed/ping", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("ping after its grant ended: %d", rec.Code)
	}

	// A copy's grant measures nothing.
	reader := key.NewNode().Public()
	if r := f.enrol(t, f.grantFor(reader, f.home)); r.Code != 0 {
		t.Fatal(r)
	}
	if rec := f.grantCall(t, reader, "GET", "/v1/speed/ping", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("ping under a copy's grant: %d", rec.Code)
	}
}

// The grant's bytes with no root: the count, then nothing (monitor.js
// speedGrant signs the same).
func TestSpeedGrantSigningInput(t *testing.T) {
	c := grantCert{ID: "0123456789abcdef", Agent: "ag", NK: "nodekey:00", Caps: "speed", IAT: 1, EXP: 2, By: "BY"}
	want := "mon-grant-v1\n16:0123456789abcdef\n2:ag\n10:nodekey:00\n5:speed\n1:0\n1:1\n1:2\n2:BY\n"
	if got := string(grantSigningInput(c)); got != want {
		t.Fatalf("signing input\n got %q\nwant %q", got, want)
	}
	// Kept and read back, an empty list stays a grant.
	c.V, c.Sig = 1, base64.StdEncoding.EncodeToString(make([]byte, 64))
	c.Agent, c.NK = "agent-1", key.NewNode().Public().String()
	c.By = base64.StdEncoding.EncodeToString(make([]byte, 32))
	b, _ := json.Marshal(c)
	if _, ok := parseGrantCert(string(b)); !ok {
		t.Fatalf("a kept speed grant does not read back: %s", b)
	}
}

// speedRoad is A's tunnel inside a test: a real server, so a download
// streams as it would, every request as from the measurement's key.
type speedRoad struct {
	srv *httptest.Server
	hc  *http.Client
}

func newSpeedRoad(h http.Handler, peer key.NodePublic) *speedRoad {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(transport.WithPeer(r.Context(), peer)))
	}))
	addr := srv.Listener.Addr().String()
	return &speedRoad{srv: srv, hc: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
	}}}
}
func (s *speedRoad) HTTP() *http.Client               { return s.hc }
func (s *speedRoad) Route(ctx context.Context) string { return "direct" }
func (s *speedRoad) Close()                           { s.hc.CloseIdleConnections(); s.srv.Close() }

func speedReset() {
	speedJobs.Lock()
	for _, j := range speedJobs.m {
		j.mu.Lock()
		if j.cancel != nil {
			j.cancel()
		}
		j.mu.Unlock()
	}
	speedJobs.m = map[string]*speedJob{}
	speedJobs.Unlock()
}

func speedStatus(t *testing.T, f *filesFixture, job string) speedView {
	t.Helper()
	r := f.command(t, f.peer, "speed-status", map[string]string{"job": job})
	var v speedView
	if r.Code != 0 || json.Unmarshal([]byte(r.Out), &v) != nil {
		t.Fatalf("speed-status: %+v", r)
	}
	return v
}

// B measures the road to A: a key, a grant for it on A, the run — and the
// grant is over when it is.
func TestSpeedPeerRun(t *testing.T) {
	f := newGrantFixture(t)
	speedReset()
	oldDial, oldSelf, oldSec := speedDialA, fetchSelf, speedSecond
	t.Cleanup(func() { speedReset(); speedDialA, fetchSelf, speedSecond = oldDial, oldSelf, oldSec })
	speedSecond = testSlow(60 * time.Millisecond)
	fetchSelf = func() string { return "the-other-machine" }
	var dialled fetchFrom
	speedDialA = func(ctx context.Context, from fetchFrom, priv key.NodePrivate) (fetchRoad, string) {
		dialled = from
		return newSpeedRoad(f.h, priv.Public()), "tailcat"
	}

	r := f.command(t, f.peer, "speed-key", map[string]string{"job": "job-0001"})
	var k struct {
		Pub string `json:"pub"`
	}
	if r.Code != 0 || json.Unmarshal([]byte(r.Out), &k) != nil {
		t.Fatalf("speed-key: %+v", r)
	}
	node, ok := exactNodeKey(k.Pub)
	if !ok {
		t.Fatalf("speed-key answered %q", k.Pub)
	}
	// The same job again is the same key.
	if r := f.command(t, f.peer, "speed-key", map[string]string{"job": "job-0001"}); !strings.Contains(r.Out, k.Pub) {
		t.Fatalf("speed-key again: %+v", r)
	}
	g := signSpeedGrant(f, node)
	if r := f.enrol(t, g); r.Code != 0 {
		t.Fatal(r)
	}
	run := map[string]any{"job": "job-0001", "grant": g.ID, "secs": 3,
		"from": map[string]any{"agent": agentID(), "addr": "tcTESTADDRESSFORAGRANT00"}}
	if r := f.command(t, f.peer, "speed-run", run); r.Code != 0 {
		t.Fatalf("speed-run: %+v", r)
	}
	// One at a time.
	f.command(t, f.peer, "speed-key", map[string]string{"job": "job-0002"})
	run2 := map[string]any{"job": "job-0002", "grant": g.ID, "from": map[string]any{"agent": agentID(), "addr": "tcTESTADDRESSFORAGRANT00"}}
	if r := f.command(t, f.peer, "speed-run", run2); r.Error != "busy" {
		t.Fatalf("a second measurement at once: %+v", r)
	}
	var v speedView
	filesWaitFor(t, "the measurement to end", func() bool {
		v = speedStatus(t, f, "job-0001")
		return speedFinished(v.St)
	})
	if v.St != "done" || v.Down <= 0 || v.Up <= 0 || v.Ping <= 0 || v.Road != "tailcat" || v.Route != "direct" {
		t.Fatalf("finished: %+v", v)
	}
	// The round trips: idle, and read while each way ran full.
	if v.DlLat <= 0 || v.UlLat <= 0 || len(v.Rtts) != speedPings-speedPingsSkip || len(v.DlRtts) == 0 || len(v.UlRtts) == 0 {
		t.Fatalf("round trips: %+v", v)
	}
	if dialled.Agent != agentID() || dialled.Addr != "tcTESTADDRESSFORAGRANT00" {
		t.Fatalf("dialled %+v", dialled)
	}
	if containsKey(activeGrantNodes(), node) {
		t.Fatal("the grant outlived the measurement")
	}
	// Forgotten on asking.
	if r := f.command(t, f.peer, "speed-stop", map[string]any{"job": "job-0001", "forget": true}); r.Code != 0 {
		t.Fatal(r)
	}
	if r := f.command(t, f.peer, "speed-status", map[string]string{"job": "job-0001"}); r.Error != "no-job" {
		t.Fatalf("status of a forgotten one: %+v", r)
	}
}

// The other machine answering at the address, or none: said, not measured.
func TestSpeedPeerWrongMachine(t *testing.T) {
	f := newGrantFixture(t)
	speedReset()
	oldDial, oldSelf := speedDialA, fetchSelf
	t.Cleanup(func() { speedReset(); speedDialA, fetchSelf = oldDial, oldSelf })
	fetchSelf = func() string { return "the-other-machine" }
	speedDialA = func(ctx context.Context, from fetchFrom, priv key.NodePrivate) (fetchRoad, string) {
		return newSpeedRoad(f.h, priv.Public()), "tailcat"
	}
	r := f.command(t, f.peer, "speed-key", map[string]string{"job": "job-0003"})
	var k struct {
		Pub string `json:"pub"`
	}
	json.Unmarshal([]byte(r.Out), &k)
	node, _ := exactNodeKey(k.Pub)
	g := signSpeedGrant(f, node)
	f.enrol(t, g)
	run := map[string]any{"job": "job-0003", "grant": g.ID, "from": map[string]any{"agent": "someone-else", "addr": "tcTESTADDRESSFORAGRANT00"}}
	if r := f.command(t, f.peer, "speed-run", run); r.Code != 0 {
		t.Fatal(r)
	}
	var v speedView
	filesWaitFor(t, "the measurement to end", func() bool {
		v = speedStatus(t, f, "job-0003")
		return speedFinished(v.St)
	})
	if v.St != "err" || v.Err != "wrong-machine" {
		t.Fatalf("another machine at the address: %+v", v)
	}
	// Measuring itself, and nonsense, are refused before anything runs.
	for _, from := range []map[string]any{
		{"agent": "the-other-machine", "addr": "tcTESTADDRESSFORAGRANT00"},
		{"agent": agentID(), "addr": "not an address"},
		{"agent": agentID()},
	} {
		f.command(t, f.peer, "speed-key", map[string]string{"job": "job-0004"})
		if r := f.command(t, f.peer, "speed-run", map[string]any{"job": "job-0004", "grant": g.ID, "from": from}); r.Error != "bad-args" {
			t.Errorf("from %v: %+v", from, r)
		}
	}
}

// A download that breaks off before the seconds are up is no measurement,
// whatever came before the break.
func TestSpeedPeerBrokenDownload(t *testing.T) {
	f := newGrantFixture(t)
	speedReset()
	oldDial, oldSelf, oldSec := speedDialA, fetchSelf, speedSecond
	t.Cleanup(func() { speedReset(); speedDialA, fetchSelf, speedSecond = oldDial, oldSelf, oldSec })
	speedSecond = testSlow(60 * time.Millisecond)
	fetchSelf = func() string { return "the-other-machine" }
	speedDialA = func(ctx context.Context, from fetchFrom, priv key.NodePrivate) (fetchRoad, string) {
		cut := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/speed/down" {
				f.h.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(1<<20))
			w.Write(make([]byte, 100<<10))
			http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		})
		return newSpeedRoad(cut, priv.Public()), "tailcat"
	}
	r := f.command(t, f.peer, "speed-key", map[string]string{"job": "job-0005"})
	var k struct {
		Pub string `json:"pub"`
	}
	json.Unmarshal([]byte(r.Out), &k)
	node, _ := exactNodeKey(k.Pub)
	g := signSpeedGrant(f, node)
	f.enrol(t, g)
	run := map[string]any{"job": "job-0005", "grant": g.ID, "secs": 3, "from": map[string]any{"agent": agentID(), "addr": "tcTESTADDRESSFORAGRANT00"}}
	if r := f.command(t, f.peer, "speed-run", run); r.Code != 0 {
		t.Fatal(r)
	}
	var v speedView
	filesWaitFor(t, "the measurement to end", func() bool {
		v = speedStatus(t, f, "job-0005")
		return speedFinished(v.St)
	})
	if v.St != "err" || v.Err != "unreachable" || v.Down != 0 {
		t.Fatalf("a download cut short: %+v", v)
	}
}

// With the console off a grant already given moves nothing; a browser on
// the list still measures.
func TestSpeedGrantFollowsTheConsole(t *testing.T) {
	f := newGrantFixture(t)
	node := key.NewNode().Public()
	if r := f.enrol(t, signSpeedGrant(f, node)); r.Code != 0 {
		t.Fatal(r)
	}
	if rec := f.grantCall(t, node, "GET", "/v1/speed/ping", nil); rec.Code != 200 {
		t.Fatalf("ping under a speed grant: %d", rec.Code)
	}
	t.Setenv("MON_CONSOLE", "0")
	for _, c := range []struct{ m, p string }{{"GET", "/v1/speed/ping"}, {"GET", "/v1/speed/down?n=10"}, {"POST", "/v1/speed/up"}} {
		if rec := f.grantCall(t, node, c.m, c.p, nil); rec.Code == 200 {
			t.Errorf("%s %s under a grant with the console off: %d", c.m, c.p, rec.Code)
		}
	}
	if rec := speedCall(t, f.h, &f.peer, "GET", "/v1/speed/ping", nil); rec.Code != 200 {
		t.Fatalf("a browser on the list with the console off: %d", rec.Code)
	}
}

// Each write of a download is given a deadline, never past its end.
func TestSpeedWriteDeadlines(t *testing.T) {
	var ds []time.Time
	t0 := time.Now()
	speedWrite(io.Discard, 300000, func(d time.Time) { ds = append(ds, d) })
	if len(ds) != 5 {
		t.Fatalf("%d deadlines for five writes", len(ds))
	}
	for _, d := range ds {
		if d.Before(t0) || d.After(time.Now().Add(speedStall)) {
			t.Fatalf("deadline %v", d.Sub(t0))
		}
	}
}

func TestSpeedLatency(t *testing.T) {
	mid, jit := speedLatency([]float64{10, 12, 11, 30, 10})
	if mid != 11 || jit < 10 || jit > 10.5 {
		t.Fatalf("mid %v jit %v", mid, jit)
	}
	if mid, jit := speedLatency(nil); mid != 0 || jit != 0 {
		t.Fatal("nothing measured")
	}
}

// A piece is credited after the first second only with its share of the
// time it was under way after it.
func TestSpeedMeterShare(t *testing.T) {
	t0 := time.Unix(1000, 0)
	m := &speedMeter{t0: t0, warm: t0.Add(time.Second)}
	m.piece(t0.Add(500*time.Millisecond), t0.Add(1500*time.Millisecond), 1000) // half after
	m.piece(t0.Add(100*time.Millisecond), t0.Add(900*time.Millisecond), 1000)  // none after
	m.piece(t0.Add(2*time.Second), t0.Add(3*time.Second), 1000)                // all after
	if m.got.Load() != 3000 || m.part.Load() != 1500 {
		t.Fatalf("got %d, part %d", m.got.Load(), m.part.Load())
	}
}

var _ = io.Discard

// fakeSpeedTickets counts, for each fake speed test by its address, the
// requests that carried a ticket and those that did not.
var fakeSpeedTickets sync.Map

// speedTicketsAt is how many requests a fake speed test got with a ticket,
// and how many without.
func speedTicketsAt(srv *httptest.Server) (with, without int64) {
	c, ok := fakeSpeedTickets.Load(strings.TrimPrefix(srv.URL, "http://"))
	if !ok {
		return 0, 0
	}
	return c.(*[2]atomic.Int64)[0].Load(), c.(*[2]atomic.Int64)[1].Load()
}

// fakeCloudflare answers as speed.cloudflare.com does, for the paths a
// measurement to the internet uses: a trace, downloads, uploads, each with
// Cloudflare's server timing.
func fakeCloudflare(t *testing.T, down func(w http.ResponseWriter, n int)) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	upBytes := new(atomic.Int64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Which requests came with a ticket for our own test (speedTicketsAt).
		c, _ := fakeSpeedTickets.LoadOrStore(r.Host, new([2]atomic.Int64))
		if r.Header.Get(speedNetTicketHeader) != "" {
			c.(*[2]atomic.Int64)[0].Add(1)
		} else {
			c.(*[2]atomic.Int64)[1].Add(1)
		}
		w.Header().Add("Server-Timing", "cfSpeedEdge;dur=1, cfSpeedWorker;dur=2")
		w.Header().Add("Server-Timing", `cfL4;desc="?proto=TCP&rtt=1200&min_rtt=900&rtt_var=300&sent=40&recv=6&lost=0&retrans=2&sent_bytes=2859"`)
		switch r.URL.Path {
		case "/cdn-cgi/trace":
			io.WriteString(w, "fl=1\nh=speed.cloudflare.com\nip=203.0.113.9\ncolo=SJC\nloc=US\nhttp=http/1.1\n")
		case "/__down":
			n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
			down(w, n)
		case "/__up":
			b, _ := io.Copy(io.Discard, r.Body)
			upBytes.Add(b)
		default:
			http.NotFound(w, r)
		}
	}))
	// The count is this server's own: an address is used again by a later one.
	fakeSpeedTickets.Delete(strings.TrimPrefix(srv.URL, "http://"))
	t.Cleanup(srv.Close)
	return srv, upBytes
}

// This machine measures its own road to the internet: where it lands, the
// round trip idle and under load, each direction, the TCP connection —
// and never the address the trace said.
func TestSpeedNetRun(t *testing.T) {
	f := newGrantFixture(t)
	speedReset()
	oldBase, oldSec := speedNetBase, speedSecond
	t.Cleanup(func() { speedReset(); speedNetBase, speedSecond = oldBase, oldSec })
	speedSecond = testSlow(150 * time.Millisecond)
	srv, up := fakeCloudflare(t, func(w http.ResponseWriter, n int) {
		w.Header().Set("Content-Length", strconv.Itoa(n))
		buf := make([]byte, 32<<10)
		for n > 0 {
			k := min(n, len(buf))
			if _, err := w.Write(buf[:k]); err != nil {
				return
			}
			n -= k
		}
	})
	speedNetBase = srv.URL

	if r := f.command(t, f.peer, "speed-net", map[string]any{"job": "net-0001", "secs": 3}); r.Code != 0 {
		t.Fatalf("speed-net: %+v", r)
	}
	// One at a time, and a job id is used once.
	if r := f.command(t, f.peer, "speed-net", map[string]any{"job": "net-0002"}); r.Error != "busy" {
		t.Fatalf("a second measurement at once: %+v", r)
	}
	if r := f.command(t, f.peer, "speed-key", map[string]string{"job": "net-0001"}); r.Error != "busy" {
		t.Fatalf("a key for a measurement to the internet: %+v", r)
	}
	var v speedView
	filesWaitFor(t, "the measurement to end", func() bool {
		v = speedStatus(t, f, "net-0001")
		return speedFinished(v.St)
	})
	if v.St != "done" || !v.Net || v.Colo != "SJC" || v.Cc != "US" || v.Down <= 0 || v.Up <= 0 || v.Ping <= 0 {
		t.Fatalf("finished: %+v", v)
	}
	if v.DlLat <= 0 || v.UlLat <= 0 || len(v.Rtts) == 0 || len(v.DlRtts) == 0 || len(v.UlRtts) == 0 {
		t.Fatalf("no round trip under load: %+v", v)
	}
	if v.TCP == nil || v.TCP.Rtt != 1200 || v.TCP.Min != 900 || v.TCP.Retrans != 2 || v.TCP.Sent != 40 {
		t.Fatalf("tcp %+v", v.TCP)
	}
	if up.Load() <= 0 {
		t.Fatal("nothing went up")
	}
	r := f.command(t, f.peer, "speed-status", map[string]string{"job": "net-0001"})
	if strings.Contains(r.Out, "203.0.113.9") {
		t.Fatalf("the address was kept: %s", r.Out)
	}
	// After it, another may go.
	if r := f.command(t, f.peer, "speed-net", map[string]any{"job": "net-0003", "secs": 3}); r.Code != 0 {
		t.Fatalf("speed-net after the first: %+v", r)
	}
	if r := f.command(t, f.peer, "speed-stop", map[string]string{"job": "net-0003"}); r.Code != 0 {
		t.Fatal(r)
	}
	filesWaitFor(t, "the stopped one to end", func() bool {
		v = speedStatus(t, f, "net-0003")
		return speedFinished(v.St)
	})
	if v.St != "stopped" {
		t.Fatalf("stopped: %+v", v)
	}
}

// Cloudflare saying no is said as such.
func TestSpeedNetRefused(t *testing.T) {
	f := newGrantFixture(t)
	speedReset()
	oldBase, oldSec := speedNetBase, speedSecond
	t.Cleanup(func() { speedReset(); speedNetBase, speedSecond = oldBase, oldSec })
	speedSecond = testSlow(100 * time.Millisecond)
	srv, _ := fakeCloudflare(t, func(w http.ResponseWriter, n int) {
		if n == 0 {
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
	})
	speedNetBase = srv.URL
	if r := f.command(t, f.peer, "speed-net", map[string]any{"job": "net-0004", "secs": 3}); r.Code != 0 {
		t.Fatalf("speed-net: %+v", r)
	}
	var v speedView
	filesWaitFor(t, "the measurement to end", func() bool {
		v = speedStatus(t, f, "net-0004")
		return speedFinished(v.St)
	})
	if v.St != "err" || v.Err != "net-refused" {
		t.Fatalf("refused: %+v", v)
	}
	// It said no wait: none is told.
	if v.Retry != 0 {
		t.Fatalf("a wait nobody asked for: %+v", v)
	}
}

// Cloudflare saying for how long is told with the refusal: the seconds
// still to go, and only with a refusal.
func TestSpeedNetRefusedWait(t *testing.T) {
	f := newGrantFixture(t)
	speedReset()
	oldBase, oldSec := speedNetBase, speedSecond
	t.Cleanup(func() { speedReset(); speedNetBase, speedSecond = oldBase, oldSec })
	speedSecond = testSlow(100 * time.Millisecond)
	srv, _ := fakeCloudflare(t, func(w http.ResponseWriter, n int) {
		if n == 0 {
			return
		}
		w.Header().Set("Retry-After", "3280")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	speedNetBase = srv.URL
	if r := f.command(t, f.peer, "speed-net", map[string]any{"job": "net-0005", "secs": 3}); r.Code != 0 {
		t.Fatalf("speed-net: %+v", r)
	}
	var v speedView
	filesWaitFor(t, "the measurement to end", func() bool {
		v = speedStatus(t, f, "net-0005")
		return speedFinished(v.St)
	})
	if v.St != "err" || v.Err != "net-refused" {
		t.Fatalf("refused: %+v", v)
	}
	if v.Retry <= 3280-120 || v.Retry > 3280 {
		t.Fatalf("the wait told: %d", v.Retry)
	}
	// Counted when asked: a wait that is over is no longer told.
	speedJobs.Lock()
	j := speedJobs.m["net-0005"]
	speedJobs.Unlock()
	if j == nil {
		t.Fatal("the job is gone")
	}
	j.set(func(j *speedJob) { j.again = time.Now().Add(-time.Second) })
	if v = speedStatus(t, f, "net-0005"); v.Retry != 0 {
		t.Fatalf("a wait already over: %+v", v)
	}
	// And never more than a day is told.
	j.set(func(j *speedJob) { j.again = time.Now().Add(48 * time.Hour) })
	if v = speedStatus(t, f, "net-0005"); v.Retry != 86400 {
		t.Fatalf("more than a day: %+v", v)
	}
}

// A ticket as the relay makes one (monitor-worker/src/speedticket.js); the
// fake tests here do not open it.
const testSpeedTicket = "st1.1900000000.AAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

// fakeSpeedRelay is the relay as a helper asking for a ticket meets it.
type fakeSpeedRelay struct {
	srv *httptest.Server
	// How often it was asked, and how often as a machine asks: POST, for
	// this machine, under its token, signed.
	asked, proper atomic.Int64
	// What it answers: 0 a ticket, else that status (with Retry-After, where
	// retry says one); once401 has the first answer be a 401.
	status  atomic.Int64
	retry   atomic.Value
	ticket  atomic.Value
	once401 atomic.Bool
}

func newFakeSpeedRelay(t *testing.T) *fakeSpeedRelay {
	t.Helper()
	f := &fakeSpeedRelay{}
	f.retry.Store("")
	f.ticket.Store(testSpeedTicket)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.asked.Add(1)
		if r.URL.Path == "/speed-ticket" && r.Method == http.MethodPost && r.URL.Query().Get("agent") == agentID() &&
			r.Header.Get("Authorization") == "Bearer tok-speed" && r.Header.Get(relaySigHeader) != "" && r.Header.Get(relayAgentHeader) == agentID() {
			f.proper.Add(1)
		}
		if f.once401.CompareAndSwap(true, false) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if st := int(f.status.Load()); st != 0 {
			if ra := f.retry.Load().(string); ra != "" {
				w.Header().Set("Retry-After", ra)
			}
			w.WriteHeader(st)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"ticket": f.ticket.Load().(string), "secs": 150})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// speedNetFallback is a helper on our relay, with Cloudflare's test at cf
// and ours at own, and a relay that gives tickets; all put back when the
// test ends.
func speedNetFallback(t *testing.T, cf, own string) *fakeSpeedRelay {
	t.Helper()
	oldBase, oldOwn, oldRelay, oldSec, oldAt := speedNetBase, speedNetOwn, connectRelay, speedSecond, speedNetRelayAt.Load()
	t.Cleanup(func() {
		speedReset()
		speedNetBase, speedNetOwn, connectRelay, speedSecond = oldBase, oldOwn, oldRelay, oldSec
		speedNetRelayAt.Store(oldAt)
	})
	speedNetBase, speedNetOwn, connectRelay = cf, own, officialRelay
	speedSecond = testSlow(100 * time.Millisecond)
	relay := newFakeSpeedRelay(t)
	tok := &tokenBox{}
	tok.set("tok-speed")
	speedNetRelay(relay.srv.URL+"/", tok)
	return relay
}

// speedNetRefuser is Cloudflare's test turning every download away, with
// the wait it asks for.
func speedNetRefuser(t *testing.T, wait string) (*httptest.Server, *atomic.Int64) {
	return fakeCloudflare(t, func(w http.ResponseWriter, n int) {
		if n == 0 {
			return
		}
		if wait != "" {
			w.Header().Set("Retry-After", wait)
		}
		w.WriteHeader(http.StatusTooManyRequests)
	})
}

func speedNetServing(t *testing.T) (*httptest.Server, *atomic.Int64) {
	return fakeCloudflare(t, func(w http.ResponseWriter, n int) {
		w.Header().Set("Content-Length", strconv.Itoa(n))
		buf := make([]byte, 32<<10)
		for n > 0 {
			k := min(n, len(buf))
			if _, err := w.Write(buf[:k]); err != nil {
				return
			}
			n -= k
		}
	})
}

func speedNetEnd(t *testing.T, f *filesFixture, job string) speedView {
	t.Helper()
	if r := f.command(t, f.peer, "speed-net", map[string]any{"job": job, "secs": 3}); r.Code != 0 {
		t.Fatalf("speed-net: %+v", r)
	}
	var v speedView
	filesWaitFor(t, "the measurement to end", func() bool {
		v = speedStatus(t, f, job)
		return speedFinished(v.St)
	})
	return v
}

// Turned away by Cloudflare, a helper on our relay measures against our own
// test, and the run says so; nothing of the try that was turned away is
// left in it.
func TestSpeedNetFallsBack(t *testing.T) {
	f := newGrantFixture(t)
	speedReset()
	cf, cfUp := speedNetRefuser(t, "3280")
	own, ownUp := speedNetServing(t)
	relay := speedNetFallback(t, cf.URL, own.URL)
	v := speedNetEnd(t, f, "net-0010")
	if v.St != "done" || v.Err != "" || v.Via != "own" {
		t.Fatalf("fell back: %+v", v)
	}
	if v.Down <= 0 || v.Up <= 0 || v.Ping <= 0 || v.Colo != "SJC" || v.Cc != "US" || len(v.Rtts) == 0 {
		t.Fatalf("the run against ours: %+v", v)
	}
	if v.Retry != 0 {
		t.Fatalf("a wait told with a run that was made: %+v", v)
	}
	if cfUp.Load() != 0 || ownUp.Load() == 0 {
		t.Fatalf("uploads: Cloudflare's %d, ours %d", cfUp.Load(), ownUp.Load())
	}
	// One ticket was asked, as a machine asks; every request to ours carried
	// it, and none to Cloudflare's did.
	if relay.asked.Load() != 1 || relay.proper.Load() != 1 {
		t.Fatalf("the relay was asked %d times, %d of them properly", relay.asked.Load(), relay.proper.Load())
	}
	if with, without := speedTicketsAt(own); with == 0 || without != 0 {
		t.Fatalf("requests to ours: %d with the ticket, %d without", with, without)
	}
	if with, _ := speedTicketsAt(cf); with != 0 {
		t.Fatalf("%d requests to Cloudflare's test carried our ticket", with)
	}
}

// Ours answers only a ticket, and a ticket is the relay's to give: where it
// gives none, ours is never asked and Cloudflare's refusal is told, with the
// relay's wait where that is over first.
func TestSpeedNetFallbackTicket(t *testing.T) {
	f := newGrantFixture(t)
	speedReset()
	cf, _ := speedNetRefuser(t, "3280")
	own, _ := speedNetServing(t)
	relay := speedNetFallback(t, cf.URL, own.URL)
	cfWait := func(v speedView) bool { return v.Retry > 3280-120 && v.Retry <= 3280 }
	refused := func(job, what string, wait func(speedView) bool) {
		t.Helper()
		speedReset()
		v := speedNetEnd(t, f, job)
		if v.St != "err" || v.Err != "net-refused" || v.Via != "" || !wait(v) {
			t.Fatalf("%s: %+v", what, v)
		}
		if with, without := speedTicketsAt(own); with+without != 0 {
			t.Fatalf("%s: ours was asked (%d with a ticket, %d without)", what, with, without)
		}
	}
	// This machine has had its tickets for now: the relay's wait, being the
	// shorter, is the one told.
	relay.status.Store(http.StatusTooManyRequests)
	relay.retry.Store("600")
	refused("net-0030", "tickets used up", func(v speedView) bool { return v.Retry > 600-120 && v.Retry <= 600 })
	// The longer of the two is not.
	relay.retry.Store("7000")
	refused("net-0031", "tickets used up for longer than Cloudflare's wait", cfWait)
	// Used up, and no wait said.
	relay.retry.Store("")
	refused("net-0032", "tickets used up, no wait said", cfWait)
	// A relay that gives none (an older one, somebody's own), one that fails.
	for i, st := range []int{http.StatusNotFound, http.StatusNotImplemented, http.StatusInternalServerError, 423} {
		relay.status.Store(int64(st))
		refused("net-004"+strconv.Itoa(i), "the relay answering "+strconv.Itoa(st), cfWait)
	}
	// A 401 twice over: not asked a third time.
	relay.status.Store(http.StatusUnauthorized)
	before := relay.asked.Load()
	refused("net-0033", "the relay not taking the signature", cfWait)
	if n := relay.asked.Load() - before; n != 2 {
		t.Fatalf("asked %d times after a 401, want 2", n)
	}
	// An answer that is not a ticket is not sent on as one.
	relay.status.Store(0)
	for i, bad := range []string{"", "ticket", testSpeedTicket + "\r\nX-Evil: 1", "st1.1900000000.AAAAAAAAAAAA.short", strings.Repeat("A", 5000)} {
		relay.ticket.Store(bad)
		refused("net-005"+strconv.Itoa(i), "the relay answering "+strconv.Quote(bad[:min(len(bad), 24)]), cfWait)
	}
	relay.ticket.Store(testSpeedTicket)
	// Stopped while the relay is asked: it ended stopped, not refused.
	held, asking := make(chan struct{}), make(chan struct{}, 1)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asking <- struct{}{}
		select {
		case <-held:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(held)
	whole := speedNetRelayAt.Load()
	speedNetRelayAt.Store(&speedNetRelayRef{base: slow.URL, tok: whole.tok})
	speedReset()
	if r := f.command(t, f.peer, "speed-net", map[string]any{"job": "net-0037", "secs": 3}); r.Code != 0 {
		t.Fatalf("speed-net: %+v", r)
	}
	select {
	case <-asking:
	case <-time.After(10 * time.Second):
		t.Fatal("the relay was never asked")
	}
	if r := f.command(t, f.peer, "speed-stop", map[string]string{"job": "net-0037"}); r.Code != 0 {
		t.Fatal(r)
	}
	var stopped speedView
	filesWaitFor(t, "the stopped measurement to end", func() bool {
		stopped = speedStatus(t, f, "net-0037")
		return speedFinished(stopped.St)
	})
	if stopped.Err == "net-refused" || stopped.Retry != 0 || stopped.Via != "" {
		t.Fatalf("stopped while a ticket was asked: %+v", stopped)
	}
	speedNetRelayAt.Store(whole)
	// No relay known to this helper, or one that cannot be reached.
	at := speedNetRelayAt.Load()
	speedNetRelayAt.Store(nil)
	refused("net-0034", "no relay", cfWait)
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	speedNetRelayAt.Store(&speedNetRelayRef{base: gone.URL, tok: at.tok})
	refused("net-0035", "the relay gone", cfWait)
	speedNetRelayAt.Store(at)
	// A 401 once (a clock that was off): asked again, and the run is made.
	relay.once401.Store(true)
	speedReset()
	if v := speedNetEnd(t, f, "net-0036"); v.St != "done" || v.Via != "own" {
		t.Fatalf("a ticket at the second asking: %+v", v)
	}
	if with, without := speedTicketsAt(own); with == 0 || without != 0 {
		t.Fatalf("requests to ours: %d with the ticket, %d without", with, without)
	}
}

// Ours turning it away too, Cloudflare's refusal is told, with whichever
// wait is over first.
func TestSpeedNetFallbackRefused(t *testing.T) {
	f := newGrantFixture(t)
	speedReset()
	cf, _ := speedNetRefuser(t, "3280")
	own, _ := speedNetRefuser(t, "60")
	speedNetFallback(t, cf.URL, own.URL)
	v := speedNetEnd(t, f, "net-0011")
	if v.St != "err" || v.Err != "net-refused" || v.Via != "" {
		t.Fatalf("both said no: %+v", v)
	}
	// Ours answered the trace and the round trips before it said no: none
	// of that is told with Cloudflare's refusal.
	if v.Ping != 0 || v.Colo != "" || v.Cc != "" || len(v.Rtts) != 0 || v.Down != 0 {
		t.Fatalf("what ours had measured is told with the refusal: %+v", v)
	}
	if v.Retry <= 0 || v.Retry > 60 {
		t.Fatalf("the wait that is over first: %d", v.Retry)
	}
	// The other way about: Cloudflare's is the shorter.
	speedReset()
	cf2, _ := speedNetRefuser(t, "30")
	own2, _ := speedNetRefuser(t, "600")
	speedNetBase, speedNetOwn = cf2.URL, own2.URL
	if v = speedNetEnd(t, f, "net-0012"); v.Err != "net-refused" || v.Retry <= 0 || v.Retry > 30 {
		t.Fatalf("Cloudflare's shorter wait: %+v", v)
	}
	// Ours saying no wait: Cloudflare's stands.
	speedReset()
	own3, _ := speedNetRefuser(t, "")
	speedNetBase, speedNetOwn = cf.URL, own3.URL
	if v = speedNetEnd(t, f, "net-0013"); v.Err != "net-refused" || v.Retry <= 3280-120 || v.Retry > 3280 {
		t.Fatalf("Cloudflare's wait alone: %+v", v)
	}
}

// Ours not to be had, Cloudflare's refusal and its wait are what is told,
// not ours failing.
func TestSpeedNetFallbackUnreachable(t *testing.T) {
	f := newGrantFixture(t)
	speedReset()
	cf, _ := speedNetRefuser(t, "3280")
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	speedNetFallback(t, cf.URL, gone.URL)
	v := speedNetEnd(t, f, "net-0014")
	if v.St != "err" || v.Err != "net-refused" || v.Via != "" || v.Retry <= 3280-120 || v.Retry > 3280 {
		t.Fatalf("ours gone: %+v", v)
	}
	// Ours answering with something else than the test (a 500).
	speedReset()
	broken, _ := fakeCloudflare(t, func(w http.ResponseWriter, n int) {
		if n != 0 {
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	speedNetOwn = broken.URL
	if v = speedNetEnd(t, f, "net-0015"); v.Err != "net-refused" || v.Via != "" || v.Retry <= 3280-120 {
		t.Fatalf("ours broken: %+v", v)
	}
}

// Ours is asked only after a refusal, and only by a helper on our relay.
func TestSpeedNetFallbackOnlyWhenRefused(t *testing.T) {
	f := newGrantFixture(t)
	speedReset()
	asked := new(atomic.Int64)
	own := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked.Add(1) }))
	t.Cleanup(own.Close)
	// Cloudflare's test failing otherwise is told as it is.
	broken, _ := fakeCloudflare(t, func(w http.ResponseWriter, n int) {
		if n != 0 {
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	relay := speedNetFallback(t, broken.URL, own.URL)
	if v := speedNetEnd(t, f, "net-0016"); v.Err != "net-status-500" || v.Via != "" {
		t.Fatalf("a failure that is no refusal: %+v", v)
	}
	// A run that Cloudflare's test makes is Cloudflare's.
	speedReset()
	good, _ := speedNetServing(t)
	speedNetBase = good.URL
	if v := speedNetEnd(t, f, "net-0017"); v.St != "done" || v.Via != "" {
		t.Fatalf("Cloudflare's own run: %+v", v)
	}
	// A helper on somebody's own relay, or on none, is not sent to ours.
	cf, _ := speedNetRefuser(t, "3280")
	for i, relay := range []string{"https://relay.example", ""} {
		speedReset()
		speedNetBase, connectRelay = cf.URL, relay
		if v := speedNetEnd(t, f, "net-002"+strconv.Itoa(i)); v.Err != "net-refused" || v.Via != "" || v.Retry <= 3280-120 {
			t.Fatalf("relay %q: %+v", relay, v)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Fatalf("ours was asked %d times", n)
	}
	if n := relay.asked.Load(); n != 0 {
		t.Fatalf("the relay was asked for a ticket %d times", n)
	}
	if speedNetOwnBase() != "" {
		t.Fatal("ours named for a helper on no relay")
	}
	connectRelay = officialRelay + "/"
	if speedNetOwnBase() != own.URL {
		t.Fatal("ours not named for a helper on our relay")
	}
}

// Streams turned away at once each say a wait: the latest moment stands,
// whichever of them is noted last.
func TestSpeedNetNoteLatest(t *testing.T) {
	var until atomic.Pointer[time.Time]
	waits := []string{"600", "3600", "60", "soon", ""}
	i := new(atomic.Int64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := waits[int(i.Add(1)-1)%len(waits)]; h != "" {
			w.Header().Set("Retry-After", h)
		}
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)
	hc := speedNetClient(&until)
	defer hc.CloseIdleConnections()
	t0 := time.Now()
	for range waits {
		resp, err := hc.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	u := until.Load()
	if u == nil {
		t.Fatal("no wait noted")
	}
	if d := u.Sub(t0); d < 3590*time.Second || d > 3610*time.Second {
		t.Fatalf("the wait that stands: %v", d)
	}
	// An answer that is not a refusal says nothing, whatever its header.
	var none atomic.Pointer[time.Time]
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "600")
	}))
	t.Cleanup(ok.Close)
	hc2 := speedNetClient(&none)
	defer hc2.CloseIdleConnections()
	resp, err := hc2.Get(ok.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if none.Load() != nil {
		t.Fatal("a wait noted from an answer that was no refusal")
	}
}

func TestSpeedRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		h    string
		want time.Duration
	}{
		{"3280", 3280 * time.Second},
		{" 60 ", time.Minute},
		{"0", 0},
		{"-5", 0},
		{"-10000000000", 0},
		{"-18446744000", 0},
		{"", 0},
		{"soon", 0},
		{"1.5", 0},
		{"999999999999", 24 * time.Hour},
		{"99999999999999999999999", 0},
		{now.Add(90 * time.Minute).Format(http.TimeFormat), 90 * time.Minute},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0},
		{now.Add(72 * time.Hour).Format(http.TimeFormat), 24 * time.Hour},
	} {
		if got := speedRetryAfter(c.h, now); got != c.want {
			t.Errorf("%q: %v, want %v", c.h, got, c.want)
		}
	}
}

func TestSpeedNetTiming(t *testing.T) {
	if ms := speedNetServerMs("cfSpeedEdge;dur=3, cfSpeedWorker;dur=21"); ms != 24 {
		t.Fatalf("summed %v", ms)
	}
	if ms := speedNetServerMs("cfRequestDuration;dur=7.5, cfSpeedWorker;dur=21"); ms != 7.5 {
		t.Fatalf("request duration %v", ms)
	}
	if ms := speedNetServerMs(""); ms != 0 {
		t.Fatalf("none %v", ms)
	}
	tcp := speedNetL4(`cfSpeedEdge;dur=3, cfL4;desc="?proto=TCP&rtt=995&min_rtt=964&retrans=0&sent=4"`)
	if tcp == nil || tcp.Rtt != 995 || tcp.Min != 964 || tcp.Retrans != 0 || tcp.Sent != 4 {
		t.Fatalf("l4 %+v", tcp)
	}
	if speedNetL4(`cfL4;desc="?proto=QUIC&rtt=995"`) != nil {
		t.Fatal("QUIC read as TCP")
	}
}

// An upload piece grows on a far road too: the round trip it waits for is
// not counted as its bytes moving.
func TestSpeedNextPiece(t *testing.T) {
	ms := time.Millisecond
	// Near: as before.
	if n := speedNextPiece(64<<10, 100*ms, ms, 4<<20); n != 128<<10 {
		t.Fatalf("near, quick: %d", n)
	}
	if n := speedNextPiece(1<<20, 1500*ms, ms, 4<<20); n != 512<<10 {
		t.Fatalf("near, slow: %d", n)
	}
	// 300 ms away, a piece that took 310 ms moved its bytes in 10: it grows.
	if n := speedNextPiece(64<<10, 310*ms, 300*ms, 16<<20); n != 128<<10 {
		t.Fatalf("far, quick: %d", n)
	}
	// 300 ms away, 800 ms of bytes moving is under 4 round trips: kept.
	if n := speedNextPiece(4<<20, 1100*ms, 300*ms, 16<<20); n != 4<<20 {
		t.Fatalf("far, steady: %d", n)
	}
	// Never past the bounds.
	if n := speedNextPiece(16<<20, 310*ms, 300*ms, 16<<20); n != 16<<20 {
		t.Fatalf("at the top: %d", n)
	}
	if n := speedNextPiece(speedPieceMin, 5*time.Second, ms, 4<<20); n != speedPieceMin {
		t.Fatalf("at the bottom: %d", n)
	}
}
