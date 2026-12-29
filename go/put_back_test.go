package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"tailscale.com/types/key"
)

func putBackReset(t *testing.T) {
	t.Helper()
	wasAsk, wasAskWait, wasWait := putBackAsk, putBackAskWait, putBackWait
	reset := func() {
		putBack.Lock()
		putBack.wait, putBack.rest = nil, nil
		putBack.Unlock()
	}
	reset()
	t.Cleanup(func() { putBackAsk, putBackAskWait, putBackWait = wasAsk, wasAskWait, wasWait; reset() })
}

func putBackResting(agent string) bool {
	putBack.Lock()
	defer putBack.Unlock()
	return time.Now().Before(putBack.rest[agent])
}

// A stream to a Mac with no door: asked through the tunnel, it calls this
// Mac's door, and the stream opens on that session, both ways. This process
// plays both: the open waits as macB for macA, and macA calls macB's door.
func TestPutBackStream(t *testing.T) {
	f := newPutFixture(t)
	putTnReset(t)
	putBackReset(t)
	withTailnetRoad(t, "100.100.7.7", 41641)
	b := putTnPair(t, f, key.NodePublic{})
	a, _ := putPeerByAgent("macA")
	door := putTn.addr["macB"]
	putBackAsk = func(pc *putClient, self, id string, by time.Time) int {
		if self != "100.100.7.7:41641" {
			t.Errorf("the ask named %q", self)
		}
		go putBackCall(b, "macA", door, id)
		return http.StatusOK
	}
	local, app := net.Pipe()
	putPark(local)
	defer app.Close()
	app.SetDeadline(time.Now().Add(10 * time.Second))
	ar := bufio.NewReader(app)
	heard := make(chan string, 1)
	go func() {
		line, err := ar.ReadString('\n')
		got := make([]byte, 5)
		if err == nil {
			_, err = io.ReadFull(ar, got)
		}
		heard <- fmt.Sprintf("%s|%s|%v", strings.TrimSpace(line), got, err)
	}()
	nc, nr, code, end, err := putBackOpen(nil, a, time.Now().Add(10*time.Second))
	if err != nil || code != "" {
		t.Fatalf("open: %q %v", code, err)
	}
	defer nc.Close()
	defer end()
	nc.SetDeadline(time.Time{})
	io.WriteString(nc, "hello")
	// The Mac that called serves the stream: its put hears who asked for it.
	if h := <-heard; !strings.Contains(h, `"from":"macB"`) || !strings.HasSuffix(h, "|hello|<nil>") {
		t.Fatalf("put heard %q", h)
	}
	app.Write([]byte("back"))
	nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 4)
	if _, err := io.ReadFull(nr, got); err != nil || string(got) != "back" {
		t.Fatalf("from put: %q %v", got, err)
	}
	putBack.Lock()
	left := len(putBack.wait)
	putBack.Unlock()
	if left != 0 || putBackResting("macA") {
		t.Fatalf("after a call that came: %d waiting, resting %v", left, putBackResting("macA"))
	}
	// The removal of the peer it serves ends the stream on the Mac that called.
	if r := f.command(t, "put-peer", "macB", ""); r.Code != 0 {
		t.Fatal(r)
	}
	nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := nr.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the stream outlived its peer's removal: %v", err)
	}
}

// The peer removed while its call back is in this Mac's hands: the session
// is tracked all the way, so its removal ends it, and no stream comes of it.
func TestPutBackPeerRemoved(t *testing.T) {
	f := newPutFixture(t)
	putTnReset(t)
	putBackReset(t)
	withTailnetRoad(t, "100.100.7.7", 41641)
	b := putTnPair(t, f, key.NodePublic{})
	a, _ := putPeerByAgent("macA")
	door := putTn.addr["macB"]
	putBackAsk = func(pc *putClient, self, id string, by time.Time) int {
		// Gone from the list before its call is made: the door does not
		// know it, and nothing comes.
		if r := f.command(t, "put-peer", "macA", ""); r.Code != 0 {
			t.Error(r)
		}
		go putBackCall(b, "macA", door, id)
		return http.StatusOK
	}
	putBackAskWait, putBackWait = 300*time.Millisecond, 600*time.Millisecond
	nc, _, code, _, err := putBackOpen(nil, a, time.Now().Add(5*time.Second))
	if nc != nil || (err == nil && code == "") {
		t.Fatalf("a removed peer got a stream: %q %v", code, err)
	}
	putBack.Lock()
	left := len(putBack.wait)
	putBack.Unlock()
	if left != 0 {
		t.Fatalf("%d still waiting", left)
	}
}

// A peer that says no, one that does not know the ask, and one that says
// yes and never comes are left to tailcat, and not asked again at once; a
// Mac with no door of its own asks nobody; a call nobody waits for is
// refused at the door.
func TestPutBackFallsBack(t *testing.T) {
	f := newPutFixture(t)
	putTnReset(t)
	putBackReset(t)
	withTailnetRoad(t, "100.100.7.7", 41641)
	b := putTnPair(t, f, key.NodePublic{})
	a, _ := putPeerByAgent("macA")
	door := putTn.addr["macB"]
	putBackAskWait, putBackWait = 200*time.Millisecond, 400*time.Millisecond
	asks := 0
	for _, c := range []struct {
		status int
		rest   time.Duration
	}{{http.StatusNotFound, putBackRest}, {http.StatusForbidden, putBackRestOld}, {http.StatusOK, putBackRest}, {0, putBackRest}} {
		putBack.Lock()
		putBack.rest = nil
		putBack.Unlock()
		putBackAsk = func(pc *putClient, self, id string, by time.Time) int {
			asks++
			return c.status
		}
		start := time.Now()
		if _, _, code, _, err := putBackOpen(nil, a, time.Now().Add(10*time.Second)); err != errPutBackNone || code != "" {
			t.Fatalf("status %d: %q %v", c.status, code, err)
		}
		if d := time.Since(start); d > putBackWait+500*time.Millisecond {
			t.Fatalf("status %d held the open %v", c.status, d)
		}
		putBack.Lock()
		until, left := time.Until(putBack.rest["macA"]), len(putBack.wait)
		putBack.Unlock()
		if until < c.rest-5*time.Second || until > c.rest || left != 0 {
			t.Fatalf("status %d: rests %v, %d waiting", c.status, until, left)
		}
	}
	// Resting, it is not asked.
	was := asks
	if _, _, _, _, err := putBackOpen(nil, a, time.Now().Add(time.Second)); err != errPutBackNone || asks != was {
		t.Fatalf("asked while resting: %v, %d asks", err, asks-was)
	}
	// A call with an id nobody waits on gets no stream.
	sc, err := putTnDial(b, "macA", door, time.Now().Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	io.WriteString(sc, "GET "+putBackPath+"?id=00112233445566778899aabbccddeeff HTTP/1.1\r\nHost: tailnet\r\nUpgrade: "+putBackUpgrade+"\r\nConnection: Upgrade\r\n\r\n")
	if status, upgraded, _, _, err := putReadHeadAs(bufio.NewReader(sc), putBackUpgrade); err != nil || status != http.StatusNotFound || upgraded {
		t.Fatalf("a call nobody waited for: %d %v %v", status, upgraded, err)
	}
	// With no door of its own this Mac asks nobody.
	putBack.Lock()
	putBack.rest = nil
	putBack.Unlock()
	tailnetRoad.Store(nil)
	was = asks
	if _, _, _, _, err := putBackOpen(nil, a, time.Now().Add(time.Second)); err != errPutBackNone || asks != was {
		t.Fatalf("asked with no door: %v, %d asks", err, asks-was)
	}
}

// The ask on the tunnel: a Mac with a door of its own says no, one that
// gets to the asker's door by its router says yes and calls it, and an id
// that is not one is refused.
func TestPutBackAsked(t *testing.T) {
	f := newPutFixture(t)
	putTnReset(t)
	putBackReset(t)
	withTailnetRoad(t, "100.100.7.7", 41641)
	putTnPair(t, f, key.NodePublic{})
	ask := func(id string) int {
		t.Helper()
		c, s := net.Pipe()
		defer c.Close()
		go func() {
			req, err := http.ReadRequest(bufio.NewReader(s))
			if err != nil {
				s.Close()
				return
			}
			p, _ := putPeerByAgent("macB")
			w := &pipeResponse{conn: s, header: http.Header{}}
			f.h.putBackServe(w, req, p)
			w.finish()
		}()
		io.WriteString(c, "GET "+putBackPath+"?id="+id+" HTTP/1.1\r\nHost: tailcat\r\nConnection: close\r\n\r\n")
		c.SetDeadline(time.Now().Add(5 * time.Second))
		status, _, _, _, err := putReadHeadAs(bufio.NewReader(c), "")
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	const id = "00112233445566778899aabbccddeeff"
	if st := ask(id); st != http.StatusNotFound {
		t.Fatalf("a Mac with a door of its own answered %d", st)
	}
	// Off the tailnet, behind a router that gets to the door.
	tailnetRoad.Store(nil)
	if st := ask("nope"); st != http.StatusBadRequest {
		t.Fatalf("a bad id answered %d", st)
	}
	// It says yes and calls, apart from the answer. (The call itself goes
	// nowhere here: this process's door does not know it by its own name.)
	if st := ask(id); st != http.StatusOK {
		t.Fatalf("a Mac that gets to the door answered %d", st)
	}
	deadline := time.Now().Add(5 * time.Second)
	for putBackBusy.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := putBackBusy.Load(); n != 0 {
		t.Fatalf("%d calls back still under way", n)
	}
}

// pipeResponse is a ResponseWriter onto a connection, for a handler called
// by hand.
type pipeResponse struct {
	conn   net.Conn
	header http.Header
	status int
	body   []byte
}

func (w *pipeResponse) Header() http.Header { return w.header }
func (w *pipeResponse) WriteHeader(s int) {
	if w.status == 0 {
		w.status = s
	}
}
func (w *pipeResponse) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.body = append(w.body, b...)
	return len(b), nil
}
func (w *pipeResponse) finish() {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	fmt.Fprintf(w.conn, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\n\r\n", w.status, http.StatusText(w.status), len(w.body))
	w.conn.Write(w.body)
	w.conn.Close()
}
