package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// routeFixture: this process as "macOther01" (the destination) and
// "macCarry01" (the computer in between), with the scores' road to the
// first through the second.
func routeFixture(t *testing.T) (*meshFixture, meshPeer) {
	t.Helper()
	f, _ := releaseFixture(t)
	routeReset()
	wasPing, wasWait := putRoutePing, putRouteWait
	clear := func() {
		routeReset()
		putRoute.Lock()
		putRoute.notes, putRoute.refused = nil, nil
		putRoute.Unlock()
	}
	clear()
	t.Cleanup(func() { putRoutePing, putRouteWait = wasPing, wasWait; clear() })
	if r := f.peer(t, "macCarry01", meshPeerArgs{Name: "Carry", Addr: testPutAddr(t), Key: f.dialKey(t, "macCarry01")}); r.Code != 0 {
		t.Fatal(r)
	}
	meshReleasePeer = func(p meshPeer) bool { return p.Agent == "macOther01" || p.Agent == "macCarry01" }
	meshRoutes.Lock()
	meshRoutes.m = map[string]*meshRouteState{"macOther01": {via: []string{"macCarry01"}}}
	meshRoutes.Unlock()
	meshFar.Lock()
	meshFar.m = map[string]meshFarView{"macCarry01": {at: time.Now(), carries: true}}
	meshFar.Unlock()
	d, via := putRouteVia("macOther01")
	if len(via) != 1 || via[0] != "macCarry01" {
		t.Fatalf("the chosen road: %v", via)
	}
	return f, d
}

// routePutPeer makes "macOther01" a put peer here, as the tunnel's door
// would know it.
func routePutPeer(t *testing.T, f *meshFixture) {
	t.Helper()
	was, wasPaths := putSupported, putAppPaths
	putSupported = true
	putReset()
	t.Cleanup(func() { putSupported, putAppPaths = was, wasPaths; putReset() })
	priv, err := putKeyFor("macOther01")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(putPeerArgs{Name: "Other", Addr: testPutAddr(t), Key: nodeText(priv.Public())})
	if r := f.command(t, "put-peer", "macOther01", string(b)); r.Code != 0 {
		t.Fatal(r)
	}
}

// parkAccept leaves one accept of out waiting, and gives its other end.
func parkAccept(t *testing.T) net.Conn {
	t.Helper()
	a, b := net.Pipe()
	putLocal.Lock()
	putLocal.accepts = append(putLocal.accepts, b)
	putLocal.Unlock()
	t.Cleanup(func() { a.Close() })
	return a
}

// out's stream to another Mac takes the road the scores chose, and out is
// told so; out there gets it as any other, from the Mac that opened it.
func TestPutStreamTakesTheChosenRoad(t *testing.T) {
	f, _ := routeFixture(t)
	routePutPeer(t, f)
	a := parkAccept(t)
	c, here := net.Pipe()
	defer c.Close()
	go putOpen(here, bufio.NewReader(here), "macOther01")

	ar := bufio.NewReader(a)
	a.SetDeadline(time.Now().Add(20 * time.Second))
	head, err := ar.ReadString('\n')
	if err != nil || !strings.Contains(head, `"from":"macOther01"`) {
		t.Fatalf("what out there was told: %q %v", head, err)
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	cr := bufio.NewReader(c)
	line, err := cr.ReadString('\n')
	var ans map[string]any
	if err != nil || json.Unmarshal([]byte(line), &ans) != nil || ans["ok"] != true || ans["route"] != putRouteCarried {
		t.Fatalf("what out here was told: %q %v", line, err)
	}
	go io.WriteString(c, "ping")
	got := make([]byte, 4)
	if _, err := io.ReadFull(ar, got); err != nil || string(got) != "ping" {
		t.Fatalf("there: %q %v", got, err)
	}
	go a.Write([]byte("pong"))
	if _, err := io.ReadFull(cr, got); err != nil || string(got) != "pong" {
		t.Fatalf("back: %q %v", got, err)
	}
	// The peer taken off out's list: the stream ends.
	if r := f.command(t, "put-peer", "macOther01", ""); r.Code != 0 {
		t.Fatal(r)
	}
	endsSoon(t, c, "the peer taken off the list")
	a.Close()
	noStreamsSoon(t)
}

// With out not running there, out here is told so at once, by the chosen
// road's own answer; a computer that is no put peer is not answered, and
// that is remembered.
func TestPutChosenRoadRefusals(t *testing.T) {
	f, d := routeFixture(t)
	routePutPeer(t, f)
	c, here := net.Pipe()
	defer c.Close()
	go putOpen(here, bufio.NewReader(here), "macOther01")
	c.SetDeadline(time.Now().Add(20 * time.Second))
	line, _ := bufio.NewReader(c).ReadString('\n')
	if !strings.Contains(line, "put-not-running") {
		t.Fatalf("with out not running there: %q", line)
	}
	// No put peer: not-allowed, kept, and not asked again.
	if r := f.command(t, "put-peer", "macOther01", ""); r.Code != 0 {
		t.Fatal(r)
	}
	via := []string{"macCarry01"}
	if nc, _, code := putRouteOpen(d, via, meshSvcAsk{Svc: meshSvcPut}); nc != nil || code != "" {
		t.Fatalf("answered a computer that is no put peer: %q", code)
	}
	if !putRouteRefusedNow(meshSvcPut, "macOther01") || putRouteRefusedNow(meshSvcHost, "macOther01") {
		t.Fatal("the refusal was not kept, or kept for another service")
	}
	// Neither can be named as a service by a rule or a command.
	if meshSvcOpens(meshSvcPut) || meshSvcOpens(meshSvcHost) {
		t.Fatal("put or host opens as a port")
	}
	// The road that does not open is forgotten, and nothing is left behind.
	putRoute.Lock()
	putRoute.refused = nil
	putRoute.Unlock()
	meshReleasePeer = func(p meshPeer) bool { return p.Agent == "macOther01" }
	if nc, _, code := putRouteOpen(d, via, meshSvcAsk{Svc: meshSvcPut}); nc != nil || code != "" {
		t.Fatalf("through a computer that does not carry: %q", code)
	}
	meshRoutes.Lock()
	left := len(meshRoutes.m["macOther01"].via)
	meshRoutes.Unlock()
	if left != 0 {
		t.Fatal("a road that did not open was kept")
	}
	noStreamsSoon(t)
}

// The tailnet keeps its place where it gets there directly or sooner.
func TestPutRouteAgainstTheTailnet(t *testing.T) {
	routeFixture(t)
	pinged := make(chan string, 4)
	answer := &tsPingBody{OK: true, MS: 30, Via: "derp"}
	putRoutePing = func(ctx context.Context, agent string) *tsPingBody {
		pinged <- agent
		return answer
	}
	round := func() {
		t.Helper()
		putRouteRound([]meshQualityLink{{Agent: "macOther01", Paths: []meshVia{{Via: []string{"macCarry01"}, Ms: 80}}}, {Agent: "macQuiet001"}})
		select {
		case a := <-pinged:
			if a != "macOther01" {
				t.Fatalf("pinged %q", a)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no ping")
		}
		for i := 0; i < 200; i++ {
			putRoute.Lock()
			busy := putRoute.busy
			putRoute.Unlock()
			if !busy {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("the round did not end")
	}
	// Not read yet, and no door known there: the chosen road.
	if putRouteTailnetFirst("macOther01") {
		t.Fatal("the tailnet first with nothing known of it")
	}
	round() // relayed, 30 ms against 80
	if !putRouteTailnetFirst("macOther01") {
		t.Fatal("a tailnet that is sooner lost its place")
	}
	answer = &tsPingBody{OK: true, MS: 200, Via: "derp"}
	round()
	if putRouteTailnetFirst("macOther01") {
		t.Fatal("a relayed tailnet that is slower kept its place")
	}
	answer = &tsPingBody{OK: true, MS: 200, Via: "direct"}
	round()
	if !putRouteTailnetFirst("macOther01") {
		t.Fatal("a direct tailnet lost its place")
	}
	answer = &tsPingBody{Why: "timeout"}
	round()
	if putRouteTailnetFirst("macOther01") {
		t.Fatal("a tailnet that does not answer kept its place")
	}
	// No chosen road any more: nothing is pinged, and the note goes.
	routeReset()
	putRouteRound([]meshQualityLink{{Agent: "macOther01"}})
	putRoute.Lock()
	n := len(putRoute.notes)
	putRoute.Unlock()
	if n != 0 || len(pinged) != 0 {
		t.Fatalf("kept %d notes, %d pings, with no chosen road", n, len(pinged))
	}
}

// A member's requests to its primary take the chosen road: the host door
// and nothing else, for the member the session proved.
func TestHostRequestsTakeTheChosenRoad(t *testing.T) {
	f, d := routeFixture(t)
	was, wasPaths := putSupported, putAppPaths
	putSupported = true
	putReset()
	primaryReset()
	hostReset(t)
	putSeen.Store(true)
	t.Cleanup(func() { putSupported, putAppPaths = was, wasPaths; putReset(); primaryReset() })
	// Not the primary, or no member: not answered.
	if c := hostDialCarried(d.Addr); c != nil {
		t.Fatal("answered with no primary here")
	}
	if !putRouteRefusedNow(meshSvcHost, "macOther01") {
		t.Fatal("the refusal was not kept")
	}
	putRoute.Lock()
	putRoute.refused = nil
	putRoute.Unlock()
	if r := f.command(t, "primary-on", "", ""); r.Code != 0 {
		t.Fatalf("primary-on: %+v", r)
	}
	hostOnTailnet(t)
	memberAddr := testPutAddr(t)
	if r := f.command(t, "primary-roster", "", rosterJSON(t, rosterMember("macOther01", "Member", memberAddr))); r.Code != 0 {
		t.Fatalf("primary-roster: %+v", r)
	}
	var kid string
	for _, m := range readPrimaryRoster() {
		if m.Agent == "macOther01" {
			kid = m.Kid
		}
	}
	priv, err := hostClientKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeJSONFile(primaryPath(hostKeysFile), []hostMember{{Agent: "macOther01", Addr: memberAddr, Kid: kid, Key: priv.Public().String()}}); err != nil {
		t.Fatal(err)
	}
	if c := hostDialCarried("not the primary's address"); c != nil {
		t.Fatal("a road to an address no computer has")
	}
	dials := 0
	hc := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			dials++
			if c := hostDialCarried(d.Addr); c != nil {
				return c, nil
			}
			return nil, io.ErrUnexpectedEOF
		},
	}}
	ask := func(method, path string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, "http://primary"+path, nil)
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := ask(http.MethodGet, hostHavePath+"?id="+hostIDA); !strings.Contains(body, "not-hosted") {
		t.Fatalf("have: %d %s", code, body)
	}
	// One session, request after request.
	if code, body := ask(http.MethodGet, hostHavePath+"?id="+hostIDB); !strings.Contains(body, "not-hosted") || dials != 1 {
		t.Fatalf("have again: %d %s, %d dials", code, body, dials)
	}
	// Nothing else the door would answer a browser.
	for _, p := range []string{"/v1/hello", "/v1/metrics", "/v1/command"} {
		code, body := ask(http.MethodGet, p)
		if code == http.StatusOK {
			t.Fatalf("%s answered: %s", p, body)
		}
		t.Logf("%s: %d, %d dials", p, code, dials)
	}
	if code, _ := ask(http.MethodPut, hostHavePath); code != http.StatusMethodNotAllowed {
		t.Fatalf("a method the door does not know: %d", code)
	}
	// The member's key no longer counts: the session ends.
	c := hostDialCarried(d.Addr)
	if c == nil {
		t.Fatal("no road")
	}
	defer c.Close()
	if err := writeJSONFile(primaryPath(hostKeysFile), []hostMember{}); err != nil {
		t.Fatal(err)
	}
	endsSoon(t, c, "the member's key no longer counting")
	c.Close()
	hc.CloseIdleConnections()
	noStreamsSoon(t)
}
