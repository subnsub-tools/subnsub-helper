package main

import (
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func routeReset() {
	meshRoutes.Lock()
	meshRoutes.m = nil
	meshRoutes.Unlock()
	meshFar.Lock()
	meshFar.m = nil
	meshFar.Unlock()
}

func TestMeshRouteFollowsTheScores(t *testing.T) {
	routeReset()
	t.Cleanup(routeReset)
	via := func() string {
		meshRoutes.Lock()
		defer meshRoutes.Unlock()
		if st := meshRoutes.m["far"]; st != nil {
			return strings.Join(st.via, ">")
		}
		return "?"
	}
	link := func(direct float64, paths ...meshVia) []meshQualityLink {
		return []meshQualityLink{{Agent: "far", Score: leg(direct, 100, 0, 1), Paths: paths}}
	}
	mid := func(score float64) meshVia { return meshVia{Via: []string{"mid"}, Score: score} }
	alt := func(score float64) meshVia { return meshVia{Via: []string{"alt"}, Score: score} }
	step := func(n int, l []meshQualityLink) {
		for i := 0; i < n; i++ {
			meshRouteUpdate(l)
		}
	}
	// Ten over, for three rounds in a row: not before.
	step(2, link(40, mid(60)))
	if via() != "" {
		t.Fatalf("taken after two rounds: %q", via())
	}
	step(1, link(40, mid(45))) // not enough over: the count starts again
	step(2, link(40, mid(60)))
	if via() != "" {
		t.Fatalf("taken with a round between: %q", via())
	}
	step(1, link(40, mid(60)))
	if via() != "mid" {
		t.Fatalf("not taken after three: %q", via())
	}
	// In use, it is kept at five over, though another now scores more.
	step(5, link(40, alt(70), mid(46)))
	if via() != "mid" {
		t.Fatalf("left while it held its margin: %q", via())
	}
	// Under five over: after three rounds the better one, or straight.
	step(3, link(40, alt(70), mid(42)))
	if via() != "alt" {
		t.Fatalf("not moved to the better road: %q", via())
	}
	step(2, link(80, alt(82)))
	if via() != "alt" {
		t.Fatalf("back straight after two rounds: %q", via())
	}
	step(1, link(80, alt(82)))
	if via() != "" {
		t.Fatalf("not back straight: %q", via())
	}
	// A road that no longer holds, while two others take turns at being the
	// best: after three rounds it is left for the straight road, not kept.
	step(3, link(40, mid(60)))
	for i := 0; i < 3; i++ {
		other := meshVia{Via: []string{[]string{"alt", "oth"}[i%2]}, Score: 75}
		meshRouteUpdate(link(60, other, mid(30)))
	}
	if via() != "" {
		t.Fatalf("kept a road that fell while the best kept changing: %q", via())
	}
	// The road in use holds though it is the fifth best: every path counts.
	step(3, link(40, mid(60)))
	step(4, link(40, alt(49), meshVia{Via: []string{"p2"}, Score: 48}, meshVia{Via: []string{"p3"}, Score: 47}, meshVia{Via: []string{"p4"}, Score: 47}, mid(46)))
	if via() != "mid" {
		t.Fatalf("left though it held, further down the list: %q", via())
	}
	// The best is provisional, a sure one further down is taken.
	p1 := alt(95)
	p1.Provisional = true
	step(3, link(40, p1, mid(41), meshVia{Via: []string{"p4"}, Score: 60}))
	if via() != "p4" {
		t.Fatalf("a sure road behind a provisional one: %q", via())
	}
	step(3, link(90))
	// Nothing provisional is gone by.
	prov := link(40, mid(90))
	prov[0].Score.Provisional = true
	step(4, prov)
	p2 := mid(90)
	p2.Provisional = true
	step(4, link(40, p2))
	if via() != "" {
		t.Fatalf("taken on provisional scores: %q", via())
	}
	// A peer no longer measured is forgotten.
	meshRouteUpdate(nil)
	if via() != "?" {
		t.Fatal("kept a peer that is gone")
	}
}

// Without a rule and with carry off: a computer that measures carries
// between two others that do, and for nobody else; the stream takes the
// chosen road, falls back straight when it does not open, and ends when
// measuring is switched off.
func TestMeshRouteCarriesBetweenComputersThatMeasure(t *testing.T) {
	f, _ := releaseFixture(t)
	routeReset()
	t.Cleanup(routeReset)
	svc := "tcp:" + strconv.Itoa(echoPort(t))
	addr := testPutAddr(t)
	if r := f.peer(t, "macOther01", meshPeerArgs{Name: "Other", Addr: addr, Key: f.dialKey(t, "macOther01"), ID: f.selfID(t), In: []string{svc}}); r.Code != 0 {
		t.Fatal(r)
	}
	for _, a := range []string{"macCarry01", "macQuiet001"} {
		if r := f.peer(t, a, meshPeerArgs{Name: a, Addr: addr, Key: f.dialKey(t, a)}); r.Code != 0 {
			t.Fatal(r)
		}
	}
	var mu sync.Mutex
	measures := map[string]bool{"macOther01": true, "macCarry01": true}
	set := func(agent string, on bool) { mu.Lock(); measures[agent] = on; mu.Unlock() }
	meshReleasePeer = func(p meshPeer) bool { mu.Lock(); defer mu.Unlock(); return measures[p.Agent] }

	c, done := f.open(t, "macOther01", []string{"macCarry01"}, svc, "")
	echoes(t, c, "carried with no rule")
	// Not through, and not for, a computer that does not measure.
	f.open(t, "macOther01", []string{"macQuiet001"}, svc, "not-allowed")
	set("macOther01", false)
	endsSoon(t, c, "the far end no longer measuring")
	done()
	f.open(t, "macOther01", []string{"macCarry01"}, svc, "not-allowed")
	set("macOther01", true)

	// The scores' choice: used once the carrier has said it carries.
	meshRoutes.Lock()
	meshRoutes.m = map[string]*meshRouteState{"macOther01": {via: []string{"macCarry01"}}}
	meshRoutes.Unlock()
	d, _ := meshPeerByAgent("macOther01")
	if via, auto := meshRouteFor(d); auto || via != nil {
		t.Fatalf("through a computer that has not said it carries: %v", via)
	}
	meshFar.Lock()
	meshFar.m = map[string]meshFarView{"macCarry01": {at: time.Now(), carries: true}}
	meshFar.Unlock()
	if via, auto := meshRouteFor(d); !auto || len(via) != 1 || via[0] != "macCarry01" {
		t.Fatalf("the chosen road: %v %v", via, auto)
	}
	chosen := func() string {
		meshRoutes.Lock()
		defer meshRoutes.Unlock()
		return strings.Join(meshRoutes.m["macOther01"].via, ">")
	}
	// The chosen road opens: the stream is on it.
	o, code, used := meshOpenRouted(d, []string{"macCarry01"}, true, meshSvcAsk{Svc: svc})
	if code != "" || len(used) != 1 || o.route != "carried" {
		t.Fatalf("by the chosen road: %q %v", code, used)
	}
	echoes(t, o.conn, "by the chosen road")
	o.conn.Close()
	o.release()
	// What the destination itself answers is not asked again, and the road
	// is kept: a service no rule gives is refused once.
	if o, code, used = meshOpenRouted(d, []string{"macCarry01"}, true, meshSvcAsk{Svc: "tcp:1"}); o != nil || code != "not-allowed" || len(used) != 1 || chosen() != "macCarry01" {
		t.Fatalf("refused by the destination: %q %v, road %q", code, used, chosen())
	}
	// A failure of another road leaves the chosen one.
	meshRouteDrop("macOther01", []string{"macQuiet001"})
	if chosen() != "macCarry01" {
		t.Fatal("dropped for another road's failure")
	}
	// The road falls (the computer in between no longer carries): the stream
	// goes straight, once, and the road is forgotten.
	set("macCarry01", false)
	o, code, used = meshOpenRouted(d, []string{"macCarry01"}, true, meshSvcAsk{Svc: svc})
	if code != "" || used != nil || o.route == "carried" || chosen() != "" {
		t.Fatalf("after the road fell: %q %v, road %q", code, used, chosen())
	}
	echoes(t, o.conn, "straight")
	o.conn.Close()
	o.release()
	// A road somebody named is not swapped for another.
	if o, code, _ = meshOpenRouted(d, []string{"macCarry01"}, false, meshSvcAsk{Svc: svc}); o != nil || code != "not-allowed" {
		t.Fatalf("a named road that fell: %q", code)
	}
	set("macCarry01", true)
	if !meshRouteFell("carry-off") || !meshRouteFell("not-allowed") || meshRouteFell("refused") || meshRouteFell("") {
		t.Fatal("meshRouteFell")
	}
	// Measuring off here: nothing is carried, and no road is chosen.
	c, done = f.open(t, "macOther01", []string{"macCarry01"}, svc, "")
	if err := setMeshMeasure("off"); err != nil {
		t.Fatal(err)
	}
	endsSoon(t, c, "measuring being switched off")
	done()
	f.open(t, "macOther01", []string{"macCarry01"}, svc, "not-allowed")
	noStreamsSoon(t)
}
