package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func leg(score, ms, loss, jitter float64) meshScore {
	return meshScore{Score: score, Ms: ms, LossPct: loss, JitterMs: jitter, Steady: 1}
}

func TestMeshPathScore(t *testing.T) {
	// Two clean legs of 20 ms: 40 ms, three points off for the one in between.
	p, ok := meshPathScore([]meshScore{leg(100, 20, 0, 1), leg(100, 20, 0, 1)})
	if !ok || p.Ms != 40 || p.LossPct != 0 || p.Score < 85 || p.Score > 93 {
		t.Fatalf("two clean legs: %+v %v", p, ok)
	}
	// Loss compounds: 2% and 3% is 4.9%.
	p, _ = meshPathScore([]meshScore{leg(70, 20, 2, 1), leg(60, 20, 3, 1)})
	if !within(p.LossPct, 4.9, 0.11) || p.Score > 55 || p.Score < 40 {
		t.Fatalf("lossy legs: %+v", p)
	}
	// Never over its worst leg, whatever the measures of the hour say.
	p, _ = meshPathScore([]meshScore{leg(100, 5, 0, 0), leg(35, 5, 0, 0)})
	if p.Score != 35 {
		t.Fatalf("held to its worst leg: %+v", p)
	}
	// Provisional where a leg is; no path over a leg that does not answer.
	a := leg(90, 10, 0, 0)
	a.Provisional = true
	if p, _ = meshPathScore([]meshScore{a, leg(90, 10, 0, 0)}); !p.Provisional {
		t.Fatal("a provisional leg makes a sure path")
	}
	for _, dead := range []meshScore{leg(0, 10, 100, 0), leg(50, 0, 0, 0)} {
		if _, ok := meshPathScore([]meshScore{leg(90, 10, 0, 0), dead}); ok {
			t.Fatalf("a path over a dead leg: %+v", dead)
		}
	}
	if _, ok := meshPathScore([]meshScore{leg(90, 10, 0, 0)}); ok {
		t.Fatal("one leg is not a path")
	}
}

func TestMeshPathsTo(t *testing.T) {
	// From here: far is reached badly, mid and hop well. mid reaches far
	// well; hop reaches far only through mid.
	mine := map[string]meshScore{"far": leg(30, 300, 4, 40), "mid": leg(95, 25, 0, 1), "hop": leg(97, 15, 0, 1), "alone": leg(99, 5, 0, 0)}
	far := map[string]map[string]meshScore{
		"mid": {"far": leg(92, 40, 0, 2), "hop": leg(96, 20, 0, 1)},
		"hop": {"mid": leg(96, 20, 0, 1), "far": leg(20, 350, 6, 50)},
	}
	got := meshPathsTo("far", mine, far, meshPathsMost)
	if len(got) != 3 {
		t.Fatalf("%d paths: %+v", len(got), got)
	}
	if strings.Join(got[0].Via, ">") != "mid" || got[0].Ms != 65 || got[0].Score < 60 {
		t.Fatalf("the best path: %+v", got[0])
	}
	if strings.Join(got[1].Via, ">") != "hop>mid" || got[1].Ms != 75 || got[1].Score >= got[0].Score {
		t.Fatalf("the second: %+v", got[1])
	}
	if strings.Join(got[2].Via, ">") != "hop" || got[2].Score > 20 {
		t.Fatalf("the third: %+v", got[2])
	}
	// A computer that has said nothing gives no path; none goes through the
	// destination or back through itself.
	if got := meshPathsTo("alone", mine, far, meshPathsMost); len(got) != 0 {
		t.Fatalf("to a computer nobody reported: %+v", got)
	}
	for _, p := range meshPathsTo("mid", mine, far, meshPathsMost) {
		if strings.Contains(strings.Join(p.Via, ">"), "mid") {
			t.Fatalf("through the destination: %+v", p)
		}
	}
}

func TestMeshScoresAreToldToAPeerThatMeasures(t *testing.T) {
	releaseFixture(t)
	reset := func() {
		meshQuality.Lock()
		meshQuality.loaded, meshQuality.m, meshQuality.dirty = false, nil, false
		meshQuality.Unlock()
		meshFar.Lock()
		meshFar.m = nil
		meshFar.Unlock()
	}
	reset()
	t.Cleanup(reset)
	now := time.Now()
	meshQualityAdd("macOther01", meshRound{At: now.Unix(), Sent: 5, Got: 5, Ms: 30, Jitter: 1, Road: "direct"})
	p, _ := meshPeerByAgent("macOther01")
	// The fixture's peer is this machine's own door: what comes back is this
	// machine's own score for the peer.
	if !meshFarAsk(p) {
		t.Fatal("not told")
	}
	far := meshFarNow(now)
	if s, ok := far["macOther01"]["macOther01"]; !ok || s.Ms != 30 || s.Score != 95 {
		t.Fatalf("what was told: %+v", far)
	}
	if got := meshFarNow(now.Add(meshFarFresh + time.Minute)); len(got) != 0 {
		t.Fatalf("still gone by when stale: %+v", got)
	}
	noStreamsSoon(t)
	// Not told to a computer that does not measure, nor with the switch off.
	meshReleasePeer = func(meshPeer) bool { return false }
	if meshFarAsk(p) {
		t.Fatal("told a computer that does not measure")
	}
	meshReleasePeer = func(p meshPeer) bool { return p.Agent == "macOther01" }
	if err := setMeshMeasure("off"); err != nil {
		t.Fatal(err)
	}
	if meshFarAsk(p) {
		t.Fatal("told with the switch off")
	}
	// Numbers that are not scores are not kept.
	bad := leg(50, 10, 0, 0)
	bad.LossPct = 400
	if meshScoreSane(bad) || !meshScoreSane(leg(50, 10, 0, 0)) {
		t.Fatal("meshScoreSane")
	}
	if meshSvcOK(meshSvcQuality) {
		t.Error("an entry may name quality")
	}
}

func TestMeshQualityAnswerCarriesPaths(t *testing.T) {
	links := []meshQualityLink{{Agent: "far", Score: leg(30, 300, 4, 40)}, {Agent: "mid", Score: leg(95, 25, 0, 1)}}
	meshFar.Lock()
	meshFar.m = map[string]meshFarView{"mid": {at: time.Now(), links: map[string]meshScore{"far": leg(92, 40, 0, 2)}}}
	meshFar.Unlock()
	t.Cleanup(func() { meshFar.Lock(); meshFar.m = nil; meshFar.Unlock() })
	// A computer that has not said it carries gives no path.
	meshPathsFill(links, time.Now(), meshPathsMost)
	if len(links[0].Paths) != 0 {
		t.Fatalf("through a computer that does not carry: %+v", links[0].Paths)
	}
	meshFar.Lock()
	meshFar.m["mid"] = meshFarView{at: time.Now(), carries: true, links: map[string]meshScore{"far": leg(92, 40, 0, 2)}}
	meshFar.Unlock()
	meshPathsFill(links, time.Now(), meshPathsMost)
	if len(links[0].Paths) != 1 || !links[0].Paths[0].Better || links[0].Paths[0].Via[0] != "mid" {
		t.Fatalf("far: %+v", links[0].Paths)
	}
	if len(links[1].Paths) != 0 {
		t.Fatalf("mid: %+v", links[1].Paths)
	}
}

// noStreamsSoon: the far end of a loop-back stream ends a moment after this
// end has its answer.
func noStreamsSoon(t *testing.T) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		meshStreams.Lock()
		n := meshStreams.n
		meshStreams.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%d streams counted with none open", n)
		}
	}
}

func TestMeshFarForPageFitsTheFrame(t *testing.T) {
	meshFar.Lock()
	meshFar.m = map[string]meshFarView{}
	for _, a := range []string{"boxA000001", "boxB000001", "boxC000001"} {
		v := meshFarView{at: time.Now(), links: map[string]meshScore{}}
		for _, b := range []string{"boxA000001", "boxB000001", "boxC000001", "boxD000001"} {
			v.links[b] = leg(80, 20, 0, 1)
		}
		meshFar.m[a] = v
	}
	meshFar.Unlock()
	t.Cleanup(func() { meshFar.Lock(); meshFar.m = nil; meshFar.Unlock() })
	all, cut := meshFarForPage(time.Now(), 1<<20)
	if cut || len(all) != 3 || len(all["boxB000001"]) != 4 || all["boxA000001"]["boxD000001"].Ms != 20 {
		t.Fatalf("with room: %v %+v", cut, all)
	}
	one, _ := json.Marshal(all["boxA000001"])
	some, cut := meshFarForPage(time.Now(), 2*(len(one)+18)+5)
	if !cut || len(some) != 2 || some["boxC000001"] != nil {
		t.Fatalf("with room for two: %v %d", cut, len(some))
	}
	if none, cut := meshFarForPage(time.Now(), 0); !cut || len(none) != 0 {
		t.Fatalf("with no room: %v %d", cut, len(none))
	}
}

func TestMeshPathsOrderIsTheSameEveryTime(t *testing.T) {
	mine := map[string]meshScore{}
	far := map[string]map[string]meshScore{}
	for _, c := range []string{"c1", "c2", "c3", "c4", "c5"} {
		mine[c] = leg(90, 20, 0, 1)
		far[c] = map[string]meshScore{"dst": leg(90, 20, 0, 1)}
		for _, d := range []string{"c1", "c2", "c3", "c4", "c5"} {
			if d != c {
				far[c][d] = leg(90, 20, 0, 1)
			}
		}
	}
	first := meshPathsTo("dst", mine, far, meshPathsMost)
	if len(first) != 3 || cap(first) != 3 || first[0].Via[0] != "c1" || first[2].Via[0] != "c3" {
		t.Fatalf("%+v (cap %d)", first, cap(first))
	}
	for i := 0; i < 30; i++ {
		again := meshPathsTo("dst", mine, far, meshPathsMost)
		for j := range again {
			if strings.Join(again[j].Via, ">") != strings.Join(first[j].Via, ">") {
				t.Fatalf("order changed: %+v then %+v", first, again)
			}
		}
	}
}
