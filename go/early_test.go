package main

import (
	"testing"
	"time"
)

func earlyReset() {
	early.Lock()
	early.pressAt = time.Time{}
	early.pressSeq, early.wokeSeq, early.gen = 0, 0, 0
	early.prov, early.cpa, early.cpaHave = nil, cpaResult{}, false
	early.flying = nil
	early.Unlock()
	select {
	case <-pushWake:
	default:
	}
}

// Without a press every answer is waited for, however slow.
func TestGatherQuotaWaitsForAllWithoutAPress(t *testing.T) {
	earlyReset()
	provCh := make(chan provLanded, 2)
	cpaCh := make(chan cpaResult, 1)
	cpaCh <- cpaResult{}
	provCh <- provLanded{0, Provider{ID: "a", OK: true}}
	go func() {
		time.Sleep(60 * time.Millisecond)
		provCh <- provLanded{1, Provider{ID: "b", OK: true}}
	}()
	got, _ := gatherQuota([]string{"a", "b"}, provCh, cpaCh, earlyWait)
	if !got[0].OK || !got[1].OK {
		t.Fatalf("reading %+v, want both answers", got)
	}
}

// After a press a slow vendor is carried as last read, and its answer wakes
// the push loop and the tunnel's streams once it lands; a vendor never read
// is waited for.
func TestGatherQuotaGoesEarlyAfterAPress(t *testing.T) {
	earlyReset()
	earlyKeepProv("slow", Provider{ID: "slow", OK: true, Name: "old"})
	earlyKeepCPA(cpaResult{})
	sub, end := earlyWatch()
	defer end()
	earlyPress()

	provCh := make(chan provLanded, 3)
	cpaCh := make(chan cpaResult, 1)
	cpaCh <- cpaResult{}
	provCh <- provLanded{0, Provider{ID: "fast", OK: true}}
	release := make(chan struct{})
	go func() {
		// Never read before: the reading waits for it past the early wait.
		time.Sleep(earlyWait + 200*time.Millisecond)
		provCh <- provLanded{2, Provider{ID: "new", OK: true}}
		<-release
		provCh <- provLanded{1, Provider{ID: "slow", OK: true, Name: "fresh"}}
	}()
	began := time.Now()
	got, _ := gatherQuota([]string{"fast", "slow", "new"}, provCh, cpaCh, earlyWait)
	if d := time.Since(began); d < earlyWait || d > earlyWait+2*time.Second {
		t.Fatalf("returned after %v", d)
	}
	if !got[0].OK || got[1].Name != "old" || !got[2].OK {
		t.Fatalf("reading %+v, want fast, the old slow one, and new", got)
	}
	gen := earlyGen()
	close(release)
	select {
	case <-sub:
	case <-time.After(2 * time.Second):
		t.Fatal("the stream was not told of the late answer")
	}
	select {
	case <-pushWake:
	case <-time.After(time.Second):
		t.Fatal("the push loop was not woken")
	}
	if earlyGen() == gen {
		t.Fatal("the tunnel's memo was not put out of date")
	}
	early.Lock()
	name := early.prov["slow"].Name
	early.Unlock()
	if name != "fresh" {
		t.Fatalf("kept %q for the slow vendor, want its late answer", name)
	}
}

// A vendor left behind is flying: a collection made before it answers does
// not wait for it, and its answer is told to the streams once, whichever
// collection's ask brings it.
func TestGatherQuotaDoesNotWaitForAFlyingVendor(t *testing.T) {
	earlyReset()
	earlyKeepProv("slow", Provider{ID: "slow", OK: true, Name: "old"})
	earlyKeepCPA(cpaResult{})
	sub, end := earlyWatch()
	defer end()
	earlyPress()

	ids := []string{"fast", "slow"}
	first := make(chan provLanded, 2)
	firstCPA := make(chan cpaResult, 1)
	firstCPA <- cpaResult{}
	first <- provLanded{0, Provider{ID: "fast", OK: true}}
	got, _ := gatherQuota(ids, first, firstCPA, 50*time.Millisecond)
	if got[1].Name != "old" {
		t.Fatalf("the first reading: %+v", got)
	}

	// The second collection: its own ask of the slow vendor is still out.
	second := make(chan provLanded, 2)
	secondCPA := make(chan cpaResult, 1)
	secondCPA <- cpaResult{}
	second <- provLanded{0, Provider{ID: "fast", OK: true}}
	began := time.Now()
	got, _ = gatherQuota(ids, second, secondCPA, 5*time.Second)
	if d := time.Since(began); d > time.Second {
		t.Fatalf("a collection waited %v for a vendor already flying", d)
	}
	if got[1].Name != "old" {
		t.Fatalf("the second reading: %+v", got)
	}

	gen := earlyGen()
	first <- provLanded{1, Provider{ID: "slow", OK: true, Name: "fresh"}}
	select {
	case <-sub:
	case <-time.After(2 * time.Second):
		t.Fatal("the stream was not told of the late answer")
	}
	if earlyGen() != gen+1 {
		t.Fatalf("the memo moved %d times, want once", earlyGen()-gen)
	}
	// The same answer by the second collection's ask is no news.
	second <- provLanded{1, Provider{ID: "slow", OK: true, Name: "fresh"}}
	select {
	case <-sub:
		t.Fatal("the stream was told twice of one answer")
	case <-time.After(300 * time.Millisecond):
	}
	if earlyGen() != gen+1 {
		t.Fatalf("the memo moved %d times, want once", earlyGen()-gen)
	}
	// And a collection after it has landed waits for nothing.
	third := make(chan provLanded, 2)
	thirdCPA := make(chan cpaResult, 1)
	thirdCPA <- cpaResult{}
	third <- provLanded{0, Provider{ID: "fast", OK: true}}
	third <- provLanded{1, Provider{ID: "slow", OK: true, Name: "fresh"}}
	if got, _ = gatherQuota(ids, third, thirdCPA, 5*time.Second); got[1].Name != "fresh" {
		t.Fatalf("the third reading: %+v", got)
	}
}

// A reading somebody waits on takes the last token counts and does not wait
// for the pass that is due.
func TestTokenSnapshotHeldDoesNotWait(t *testing.T) {
	tokOut.Lock()
	was, wasAt := tokOut.last, tokOut.at
	held := &TokenUsage{}
	tokOut.last, tokOut.at = held, now()
	tokOut.Unlock()
	t.Cleanup(func() {
		tokOut.Lock()
		tokOut.last, tokOut.at = was, wasAt
		tokOut.Unlock()
	})
	if got := tokenSnapshotHeld(); got != held {
		t.Fatal("the last answer was not the one given")
	}
}
