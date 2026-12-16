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
	got, _ := gatherQuota([]string{"a", "b"}, provCh, cpaCh)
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
	got, _ := gatherQuota([]string{"fast", "slow", "new"}, provCh, cpaCh)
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
