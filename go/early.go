package main

// Early readings: after a refresh pressed on the page, a reading leaves
// without waiting for the slowest vendor.
//
// A collection asks every vendor at once and used to wait for all of them,
// so one slow answer — Antigravity's CLI takes six seconds to start, and any
// vendor may take its whole deadline on a bad day — held back every figure
// that had already landed, on the machine and on the card. For
// earlyPressWindow after a press, a collection waits a moment and then goes
// with what it has: a vendor still being asked is carried as this process
// last read it (earlyHeld), and one never read is waited for as before, since
// a reading must not lose a tile it had.
//
// The moment is the caller's: earlyWait for the tunnel, whose page is sent
// the reading again as each vendor left behind answers (earlyNews) — a
// vendor that answers in a second is on the card in a second, whatever the
// slowest takes (measured 2026-12-17: Claude 0.3 s, Amp 1 s, CLI Proxy API
// 3 s, Antigravity 4 to 6 s, and all of them waited 2.5 s and then for the
// last). earlyWaitPush for the relay's push, which cannot follow each answer
// (the relay takes one push a machine every two seconds) and is woken once,
// when all of them have answered (earlyLanded).
//
// A vendor a collection left behind is flying until it answers. A
// collection made meanwhile does not wait for it at all: the reading sent
// for one answer must not sit out the moment again for the others.
//
// Outside that window nothing changes: every collection waits for every
// vendor.

import (
	"sync"
	"time"
)

const (
	earlyWait        = 400 * time.Millisecond
	earlyWaitPush    = 2500 * time.Millisecond
	earlyPressWindow = 90 * time.Second
)

// CPA's place among the flying, beside the collectors' ids.
const earlyCPA = "\x00cpa"

var early struct {
	sync.Mutex
	pressAt time.Time
	// The press a late answer belongs to, and the last one already woken
	// for: a vendor that is slow at every collection wakes nothing twice.
	pressSeq, wokeSeq uint64
	// The vendors a collection left behind that have not answered yet, by
	// their collector's id (earlyCPA for CPA).
	flying map[string]bool
	// The last reading of each vendor, by its collector's id, and CPA's.
	prov    map[string]Provider
	cpa     cpaResult
	cpaHave bool
	// Counts the readings sent again, for the tunnel's memo (direct.go).
	gen uint64
	// The tunnel's open streams, each told when a late answer lands.
	subs map[chan struct{}]struct{}
}

// earlyPress notes a refresh pressed on the page (pace.go quotaForceFor).
func earlyPress() {
	early.Lock()
	early.pressAt = time.Now()
	early.pressSeq++
	early.Unlock()
}

func earlyKeepProv(id string, p Provider) {
	early.Lock()
	if early.prov == nil {
		early.prov = map[string]Provider{}
	}
	early.prov[id] = p
	early.Unlock()
}

func earlyKeepCPA(c cpaResult) {
	c.providers = append([]Provider(nil), c.providers...)
	early.Lock()
	early.cpa, early.cpaHave = c, true
	early.Unlock()
}

func earlyGen() uint64 {
	early.Lock()
	defer early.Unlock()
	return early.gen
}

// earlyWatch is one stream's line for late answers; the func ends it.
func earlyWatch() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	early.Lock()
	if early.subs == nil {
		early.subs = map[chan struct{}]struct{}{}
	}
	early.subs[ch] = struct{}{}
	early.Unlock()
	return ch, func() {
		early.Lock()
		delete(early.subs, ch)
		early.Unlock()
	}
}

// earlyNews: a vendor left behind has answered. The first to say so for
// that vendor has every open stream sent the reading again; a collection
// made meanwhile, whose own ask of the vendor answers a moment later with
// the same figures, says nothing new.
func earlyNews(id string) {
	early.Lock()
	if !early.flying[id] {
		early.Unlock()
		return
	}
	delete(early.flying, id)
	early.gen++
	for ch := range early.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	early.Unlock()
}

// earlyLanded: the vendors one collection left behind have all answered.
// The push loop is woken, once for each press.
func earlyLanded(seq uint64) {
	early.Lock()
	if early.wokeSeq == seq {
		early.Unlock()
		return
	}
	early.wokeSeq = seq
	early.Unlock()
	wakePush()
}

type provLanded struct {
	i int
	p Provider
}

// gatherQuota takes the collectors' answers and CPA's as they land: all of
// them, or — inside the window after a press — what has landed by wait, the
// rest as last read; a vendor already flying is not waited for. ids are the
// collectors' ids in the reading's order. Both channels hold every answer
// without a reader, so a collector never waits on this.
func gatherQuota(ids []string, provCh <-chan provLanded, cpaCh <-chan cpaResult, wait time.Duration) ([]Provider, cpaResult) {
	n := len(ids)
	results := make([]Provider, n)
	have := make([]bool, n)
	var cpa cpaResult
	cpaIn := false
	left := n + 1

	early.Lock()
	on := !early.pressAt.IsZero() && time.Since(early.pressAt) < earlyPressWindow
	seq := early.pressSeq
	fly := map[string]bool{}
	if on {
		for id := range early.flying {
			fly[id] = true
		}
	}
	early.Unlock()
	var timer <-chan time.Time
	if on {
		t := time.NewTimer(wait)
		defer t.Stop()
		timer = t.C
	}
	fired := false
	// Whether all that is still out was flying before this collection.
	onlyFlying := func() bool {
		if len(fly) == 0 || (!cpaIn && !fly[earlyCPA]) {
			return false
		}
		for i := range have {
			if !have[i] && !fly[ids[i]] {
				return false
			}
		}
		return true
	}
	// Whether everything still out has an earlier reading to stand in.
	covered := func() bool {
		early.Lock()
		defer early.Unlock()
		if !cpaIn && !early.cpaHave {
			return false
		}
		for i := range have {
			if !have[i] {
				if _, ok := early.prov[ids[i]]; !ok {
					return false
				}
			}
		}
		return true
	}
	for left > 0 {
		if (fired || onlyFlying()) && covered() {
			break
		}
		select {
		case d := <-provCh:
			results[d.i], have[d.i] = d.p, true
			earlyKeepProv(ids[d.i], d.p)
			left--
		case c := <-cpaCh:
			cpa, cpaIn = c, true
			earlyKeepCPA(c)
			left--
		case <-timer:
			fired, timer = true, nil
		}
	}
	if left == 0 {
		return results, cpa
	}
	early.Lock()
	if early.flying == nil {
		early.flying = map[string]bool{}
	}
	for i := range have {
		if !have[i] {
			results[i] = early.prov[ids[i]]
			early.flying[ids[i]] = true
		}
	}
	if !cpaIn {
		cpa = early.cpa
		cpa.providers = append([]Provider(nil), cpa.providers...)
		early.flying[earlyCPA] = true
	}
	early.Unlock()
	go func(left int) {
		for left > 0 {
			select {
			case d := <-provCh:
				earlyKeepProv(ids[d.i], d.p)
				earlyNews(ids[d.i])
			case c := <-cpaCh:
				earlyKeepCPA(c)
				earlyNews(earlyCPA)
			}
			left--
		}
		earlyLanded(seq)
	}(left)
	return results, cpa
}
