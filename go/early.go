package main

// Early readings: after a refresh pressed on the page, a reading leaves
// without waiting for the slowest vendor.
//
// A collection asks every vendor at once and used to wait for all of them,
// so one slow answer — Antigravity's CLI takes six seconds to start, and any
// vendor may take its whole deadline on a bad day — held back every figure
// that had already landed, on the machine and on the card. For
// earlyPressWindow after a press, a collection waits earlyWait and then goes
// with what it has: a vendor still being asked is carried as this process
// last read it (earlyHeld), and one never read is waited for as before, since
// a reading must not lose a tile it had. When the vendors left behind have
// all answered, the push loop is woken and every open stream on the tunnel
// is sent the reading again (earlyLanded), once for each press.
//
// Outside that window nothing changes: every collection waits for every
// vendor.

import (
	"sync"
	"time"
)

const (
	earlyWait        = 2500 * time.Millisecond
	earlyPressWindow = 90 * time.Second
)

var early struct {
	sync.Mutex
	pressAt time.Time
	// The press a late answer belongs to, and the last one already woken
	// for: a vendor that is slow at every collection wakes nothing twice.
	pressSeq, wokeSeq uint64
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

// earlyLanded: the vendors one collection left behind have all answered.
func earlyLanded(seq uint64) {
	early.Lock()
	if early.wokeSeq == seq {
		early.Unlock()
		return
	}
	early.wokeSeq = seq
	early.gen++
	for ch := range early.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	early.Unlock()
	wakePush()
}

type provLanded struct {
	i int
	p Provider
}

// gatherQuota takes the collectors' answers and CPA's as they land: all of
// them, or — inside the window after a press — what has landed by earlyWait,
// the rest as last read. ids are the collectors' ids in the reading's order.
// Both channels hold every answer without a reader, so a collector never
// waits on this.
func gatherQuota(ids []string, provCh <-chan provLanded, cpaCh <-chan cpaResult) ([]Provider, cpaResult) {
	n := len(ids)
	results := make([]Provider, n)
	have := make([]bool, n)
	var cpa cpaResult
	cpaIn := false
	left := n + 1

	early.Lock()
	on := !early.pressAt.IsZero() && time.Since(early.pressAt) < earlyPressWindow
	seq := early.pressSeq
	early.Unlock()
	var timer <-chan time.Time
	if on {
		t := time.NewTimer(earlyWait)
		defer t.Stop()
		timer = t.C
	}
	fired := false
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
		if fired && covered() {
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
	for i := range have {
		if !have[i] {
			results[i] = early.prov[ids[i]]
		}
	}
	if !cpaIn {
		cpa = early.cpa
		cpa.providers = append([]Provider(nil), cpa.providers...)
	}
	early.Unlock()
	go func(left int) {
		for left > 0 {
			select {
			case d := <-provCh:
				earlyKeepProv(ids[d.i], d.p)
			case c := <-cpaCh:
				earlyKeepCPA(c)
			}
			left--
		}
		earlyLanded(seq)
	}(left)
	return results, cpa
}
