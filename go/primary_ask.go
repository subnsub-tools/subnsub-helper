package main

// primary_ask.go — a member's word to its primary that the list of the
// owner's Macs may have changed here.
//
// The primary gives the list out (primary.go): every ten minutes, and when
// its roster changes. Neither says anything when out is put on a Mac that has
// long been a member, or when a Mac is back after the primary had given up on
// it; until the next round, or for as long as the primary held a connection
// that had died, that Mac was on nobody's list and the others only timed out
// (user 2026-12-05: m1 showed the MacBook Pro as not connected). So a member
// asks for a round itself:
//
//   - when its tunnel comes up, and when this Mac wakes;
//   - when out first asks this helper something;
//   - when out could not reach another Mac, at most every five minutes;
//   - when the owner opens Multiple Macs in out ({"op":"sync"} on put.sock).
//
// It asks on the way the files take (host.go): the key and the address the
// primary already knows it by, and one more path beside the three,
//
//	POST /v1/host/sync  →  {"ok":true}, and a round soon after
//
// which carries nothing and is answered with nothing. The list itself still
// goes only as the primary's signed put-key and put-peer over each member's
// own tunnel, so asking widens nobody's trust.

import (
	"context"
	"sync"
	"time"
)

const (
	hostSyncPath = "/v1/host/sync"
	// After an answered ask, how long another is the same one. Opening
	// Multiple Macs twice, or waking just as the tunnel comes back, is one.
	primaryAskGap = 15 * time.Second
	// The same for a Mac out could not reach, which it goes on trying.
	primaryAskGapUnreached = 5 * time.Minute
)

// The waits before each try of one ask; the first lets a network that is
// coming back come back. After the last the next reason to ask begins again.
var primaryAskWaits = []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second, time.Minute, 5 * time.Minute}

var primaryAskCh = make(chan struct{}, 1)

var primaryAsked struct {
	sync.Mutex
	at time.Time // the last ask the primary answered
}

// primaryAsk asks the primary for a round, unless one was asked for within
// gap. On the primary itself it is a round.
func primaryAsk(gap time.Duration) {
	if !putSupported {
		return
	}
	primaryAsked.Lock()
	recent := gap > 0 && !primaryAsked.at.IsZero() && time.Since(primaryAsked.at) < gap
	primaryAsked.Unlock()
	if recent {
		return
	}
	select {
	case primaryAskCh <- struct{}{}:
	default:
	}
}

// primaryAskOnce makes one try: true when there is nothing more to try — it
// was answered, or there is no primary to ask.
func primaryAskOnce(ctx context.Context) bool {
	if primaryIsPrimary() {
		primaryWake()
	} else {
		addr := hostAtRead()
		if addr == "" || hostOff() {
			return true
		}
		road, err := hostRoadFor(addr)
		if err != nil {
			return false
		}
		defer road.Close()
		// A refusal is an answer: an older primary has no such path, and
		// one this Mac is no longer a member of has no list for it.
		if _, err := road.sync(ctx); err != nil {
			return false
		}
	}
	primaryAsked.Lock()
	primaryAsked.at = time.Now()
	primaryAsked.Unlock()
	return true
}

// runPrimaryAsk carries the asks for as long as the carrier lives. A new
// reason to ask while one is being retried begins the waits again.
func runPrimaryAsk(ctx context.Context) {
	if !putSupported {
		return
	}
	// The tunnel has just come up. The primary's own rounds begin with its
	// coordinator.
	if !primaryIsPrimary() {
		primaryAsk(0)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-primaryAskCh:
		}
		for i := 0; i < len(primaryAskWaits); i++ {
			t := time.NewTimer(primaryAskWaits[i])
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-primaryAskCh:
				t.Stop()
				i = -1
				continue
			case <-t.C:
			}
			if primaryAskOnce(ctx) {
				break
			}
		}
	}
}

// primaryWoke: this Mac was asleep. No tunnel outlives that, and one that has
// died does not say so: the primary's to its members and a member's to its
// primary begin afresh, and the list is asked for.
func primaryWoke() {
	primaryConnsStale("")
	hostForgetRoad()
	primaryAsk(0)
}
