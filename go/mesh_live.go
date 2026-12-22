package main

// live roads — which peers this computer has a stream with right now, and
// by which road each goes: the base network both are on (a tailnet), or
// this network's own tunnel, straight or through a relay. For the page
// that draws who reaches whom (Security): a square there says what the
// rules allow, and this says what is going on. Asked with mesh-links,
// whose answer carries it as "live"; nothing is measured for it and
// nothing is kept on disk.
//
// A stream counts for the computer that opened it ("o") and for the one
// that took it ("i"), each under the other's id. One that ended a moment
// ago still counts for liveLinger, so that a page asking every few seconds
// does not see a road go and come back between two streams.

import (
	"sync"
	"time"
)

const (
	liveTailnet = "tailnet"
	liveDirect  = "direct"
	liveDerp    = "derp"
	// The tunnel, and nobody asked which way it found.
	liveTunnel = "tunnel"

	liveLinger = 20 * time.Second
	liveMost   = 512
)

type liveKey struct {
	agent string
	road  string
	out   bool
}

type liveCount struct {
	n    int
	last time.Time
}

var liveRoads struct {
	sync.Mutex
	m map[liveKey]*liveCount
}

// liveRoad is a road by one of the names a page is told.
func liveRoad(r string) string {
	switch r {
	case liveTailnet, liveDirect, liveDerp:
		return r
	}
	return liveTunnel
}

// liveNote counts a stream with the peer until the func it returns is
// called; out: this computer opened it.
func liveNote(agent, road string, out bool) func() {
	if agent == "" {
		return func() {}
	}
	k := liveKey{agent: agent, road: liveRoad(road), out: out}
	liveRoads.Lock()
	if liveRoads.m == nil {
		liveRoads.m = map[liveKey]*liveCount{}
	}
	c := liveRoads.m[k]
	if c == nil {
		if len(liveRoads.m) >= liveMost {
			liveSweepLocked(time.Now())
		}
		c = &liveCount{}
		liveRoads.m[k] = c
	}
	c.n++
	liveRoads.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			liveRoads.Lock()
			if c := liveRoads.m[k]; c != nil {
				if c.n > 0 {
					c.n--
				}
				c.last = time.Now()
			}
			liveRoads.Unlock()
		})
	}
}

// liveWith has the stream counted for as long as it is tracked: end is the
// func that forgets the stream (putTrack, meshTrack), and the one returned
// does that and stops the counting.
func liveWith(end func(), agent, road string, out bool) func() {
	done := liveNote(agent, road, out)
	return func() {
		end()
		done()
	}
}

func liveSweepLocked(now time.Time) {
	for k, c := range liveRoads.m {
		if c.n == 0 && now.Sub(c.last) >= liveLinger {
			delete(liveRoads.m, k)
		}
	}
}

// liveSeen is what a page is told of one peer: road → streams, opened here
// ("o") and taken here ("i").
type liveSeen struct {
	Out map[string]int `json:"o,omitempty"`
	In  map[string]int `json:"i,omitempty"`
}

// liveNow are the peers with a stream now, or one that ended within
// liveLinger (counted as one).
func liveNow() map[string]liveSeen {
	now := time.Now()
	out := map[string]liveSeen{}
	liveRoads.Lock()
	defer liveRoads.Unlock()
	liveSweepLocked(now)
	for k, c := range liveRoads.m {
		n := c.n
		if n == 0 {
			n = 1
		}
		s := out[k.agent]
		if k.out {
			if s.Out == nil {
				s.Out = map[string]int{}
			}
			s.Out[k.road] += n
		} else {
			if s.In == nil {
				s.In = map[string]int{}
			}
			s.In[k.road] += n
		}
		out[k.agent] = s
	}
	return out
}

// livePutRoad is the tunnel's road to a put peer as its client last found
// it, for a stream that peer opened.
func livePutRoad(agent string) string {
	putClients.Lock()
	defer putClients.Unlock()
	if pc := putClients.m[agent]; pc != nil {
		return liveRoad(pc.via)
	}
	return liveTunnel
}

// liveMeshRoad is the tunnel's road to a mesh peer as last measured for a
// page (mesh_links.go), where the stream goes straight to it.
func liveMeshRoad(agent string, straight bool) string {
	if !straight {
		return liveTunnel
	}
	meshLinks.Lock()
	defer meshLinks.Unlock()
	if l, ok := meshLinks.m[agent]; ok && l.Err == "" {
		return liveRoad(l.Road)
	}
	return liveTunnel
}
