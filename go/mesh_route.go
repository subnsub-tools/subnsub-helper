package main

// mesh route — the road a new stream takes, chosen by the scores: straight
// to the other computer, or through one or two of the owner's others when
// that has scored better (user 2026-12-20: where two computers may reach one
// another, reaching through others needs no further leave; what is carried
// is the two ends' own encrypted session, as a relay between peers is).
//
// WHAT IS NOT CHANGED. Whether a computer may ask a service of another is the
// owner's rules, judged at the destination against the caller's own identity
// (mesh_stream.go meshAnswer). A road chosen here opens nothing a straight
// one would not.
//
// WHO CARRIES. A computer that measures (mesh_probe.go) carries between the
// owner's other computers that measure: the same switch, on mains power by
// default and never a phone. `measure off` ends it. A road the owner's rules
// drew is as it was, and wins over this.
//
// WHEN A ROAD IS TAKEN. After each round of pings: the best road through
// others (mesh_paths.go) is wanted when it scores ten points over the
// straight one, five once it is in use; what is wanted becomes the road
// after three rounds in a row. Nothing provisional is gone by. Only new
// streams take it: one that is open stays where it is. A road through
// others that does not open is dropped and the stream goes straight.

import (
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// Rounds in a row before what is wanted becomes the road.
	meshRouteRounds = 3
	// How far over the straight road a road in use must stay.
	meshRouteKeep = 5.0
)

type meshRouteState struct {
	via    []string // in use; nil is straight there
	want   []string // the road that would be taken, and for how many rounds
	streak int
	bad    int // rounds in a row the road in use has not held its margin
}

var meshRoutes struct {
	sync.Mutex
	m map[string]*meshRouteState
}

// meshCarriesFor: this computer carries a stream from p onward to next
// without a rule saying so: all three measure.
func meshCarriesFor(p, next meshPeer) bool {
	return meshMeasuring() && meshReleasePeer(p) && meshReleasePeer(next)
}

// meshRouteUpdate takes the scores after a round and moves each peer's road
// toward what they say.
func meshRouteUpdate(links []meshQualityLink) {
	// Said once the lock is let go: the log may be slow, and a stream being
	// opened must not wait on it.
	type moved struct {
		l   meshQualityLink
		via []string
	}
	var said []moved
	defer func() {
		for _, m := range said {
			meshRouteSay(m.l, m.via)
		}
	}()
	meshRoutes.Lock()
	defer meshRoutes.Unlock()
	if meshRoutes.m == nil {
		meshRoutes.m = map[string]*meshRouteState{}
	}
	seen := map[string]bool{}
	for _, l := range links {
		seen[l.Agent] = true
		st := meshRoutes.m[l.Agent]
		if st == nil {
			st = &meshRouteState{}
			meshRoutes.m[l.Agent] = st
		}
		// The best road ten over the straight one, and whether the one in
		// use still holds five. The paths come best first.
		var best []string
		holds := false
		if !l.Score.Provisional {
			for _, p := range l.Paths {
				if p.Provisional {
					continue
				}
				if len(st.via) > 0 && slices.Equal(p.Via, st.via) && p.Score >= l.Score.Score+meshRouteKeep {
					holds = true
				}
				if best == nil && p.Score >= l.Score.Score+meshPathBetter {
					best = p.Via
				}
			}
		}
		if holds {
			// Kept, though another now scores more.
			st.bad, st.want, st.streak = 0, nil, 0
			continue
		}
		if len(st.via) > 0 {
			st.bad++
		}
		switch {
		case best == nil:
			st.want, st.streak = nil, 0
		case st.streak > 0 && slices.Equal(best, st.want):
			st.streak++
		default:
			st.want, st.streak = slices.Clone(best), 1
		}
		was := st.via
		switch {
		case st.streak >= meshRouteRounds:
			st.via, st.want, st.streak, st.bad = st.want, nil, 0, 0
		case st.bad >= meshRouteRounds:
			// It has not held for three rounds and nothing has stood long
			// enough to take its place: straight there meanwhile.
			st.via, st.bad = nil, 0
		}
		if !slices.Equal(was, st.via) {
			said = append(said, moved{l, slices.Clone(st.via)})
		}
	}
	for agent := range meshRoutes.m {
		if !seen[agent] {
			delete(meshRoutes.m, agent)
		}
	}
}

// meshRouteSay writes a change of road into this machine's log: the only
// trace of when the roads moved, and on what scores.
func meshRouteSay(l meshQualityLink, via []string) {
	// A computer the owner's rules route to is reached by the rule's road
	// whatever the scores choose: nothing moved, nothing is said.
	if p, ok := meshPeerByAgent(l.Agent); ok && len(p.Via) > 0 {
		return
	}
	if len(via) == 0 {
		warnf("mesh: new connections to %s go straight there again (scores %.0f)", meshPeerLabel(l.Agent), l.Score.Score)
		return
	}
	names := make([]string, len(via))
	score := 0.0
	for i, a := range via {
		names[i] = meshPeerLabel(a)
	}
	for _, p := range l.Paths {
		if slices.Equal(p.Via, via) {
			score = p.Score
		}
	}
	warnf("mesh: new connections to %s go through %s now (straight scores %.0f, that way %.0f)", meshPeerLabel(l.Agent), strings.Join(names, " then "), l.Score.Score, score)
}

// meshRouteAuto is the road the scores chose to the peer: nil, straight.
// Every computer on it must still be one that carries.
func meshRouteAuto(agent string) []string {
	if !meshMeasuring() {
		return nil
	}
	meshRoutes.Lock()
	var via []string
	if st := meshRoutes.m[agent]; st != nil {
		via = slices.Clone(st.via)
	}
	meshRoutes.Unlock()
	if len(via) == 0 {
		return nil
	}
	carriers := meshFarCarriers(time.Now())
	for _, c := range via {
		p, ok := meshPeerByAgent(c)
		if !ok || !p.live() || p.Addr == "" || !meshReleasePeer(p) || !carriers[c] {
			return nil
		}
	}
	return via
}

// meshRouteDrop forgets the chosen road to the peer, where it is still the
// one that did not open.
func meshRouteDrop(agent string, via []string) {
	dropped := false
	meshRoutes.Lock()
	if st := meshRoutes.m[agent]; st != nil && len(st.via) > 0 && slices.Equal(st.via, via) {
		st.via, st.want, st.streak, st.bad = nil, nil, 0, 0
		dropped = true
	}
	meshRoutes.Unlock()
	if dropped {
		names := make([]string, len(via))
		for i, a := range via {
			names[i] = meshPeerLabel(a)
		}
		warnf("mesh: the road to %s through %s did not open; new connections go straight there", meshPeerLabel(agent), strings.Join(names, " then "))
	}
}

// meshOpenRouted opens ask on d by via and, where via was the scores' choice
// (auto) and the road failed before the request reached d, straight there.
// It says the road the stream is on. What d itself answered is never asked
// twice.
func meshOpenRouted(d meshPeer, via []string, auto bool, ask meshSvcAsk) (*meshOpened, string, []string) {
	var sent bool
	o, code := meshOpenAskAt(d.Agent, via, ask, &sent)
	if o == nil && auto && !sent && meshRouteFell(code) {
		meshRouteDrop(d.Agent, via)
		via = nil
		o, code = meshOpenAsk(d.Agent, nil, ask)
	}
	return o, code, via
}

// meshRouteFor is the road a stream to d takes when nobody named one: the
// owner's rule where there is one, the scores' choice otherwise. auto says
// which.
func meshRouteFor(d meshPeer) (via []string, auto bool) {
	if len(d.Via) > 0 {
		return d.Via, false
	}
	if !meshReleasePeer(d) {
		return nil, false
	}
	via = meshRouteAuto(d.Agent)
	return via, len(via) > 0
}

// meshRouteFell: a code that says the road, not the destination, failed.
func meshRouteFell(code string) bool {
	switch code {
	case "no-route", "carry-off", "not-allowed", "unreachable", "refused-door", "bad-route", "busy", "unavailable":
		return true
	}
	return false
}
