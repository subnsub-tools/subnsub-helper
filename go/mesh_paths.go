package main

// mesh paths — what the road to a peer would score through one or two of
// the owner's other computers, set beside the road straight there. Worked
// out and shown; nothing is sent by it (the roads a stream takes are still
// the ones the owner's rules drew).
//
// WHERE THE OTHER LEGS COME FROM. A record here is this computer's own
// direction (mesh_quality.go). The leg from C to B is C's to measure, so the
// computers that measure tell one another their scores: every few minutes
// each asks the peers it measures, over the tunnel between the two (the
// service "quality", answered to computers that measure and to nobody else,
// like "release"). It is the scores as `links` prints them, with no history.
// Nothing of it goes through the relay, and it is kept in memory only.
//
// A PATH'S SCORE. Of the legs' last hour: the times add, the loss compounds,
// the jitters add as squares, the steadiness multiplies; scored as a road
// with those measures would be, three points off for each computer in
// between, and never over the lowest score among its legs (which carries
// each leg's history and its slow rise). Provisional where a leg is.
//
// "Better" is ten points over the road straight there.

import (
	"bufio"
	"encoding/json"
	"io"
	"math"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	meshSvcQuality = "quality"
	// Rounds between two askings of the peers, and how long what one said
	// is gone by.
	meshFarEvery = 5
	meshFarFresh = 15 * time.Minute
	// Off a path's score for each computer in between, and how far over the
	// straight road a path must be to be called better.
	meshPathHop    = 3.0
	meshPathBetter = 10.0
	// Paths given for one peer.
	meshPathsMost = 3
	meshFarMax    = 256 << 10
)

// meshFarLink is one of another computer's roads, as it scores it.
type meshFarLink struct {
	Agent string    `json:"agent"`
	Score meshScore `json:"score"`
}

type meshFarAnswer struct {
	Links []meshFarLink `json:"links"`
	// It carries streams between computers that measure (mesh_route.go).
	Carries bool `json:"carries,omitempty"`
}

var meshFar struct {
	sync.Mutex
	m map[string]meshFarView
}

type meshFarView struct {
	at      time.Time
	links   map[string]meshScore
	carries bool
}

// meshAnswerQuality tells a peer that measures this computer's scores.
func meshAnswerQuality(tc io.Writer, origin, door meshPeer) {
	o, has := meshPeerByAgent(origin.Agent)
	if _, at := meshPeerForNode(door.node); !at || !has || !o.live() || o.ID != origin.ID || !meshReleasePeer(o) || !meshMeasuring() {
		meshWriteLine(tc, meshSvcAnswer{Error: "not-allowed"})
		return
	}
	if meshWriteLine(tc, meshSvcAnswer{OK: true}) != nil {
		return
	}
	out := meshFarAnswer{Carries: true}
	// The scores alone: the paths are the asker's to work out.
	for _, l := range meshQualityNow(false, false).Links {
		out.Links = append(out.Links, meshFarLink{Agent: l.Agent, Score: l.Score})
	}
	meshWriteLine(tc, out)
}

// meshFarAsk asks one peer for its scores and keeps them.
func meshFarAsk(p meshPeer) bool {
	if !meshStreamStart() {
		return false
	}
	defer meshStreamEnd()
	o, code := meshOpenAsk(p.Agent, p.Via, meshSvcAsk{Svc: meshSvcQuality})
	if code != "" {
		return false
	}
	defer o.release()
	defer o.conn.Close()
	o.conn.SetDeadline(time.Now().Add(20 * time.Second))
	line, err := bufio.NewReaderSize(io.LimitReader(o.conn, meshFarMax), 4096).ReadBytes('\n')
	if err != nil {
		return false
	}
	var ans meshFarAnswer
	if json.Unmarshal(line, &ans) != nil || len(ans.Links) > 2*meshMaxPeers {
		return false
	}
	view := meshFarView{at: time.Now(), links: map[string]meshScore{}, carries: ans.Carries}
	for _, l := range ans.Links {
		if putAgentRE.MatchString(l.Agent) && meshScoreSane(l.Score) {
			view.links[l.Agent] = l.Score
		}
	}
	meshFar.Lock()
	if meshFar.m == nil {
		meshFar.m = map[string]meshFarView{}
	}
	meshFar.m[p.Agent] = view
	meshFar.Unlock()
	return true
}

// meshScoreSane: numbers another computer sent that a path may be worked
// out from.
func meshScoreSane(s meshScore) bool {
	for _, v := range []float64{s.Score, s.Ms, s.LossPct, s.JitterMs, s.Steady} {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return false
		}
	}
	return s.Score <= 100 && s.LossPct <= 100 && s.Steady <= 1
}

// meshFarStart asks the peers beside the rounds of pings, which do not wait
// for it; one asking at a time, and none begun while the last still runs.
func meshFarStart() {
	if !meshFarBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer meshFarBusy.Store(false)
		meshFarOnce()
	}()
}

var meshFarBusy atomic.Bool

// meshFarOnce asks every measured peer, a few at a time, and forgets those
// no longer measured.
func meshFarOnce() {
	targets := meshProbeTargets()
	keep := map[string]bool{}
	sem := make(chan struct{}, meshProbeAtOnce)
	var wg sync.WaitGroup
	for _, p := range targets {
		keep[p.Agent] = true
		wg.Add(1)
		go func(p meshPeer) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			// Looked at again when its turn comes, as a round of pings is.
			if cur, ok := meshPeerByAgent(p.Agent); !ok || cur.Addr != p.Addr || cur.ID != p.ID || !meshReleasePeer(cur) || !cur.live() || !meshMeasuring() {
				return
			}
			meshFarAsk(p)
		}(p)
	}
	wg.Wait()
	meshFar.Lock()
	for agent, v := range meshFar.m {
		if !keep[agent] || time.Since(v.at) > meshFarFresh {
			delete(meshFar.m, agent)
		}
	}
	meshFar.Unlock()
}

// meshFarBrief is a score as a page is given another computer's: the
// measures a path is worked out from, and no more.
type meshFarBrief struct {
	Score       float64 `json:"score"`
	Ms          float64 `json:"ms"`
	LossPct     float64 `json:"loss_pct"`
	JitterMs    float64 `json:"jitter_ms"`
	Road        string  `json:"road,omitempty"`
	Provisional bool    `json:"provisional,omitempty"`
}

// meshFarForPage is what the peers said, cut to what one answer may carry
// (a result's frame holds 256 KiB): whole computers are left out, the last
// by name first, and cut says so.
func meshFarForPage(now time.Time, room int) (out map[string]map[string]meshFarBrief, cut bool) {
	far := meshFarNow(now)
	var names []string
	for agent := range far {
		names = append(names, agent)
	}
	sort.Strings(names)
	out = map[string]map[string]meshFarBrief{}
	for _, agent := range names {
		m := map[string]meshFarBrief{}
		for to, s := range far[agent] {
			m[to] = meshFarBrief{Score: s.Score, Ms: s.Ms, LossPct: s.LossPct, JitterMs: s.JitterMs, Road: s.Road, Provisional: s.Provisional}
		}
		b, _ := json.Marshal(m)
		if room -= len(b) + len(agent) + 8; room < 0 {
			return out, true
		}
		out[agent] = m
	}
	return out, false
}

// meshFarNow is what each peer last said, where it is still fresh.
func meshFarNow(now time.Time) map[string]map[string]meshScore {
	meshFar.Lock()
	defer meshFar.Unlock()
	out := map[string]map[string]meshScore{}
	for agent, v := range meshFar.m {
		if now.Sub(v.at) <= meshFarFresh {
			out[agent] = v.links
		}
	}
	return out
}

// meshVia is a road through other computers, and its score.
type meshVia struct {
	Via         []string `json:"via"`
	Score       float64  `json:"score"`
	Ms          float64  `json:"ms"`
	LossPct     float64  `json:"loss_pct"`
	JitterMs    float64  `json:"jitter_ms"`
	Provisional bool     `json:"provisional,omitempty"`
	// Ten points or more over the road straight there.
	Better bool `json:"better,omitempty"`
}

// meshPathScore is the score of the legs taken one after another.
func meshPathScore(legs []meshScore) (meshVia, bool) {
	var p meshVia
	if len(legs) < 2 {
		return p, false
	}
	keep, steady, jj, low := 1.0, 1.0, 0.0, 100.0
	for _, l := range legs {
		// A leg that does not answer, or has nothing measured, is no leg.
		if l.Score <= 0 || l.Ms <= 0 {
			return p, false
		}
		p.Ms += l.Ms
		keep *= 1 - l.LossPct/100
		jj += l.JitterMs * l.JitterMs
		steady *= l.Steady
		low = math.Min(low, l.Score)
		p.Provisional = p.Provisional || l.Provisional
	}
	p.JitterMs = math.Sqrt(jj)
	v := 100 * math.Pow(meshLatencyPart(p.Ms), 0.35) * math.Pow(meshLossPart(1-keep), 0.35) *
		math.Pow(meshJitterPart(p.JitterMs), 0.10) * math.Pow(clamp01(steady), 0.20)
	v = math.Min(v-meshPathHop*float64(len(legs)-1), low)
	if math.IsNaN(v) || v <= 0 {
		return p, false
	}
	round := func(x float64) float64 { return math.Round(10*x) / 10 }
	p.Score, p.Ms, p.JitterMs, p.LossPct = round(v), round(p.Ms), round(p.JitterMs), round(100*(1-keep))
	return p, true
}

// meshPathsTo are the best roads to dst through one or two of the computers
// in mine (this computer's own scores) that said their scores in far.
// most: how many are given, best first; 0, all of them (the choice of a road
// looks at every one, mesh_route.go).
func meshPathsTo(dst string, mine map[string]meshScore, far map[string]map[string]meshScore, most int) []meshVia {
	var out []meshVia
	for c, first := range mine {
		if c == dst {
			continue
		}
		if last, ok := far[c][dst]; ok {
			if p, ok := meshPathScore([]meshScore{first, last}); ok {
				p.Via = []string{c}
				out = append(out, p)
			}
		}
		for d, mid := range far[c] {
			if d == dst || d == c {
				continue
			}
			// The second in between is one this computer holds too: its
			// own road there need not be good, but it must know it.
			if _, held := mine[d]; !held {
				continue
			}
			if last, ok := far[d][dst]; ok {
				if p, ok := meshPathScore([]meshScore{first, mid, last}); ok {
					p.Via = []string{c, d}
					out = append(out, p)
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if len(out[i].Via) != len(out[j].Via) {
			return len(out[i].Via) < len(out[j].Via)
		}
		return slices.Compare(out[i].Via, out[j].Via) < 0
	})
	if most > 0 && len(out) > most {
		// Copied: the rest is let go.
		out = slices.Clone(out[:most])
	}
	return out
}

// meshFarCarriers are the peers that last said they carry.
func meshFarCarriers(now time.Time) map[string]bool {
	meshFar.Lock()
	defer meshFar.Unlock()
	out := map[string]bool{}
	for agent, v := range meshFar.m {
		if v.carries && now.Sub(v.at) <= meshFarFresh {
			out[agent] = true
		}
	}
	return out
}

// meshPathsFill sets each link's paths beside its own score: through the
// computers that carry, and no other.
func meshPathsFill(links []meshQualityLink, now time.Time, most int) {
	far := meshFarNow(now)
	carriers := meshFarCarriers(now)
	for agent := range far {
		if !carriers[agent] {
			delete(far, agent)
		}
	}
	if len(far) == 0 {
		return
	}
	mine := map[string]meshScore{}
	for _, l := range links {
		mine[l.Agent] = l.Score
	}
	for i := range links {
		paths := meshPathsTo(links[i].Agent, mine, far, most)
		for j := range paths {
			paths[j].Better = paths[j].Score >= links[i].Score.Score+meshPathBetter
		}
		links[i].Paths = paths
	}
}
