package main

// mesh quality — what the road from this computer to each of its peers has
// been like, and a score for it: the ground a choice between roads can stand
// on (user 2026-12-20: a score for every line between the nodes, kept day and
// night, so that a poor direct road can be told from a better one through
// another node). This file is the arithmetic and the record; mesh_probe.go
// takes the measures.
//
// ONE DIRECTION. A record is this computer's own pings to one peer. The other
// direction is the peer's to measure and to keep.
//
// WHAT A ROUND IS: a few pings a moment apart, once a minute. Kept of it: how
// many were sent and how many came back, the middle time of those that did,
// how far apart consecutive ones were (jitter), and the road (direct, or a
// DERP relay and which).
//
// WHAT IS KEPT: the last hour round by round, and eight days hour by hour.
// On this computer alone, in mesh-quality (0600): nothing of it is pushed.
//
// THE SCORE, 0 to 100, of a stretch of rounds:
//
//	latency  1 at 20 ms and under, 0 at 400 ms and over, by the logarithm
//	loss     1 at none, 0.9 at 0.5%, 0.5 at 2%, 0.2 at 5%, 0 at 10% and over
//	jitter   1 at 5 ms and under, 0.2 at 81 ms and over (never 0: it is the
//	         least of the four, and takes 15% off at most)
//	steady   from the last day: the share of rounds that got through, how
//	         often the road was lost, how often it changed between direct
//	         and relayed
//
//	100 × latency^0.35 × loss^0.35 × jitter^0.10 × steady^0.20
//
// Multiplied, not added: a road that is bad in one of them is a bad road. A
// stretch in which nothing came back scores 0.
//
// WHAT HISTORY DOES. The score given is half the last five minutes, three
// tenths the last hour (the loss of the five minutes is halved by counting as
// many pings again as answered: one lost ping is not a lossy road) and two tenths the same hour of the day over the last
// week (a road that is poor every evening is known to be before the evening
// comes); a part with no rounds gives its weight to the others. It falls as
// far as the rounds say at once and rises two points a round at most, so a
// road that comes and goes does not score on its good minutes. Under thirty
// rounds in all it is marked provisional.
//
// The numbers are a first setting, to be put right against what a week or two
// of real roads say.

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	meshQualityFile = "mesh-quality"
	// Rounds kept one by one, and hours kept summed.
	meshQualityRounds = 60
	meshQualityHours  = 8 * 24
	// A peer not measured for this long is forgotten.
	meshQualityKeep = 8 * 24 * time.Hour
	// How far the given score may rise in one round.
	meshScoreRise = 2.0
	// Rounds before a score is more than provisional.
	meshScoreSure = 30
)

// meshRound is one round of pings to one peer.
type meshRound struct {
	At   int64 `json:"t"` // unix seconds
	Sent int   `json:"s"`
	Got  int   `json:"g"`
	// Milliseconds: the middle time of the pings that came back, and the
	// mean gap between consecutive ones. 0 when none came back.
	Ms     float64 `json:"ms,omitempty"`
	Jitter float64 `json:"j,omitempty"`
	// "direct", "derp", or "" when none came back; the relay's region code
	// where it is known.
	Road string `json:"r,omitempty"`
	DERP string `json:"d,omitempty"`
}

// meshHour is the rounds of one hour, summed.
type meshHour struct {
	At     int64 `json:"t"` // the hour's first second, unix
	Rounds int   `json:"n"`
	// Rounds in which nothing came back, and the times the road went from
	// answering to not.
	Dead  int `json:"dead,omitempty"`
	Drops int `json:"drops,omitempty"`
	// Changes between direct and relayed.
	Flips int `json:"flips,omitempty"`
	Sent  int `json:"s"`
	Got   int `json:"g"`
	// Sums over the rounds that answered, for their means.
	MsSum     float64 `json:"ms,omitempty"`
	JitterSum float64 `json:"j,omitempty"`
	Direct    int     `json:"direct,omitempty"`
}

// meshRecord is all that is kept of one peer.
type meshRecord struct {
	Rounds []meshRound `json:"rounds,omitempty"`
	Hours  []meshHour  `json:"hours,omitempty"`
	// Rounds ever taken, the score as last given and when.
	Count int     `json:"count,omitempty"`
	Shown float64 `json:"shown,omitempty"`
	At    int64   `json:"at,omitempty"`
}

// meshStretch is what a score is worked out from.
type meshStretch struct {
	Rounds, Dead, Sent, Got int
	Ms, Jitter              float64 // means over the rounds that answered
}

// meshScore is a score with what made it.
type meshScore struct {
	Score float64 `json:"score"`
	// The four parts, 0 to 1, of the last hour (the last five minutes where
	// the hour holds nothing else).
	Latency float64 `json:"latency"`
	Loss    float64 `json:"loss"`
	Jitter  float64 `json:"jitter"`
	Steady  float64 `json:"steady"`
	// The measures behind them.
	Ms       float64 `json:"ms"`
	LossPct  float64 `json:"loss_pct"`
	JitterMs float64 `json:"jitter_ms"`
	Road     string  `json:"road,omitempty"`
	DERP     string  `json:"derp,omitempty"`
	// The three stretches' own scores; -1 where one holds no round.
	Now  float64 `json:"now"`
	Hour float64 `json:"hour"`
	Week float64 `json:"week"`
	// Fewer rounds than a score should stand on.
	Provisional bool  `json:"provisional,omitempty"`
	At          int64 `json:"at"`
}

func clamp01(v float64) float64 {
	if math.IsNaN(v) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func meshLatencyPart(ms float64) float64 {
	if ms <= 20 {
		return 1
	}
	return clamp01(1 - math.Log(ms/20)/math.Log(400.0/20))
}

// meshLossPart reads a share lost (0 to 1) off the line through its points.
func meshLossPart(lost float64) float64 {
	pts := [][2]float64{{0, 1}, {0.005, 0.9}, {0.02, 0.5}, {0.05, 0.2}, {0.10, 0}}
	if lost <= 0 {
		return 1
	}
	for i := 1; i < len(pts); i++ {
		if lost <= pts[i][0] {
			a, b := pts[i-1], pts[i]
			// Clamped: at a point the sum can come out a hair under 0, and a
			// negative part would make the score not a number.
			return clamp01(a[1] + (b[1]-a[1])*(lost-a[0])/(b[0]-a[0]))
		}
	}
	return 0
}

// meshJitterFloor: the least the jitter part is. It is a tenth of the score's
// weight, and a part of 0 would make the whole score 0: a relayed road with
// no loss whose times swing by 100 ms is a worse road, not a dead one
// (m2 to m1 over DERP, 2026-12-20: 30 shown with nothing lost in 11 hours).
// At the floor it takes about 15% off.
const meshJitterFloor = 0.2

// meshLossCalm: pings taken as answered beside the last five minutes' own,
// at most.
const meshLossCalm = 25

func meshJitterPart(ms float64) float64 {
	if ms <= 5 {
		return 1
	}
	return math.Max(meshJitterFloor, clamp01(1-(ms-5)/95))
}

// meshSteadyPart: the share of a day's rounds that got through, squared, less
// for each time the road was lost and each change of road.
func meshSteadyPart(rounds, dead, drops, flips int) float64 {
	if rounds <= 0 {
		return 1
	}
	up := float64(rounds-dead) / float64(rounds)
	return clamp01(up * up / (1 + 0.15*float64(drops)) / (1 + 0.05*float64(flips)))
}

// score is a stretch's own score, -1 when it holds no round.
func (s meshStretch) score(steady float64) float64 {
	if s.Rounds == 0 {
		return -1
	}
	if s.Got == 0 || s.Dead == s.Rounds {
		return 0
	}
	lost := 0.0
	if s.Sent > 0 {
		lost = float64(s.Sent-s.Got) / float64(s.Sent)
	}
	v := math.Pow(clamp01(meshLatencyPart(s.Ms)), 0.35) * math.Pow(clamp01(meshLossPart(lost)), 0.35) *
		math.Pow(clamp01(meshJitterPart(s.Jitter)), 0.10) * math.Pow(clamp01(steady), 0.20)
	if math.IsNaN(v) {
		return 0
	}
	return math.Round(1000*v) / 10
}

func meshStretchOfRounds(rs []meshRound) meshStretch {
	var s meshStretch
	live := 0
	for _, r := range rs {
		s.Rounds++
		s.Sent += r.Sent
		s.Got += r.Got
		if r.Got == 0 {
			s.Dead++
			continue
		}
		live++
		s.Ms += r.Ms
		s.Jitter += r.Jitter
	}
	if live > 0 {
		s.Ms /= float64(live)
		s.Jitter /= float64(live)
	}
	return s
}

func meshStretchOfHours(hs []meshHour) meshStretch {
	var s meshStretch
	live := 0
	for _, h := range hs {
		s.Rounds += h.Rounds
		s.Dead += h.Dead
		s.Sent += h.Sent
		s.Got += h.Got
		s.Ms += h.MsSum
		s.Jitter += h.JitterSum
		live += h.Rounds - h.Dead
	}
	if live > 0 {
		s.Ms /= float64(live)
		s.Jitter /= float64(live)
	}
	return s
}

// add takes a round into the record: the hour it falls in, the last hour's
// rounds, and what has grown too old dropped.
func (rec *meshRecord) add(r meshRound) {
	hour := r.At - r.At%3600
	var prev *meshRound
	if n := len(rec.Rounds); n > 0 {
		prev = &rec.Rounds[n-1]
	}
	if n := len(rec.Hours); n == 0 || rec.Hours[n-1].At != hour {
		rec.Hours = append(rec.Hours, meshHour{At: hour})
	}
	h := &rec.Hours[len(rec.Hours)-1]
	h.Rounds++
	h.Sent += r.Sent
	h.Got += r.Got
	if r.Got == 0 {
		h.Dead++
		if prev != nil && prev.Got > 0 {
			h.Drops++
		}
	} else {
		h.MsSum += r.Ms
		h.JitterSum += r.Jitter
		if r.Road == "direct" {
			h.Direct++
		}
		// The road it last answered by, however long ago in the hour kept.
		for i := len(rec.Rounds) - 1; i >= 0; i-- {
			if was := rec.Rounds[i]; was.Got > 0 {
				if was.Road != r.Road {
					h.Flips++
				}
				break
			}
		}
	}
	rec.Rounds = append(rec.Rounds, r)
	if over := len(rec.Rounds) - meshQualityRounds; over > 0 {
		rec.Rounds = append(rec.Rounds[:0], rec.Rounds[over:]...)
	}
	old := r.At - int64(meshQualityHours)*3600
	i := 0
	for i < len(rec.Hours) && rec.Hours[i].At < old {
		i++
	}
	if i > 0 {
		rec.Hours = append(rec.Hours[:0], rec.Hours[i:]...)
	}
	rec.Count++
}

// scoreAt is the record's score as of now. rise: the score may go up from
// the one last given by no more than a round allows, and is remembered.
func (rec *meshRecord) scoreAt(now time.Time, rise bool) meshScore {
	t := now.Unix()
	out := meshScore{Now: -1, Hour: -1, Week: -1, At: t, Provisional: rec.Count < meshScoreSure}
	var five, hour []meshRound
	for _, r := range rec.Rounds {
		if r.At > t-3600 && r.At <= t {
			hour = append(hour, r)
			if r.At > t-300 {
				five = append(five, r)
			}
		}
	}
	// The last day, for how steady the road is.
	var day meshHour
	for _, h := range rec.Hours {
		if h.At > t-24*3600 && h.At <= t {
			day.Rounds += h.Rounds
			day.Dead += h.Dead
			day.Drops += h.Drops
			day.Flips += h.Flips
		}
	}
	steady := meshSteadyPart(day.Rounds, day.Dead, day.Drops, day.Flips)
	// The same hour of the day on each of the last seven days, today's not
	// among them.
	var same []meshHour
	this := t - t%3600
	for _, h := range rec.Hours {
		if h.At < this && h.At >= this-7*24*3600 && (this-h.At)%(24*3600) == 0 {
			same = append(same, h)
		}
	}
	s5, s60, sw := meshStretchOfRounds(five), meshStretchOfRounds(hour), meshStretchOfHours(same)
	if s5.Got > 0 {
		// Five rounds are 25 pings, and one lost among them would read as
		// 4%, a lossy road. They are counted as if as many again had come
		// back: one lost reads as 2%, five (a ping a round) as 10%, and
		// five minutes in which nothing came back stay what they are.
		// (No more than were sent: with fewer rounds in the window a ping
		// a round still reads as 10%.)
		calm := min(s5.Sent, meshLossCalm)
		s5.Sent, s5.Got = s5.Sent+calm, s5.Got+calm
	}
	out.Now, out.Hour, out.Week = s5.score(steady), s60.score(steady), sw.score(steady)
	sum, weight := 0.0, 0.0
	for _, p := range [][2]float64{{out.Now, 0.5}, {out.Hour, 0.3}, {out.Week, 0.2}} {
		if p[0] >= 0 {
			sum += p[0] * p[1]
			weight += p[1]
		}
	}
	if weight > 0 {
		out.Score = math.Round(10*sum/weight) / 10
	}
	// The parts shown are the last hour's, where it answered at all.
	show := s60
	if show.Rounds == 0 {
		show = s5
	}
	out.Steady = math.Round(1000*steady) / 1000
	if show.Got > 0 {
		lost := float64(show.Sent-show.Got) / float64(show.Sent)
		out.Ms, out.JitterMs = math.Round(10*show.Ms)/10, math.Round(10*show.Jitter)/10
		out.LossPct = math.Round(1000*lost) / 10
		out.Latency = math.Round(1000*meshLatencyPart(show.Ms)) / 1000
		out.Loss = math.Round(1000*meshLossPart(lost)) / 1000
		out.Jitter = math.Round(1000*meshJitterPart(show.Jitter)) / 1000
	} else if show.Rounds > 0 {
		out.LossPct = 100
	}
	for i := len(hour) - 1; i >= 0; i-- {
		if hour[i].Got > 0 {
			out.Road, out.DERP = hour[i].Road, hour[i].DERP
			break
		}
	}
	if rise {
		if rec.At > 0 && weight > 0 {
			// A round a minute; a gap in the measuring lets it rise by as
			// many rounds as were missed, no more.
			rounds := math.Max(1, math.Round(float64(t-rec.At)/60))
			if most := rec.Shown + meshScoreRise*rounds; out.Score > most {
				out.Score = math.Round(10*most) / 10
			}
		}
		rec.Shown, rec.At = out.Score, t
	} else if rec.At > 0 && out.Score > rec.Shown && t-rec.At < 300 {
		out.Score = rec.Shown
	}
	return out
}

// ── the record on disk ───────────────────────────────────────────────────

var meshQuality struct {
	sync.Mutex
	loaded bool
	m      map[string]*meshRecord
	dirty  bool
}

func meshQualityLoadLocked() {
	if meshQuality.loaded {
		return
	}
	meshQuality.loaded, meshQuality.m = true, map[string]*meshRecord{}
	path := meshPath(meshQualityFile)
	if path == "" {
		return
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 16<<20 {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var held map[string]*meshRecord
	if json.Unmarshal(b, &held) != nil {
		return
	}
	for agent, rec := range held {
		if rec != nil && len(meshQuality.m) < 2*meshMaxPeers {
			meshQuality.m[agent] = rec
		}
	}
}

// meshQualityAdd takes one round for one peer and gives the score after it.
func meshQualityAdd(agent string, r meshRound) meshScore {
	meshQuality.Lock()
	defer meshQuality.Unlock()
	meshQualityLoadLocked()
	rec := meshQuality.m[agent]
	if rec == nil {
		rec = &meshRecord{}
		meshQuality.m[agent] = rec
	}
	rec.add(r)
	meshQuality.dirty = true
	return rec.scoreAt(time.Unix(r.At, 0), true)
}

// meshQualitySave writes the record where it changed, and forgets the peers
// not measured in a long while.
func meshQualitySave(now time.Time) {
	meshQuality.Lock()
	meshQualityLoadLocked()
	for agent, rec := range meshQuality.m {
		if n := len(rec.Hours); n == 0 || now.Sub(time.Unix(rec.Hours[n-1].At, 0)) > meshQualityKeep {
			delete(meshQuality.m, agent)
			meshQuality.dirty = true
		}
	}
	if !meshQuality.dirty {
		meshQuality.Unlock()
		return
	}
	b, err := json.Marshal(meshQuality.m)
	meshQuality.dirty = false
	meshQuality.Unlock()
	path := meshPath(meshQualityFile)
	if err != nil || path == "" {
		return
	}
	if os.MkdirAll(filepath.Dir(path), 0o700) != nil {
		return
	}
	tmp := path + ".new"
	if os.WriteFile(tmp, b, 0o600) != nil {
		return
	}
	if os.Rename(tmp, path) != nil {
		os.Remove(tmp)
	}
}

// meshQualityLink is one peer as an answer gives it.
type meshQualityLink struct {
	Agent string    `json:"agent"`
	Name  string    `json:"name,omitempty"`
	Score meshScore `json:"score"`
	// With the history asked for.
	Rounds []meshRound  `json:"rounds,omitempty"`
	Hours  []meshHour   `json:"hours,omitempty"`
	Curve  [][2]float64 `json:"curve,omitempty"`
	// The best roads there through other computers (mesh_paths.go).
	Paths []meshVia `json:"paths,omitempty"`
	// The computers a new stream there goes through now, by the scores'
	// choice (mesh_route.go); none: straight there, or by a rule's road.
	Using []string `json:"using,omitempty"`
}

// meshQualityView is the score of each peer in names that has a record,
// with its rounds and hours where history is asked for.
// meshCurve is each hour's own score, [the hour's first second, the score],
// for a page to draw: a page scores nothing itself, so a change to the
// score here changes what every page shows.
func meshCurve(hours []meshHour) [][2]float64 {
	out := make([][2]float64, 0, len(hours))
	for _, h := range hours {
		v := meshStretchOfHours([]meshHour{h}).score(meshSteadyPart(h.Rounds, h.Dead, h.Drops, h.Flips))
		if v < 0 {
			continue
		}
		out = append(out, [2]float64{float64(h.At), math.Round(10*v) / 10})
	}
	return out
}

func meshQualityView(names map[string]string, history bool, now time.Time) []meshQualityLink {
	meshQuality.Lock()
	defer meshQuality.Unlock()
	meshQualityLoadLocked()
	out := []meshQualityLink{}
	for agent, name := range names {
		rec := meshQuality.m[agent]
		if rec == nil || rec.Count == 0 {
			continue
		}
		l := meshQualityLink{Agent: agent, Name: name, Score: rec.scoreAt(now, false)}
		if history {
			l.Rounds = append([]meshRound(nil), rec.Rounds...)
			l.Hours = append([]meshHour(nil), rec.Hours...)
			l.Curve = meshCurve(rec.Hours)
		}
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Agent < out[j].Agent })
	return out
}
