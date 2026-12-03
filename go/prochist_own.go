package main

import (
	"math"
	"time"
)

// Each program's own past hour, for the Task Manager's rows (procs.go). The
// archive keeps names (prochist.go): eight programs of one name are one line
// in it, and one outside the five is in the remainder. Here every process has
// a line of its own, five minutes at a time. In memory and nowhere else: it
// goes out with the list of programs, to whoever may ask for that, and begins
// anew with the helper. Fed by the same sweep (procFold), under its lock.
const (
	procOwnSec = 300
	procOwnN   = 13 // an hour, and the five minutes in progress
	procOwnMax = 4096
)

// procOwnRead is one program: the ticks it used in each stretch, and the most
// it used of the machine between two sweeps in it. A stretch's place is its
// number modulo procOwnN.
type procOwnRead struct {
	start       float64
	ticks, peak [procOwnN]float32
}

var procOwn struct {
	win   int64             // the newest stretch: its start / procOwnSec
	total [procOwnN]float64 // the machine's ticks in each; 0: not measured
	by    map[int]*procOwnRead
}

// procOwnTo moves on to a stretch and lets go of those an hour behind it.
func procOwnTo(win int64) {
	o := &procOwn
	if o.by == nil || win-o.win >= procOwnN || o.win-win >= 2 {
		o.win, o.by, o.total = win, map[int]*procOwnRead{}, [procOwnN]float64{}
		return
	}
	// A clock set back a little goes on where it was.
	for o.win < win {
		o.win++
		i := o.win % procOwnN
		o.total[i] = 0
		for _, r := range o.by {
			r.ticks[i], r.peak[i] = 0, 0
		}
	}
}

// procOwnFold files what each program used between two sweeps, split by time
// where they lie in two stretches, as procFold splits its buckets.
func procOwnFold(cur map[int]procRead, used map[int]float64, dTotal float64, from, to time.Time) {
	o := &procOwn
	credit := func(win int64, share float64, peak bool) {
		if share <= 0 {
			return // a sweep on the boundary itself: nothing of it lies beyond
		}
		procOwnTo(win)
		i := o.win % procOwnN
		o.total[i] += dTotal * share
		for pid, d := range used {
			r := o.by[pid]
			if r == nil || r.start != cur[pid].start {
				if r == nil && len(o.by) >= procOwnMax {
					continue
				}
				r = &procOwnRead{start: cur[pid].start}
				o.by[pid] = r
			}
			r.ticks[i] += float32(d * share)
			if v := float32(d / dTotal); peak && v > r.peak[i] {
				r.peak[i] = v
			}
		}
	}
	a, b := from.Unix()/procOwnSec, to.Unix()/procOwnSec
	if b == a+1 {
		old := time.Unix(b*procOwnSec, 0).Sub(from).Seconds() / to.Sub(from).Seconds()
		credit(a, old, old >= 0.5)
		credit(b, 1-old, old < 0.5)
	} else {
		credit(b, 1, true)
	}
	for pid, r := range o.by {
		if c, ok := cur[pid]; !ok || c.start != r.start {
			delete(o.by, pid)
		}
	}
}

// procOwnHour is one program's past hour as the list gives it, in shares of
// ONE processor, as the row's CPU is: what it used in each stretch, the
// oldest first, beginning with the first it used any in and ending with the
// one in progress; and the most it used between two sweeps, with the start of
// the stretch that was in.
type procOwnHour struct {
	start float64
	hour  []float64
	top   []float64
}

// procOwnNow: every program that used any in the past hour, by pid; when the
// stretch in progress began; and how many stretches were measured, back from
// it (a helper that started ten minutes ago has two or three).
func procOwnNow(cores int) (by map[int]procOwnHour, at int64, n int) {
	procHist.Lock()
	defer procHist.Unlock()
	o := &procOwn
	if o.by == nil {
		return nil, 0, 0
	}
	for k := int64(0); k < procOwnN && o.total[(o.win+procOwnN-k)%procOwnN] > 0; k++ {
		n++
	}
	at, by = o.win*procOwnSec, make(map[int]procOwnHour, len(o.by))
	one := float64(cores) * 100
	for pid, r := range o.by {
		h := procOwnHour{start: r.start}
		for k := int64(n) - 1; k >= 0; k-- {
			win := o.win - k
			i := win % procOwnN
			v := procHourPct(float64(r.ticks[i]) / o.total[i] * one)
			if v > 0 || len(h.hour) > 0 {
				h.hour = append(h.hour, v)
			}
			if v := procHourPct(float64(r.peak[i]) * one); v > 0 && (h.top == nil || v >= h.top[0]) {
				h.top = []float64{v, float64(win * procOwnSec)}
			}
		}
		if len(h.hour) > 0 {
			by[pid] = h
		}
	}
	return by, at, n
}

// procHourPct: whole from ten up, one decimal under it.
func procHourPct(v float64) float64 {
	if !(v > 0) || math.IsInf(v, 0) {
		return 0
	}
	if v >= 9.95 {
		return math.Round(v)
	}
	return math.Round(v*10) / 10
}
