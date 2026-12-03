package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"testing"
	"time"
)

// Two programs of one name are two lines here: each stretch of five minutes
// with its own share of one processor, the highest ten seconds and the
// stretch they were in, a sweep across two stretches split by time, and the
// hour behind let go.
func TestProcOwnHour(t *testing.T) {
	resetProcHist(t)
	const cores = 4
	t0 := time.Unix(1_800_000_000, 0) // a stretch begins
	at, total, up := t0, 0.0, 1000.0
	ticks := map[int]float64{}
	// every ten seconds the machine's four processors count 4000 ticks
	step := func(use map[int]float64) {
		cur := map[int]procRead{}
		for pid, d := range use {
			ticks[pid] += d
			cur[pid] = procRead{float64(pid), ticks[pid], "node"}
		}
		foldAt(cur, total, total/2, up, at)
		at, total, up = at.Add(10*time.Second), total+4000, up+10
	}
	step(map[int]float64{1: 0, 2: 0}) // the first reading says nothing
	if by, _, n := procOwnNow(cores); len(by) != 0 || n != 0 {
		t.Fatalf("a first sweep told %v over %d", by, n)
	}
	for range 30 { // to 5:00, program 1 at half a processor
		step(map[int]float64{1: 500, 2: 0})
	}
	for range 30 { // to 10:00, program 2 alone, with one busy moment
		u := 100.0
		if at.Equal(t0.Add(430 * time.Second)) {
			u = 3000
		}
		step(map[int]float64{1: 0, 2: u})
	}
	by, from, n := procOwnNow(cores)
	if from != t0.Unix()+600 && from != t0.Unix()+300 {
		t.Fatalf("the newest stretch began %d s in", from-t0.Unix())
	}
	if n < 2 {
		t.Fatalf("%d stretches measured", n)
	}
	one, two := by[1], by[2]
	if len(one.hour) != n || one.hour[0] != 50 || one.hour[1] != 0 {
		t.Errorf("program 1: %v", one.hour)
	}
	if len(two.hour) != n-1 || two.hour[0] != 20 { // 29 x 100 + 3000 of 30 x 1000
		t.Errorf("program 2: %v", two.hour)
	}
	if len(two.top) != 2 || two.top[0] != 300 || two.top[1] != float64(t0.Unix()+300) {
		t.Errorf("its highest ten seconds: %v", two.top)
	}
	if len(one.top) != 2 || one.top[0] != 50 || one.top[1] != float64(t0.Unix()) {
		t.Errorf("program 1's: %v", one.top)
	}

	// Half of a sweep's ten seconds on each side of a boundary.
	resetProcHist(t)
	a := t0.Add(-5 * time.Second)
	foldAt(map[int]procRead{7: {7, 0, "x"}}, 0, 0, 1000, a)
	foldAt(map[int]procRead{7: {7, 800, "x"}}, 4000, 1000, 1010, a.Add(10*time.Second))
	by, from, n = procOwnNow(cores)
	if h := by[7].hour; from != t0.Unix() || n != 2 || len(h) != 2 || h[0] != 80 || h[1] != 80 {
		t.Errorf("split: %v over %d from %d", h, n, from-t0.Unix())
	}

	// Another program at the same pid has a past of its own, one that has
	// ended none, and an hour later the first stretches are gone.
	foldAt(map[int]procRead{7: {101_500, 400, "y"}}, 8000, 2000, 1020, a.Add(20*time.Second))
	by, _, _ = procOwnNow(cores)
	if h := by[7]; h.start != 101_500 || len(h.hour) != 1 || h.hour[0] != 27 { // 400 of 6000 in this stretch
		t.Errorf("the pid's next program: %+v", h)
	}
	end := a.Add(20 * time.Second)
	for k := 1; k <= 13*30; k++ {
		end = end.Add(10 * time.Second)
		foldAt(map[int]procRead{7: {101_500, 400, "y"}, 8: {8, float64(k) * 10, "z"}}, 8000+float64(k)*4000, 2000+float64(k)*100, 1020+float64(k)*10, end)
	}
	by, _, n = procOwnNow(cores)
	if _, ok := by[7]; ok || n != procOwnN || len(by[8].hour) != procOwnN || by[8].hour[3] != 1 {
		t.Errorf("an hour later: %v over %d", by, n)
	}
	foldAt(map[int]procRead{9: {9, 0, "w"}}, 1e7, 1e6, 99_999, end.Add(10*time.Second))
	if by, _, _ = procOwnNow(cores); len(by) != 0 {
		t.Errorf("ended programs are still told: %v", by)
	}
}

// A computer that slept through the hour starts anew, one whose clock was set
// back a little goes on, and back by more starts anew.
func TestProcOwnClock(t *testing.T) {
	resetProcHist(t)
	procHist.Lock()
	defer procHist.Unlock()
	put := func(win int64) {
		procOwnTo(win)
		procOwn.total[procOwn.win%procOwnN] = 1
		procOwn.by[1] = &procOwnRead{start: 1}
	}
	put(1000)
	put(1001)
	if procOwnTo(1000); procOwn.win != 1001 || len(procOwn.by) != 1 {
		t.Errorf("set back one: at %d with %d", procOwn.win, len(procOwn.by))
	}
	if procOwnTo(1013); procOwn.win != 1013 || procOwn.total[1001%procOwnN] != 1 || procOwn.total[1000%procOwnN] != 0 {
		t.Errorf("an hour on: at %d, %v", procOwn.win, procOwn.total)
	}
	if procOwnTo(1100); procOwn.win != 1100 || len(procOwn.by) != 0 || procOwn.total != [procOwnN]float64{} {
		t.Errorf("a day on: at %d with %d, %v", procOwn.win, len(procOwn.by), procOwn.total)
	}
	put(1100)
	if procOwnTo(1090); procOwn.win != 1090 || len(procOwn.by) != 0 {
		t.Errorf("set back an hour: at %d with %d", procOwn.win, len(procOwn.by))
	}
}

// The list with the real counters: this process's hour is on its row, and is
// of this process (its pid and its start agree with the sweep's).
func TestProcsListHour(t *testing.T) {
	if !procHistAvailable() {
		t.Skip("no program can be named here")
	}
	resetProcHist(t)
	procSweep()
	n := 0.0
	for until := time.Now().Add(1300 * time.Millisecond); time.Now().Before(until); {
		n += math.Sqrt(n + 1)
	}
	procSweep()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	b := procsList(ctx)
	if b.HourN < 1 || b.HourN > 2 || b.HourAt%procOwnSec != 0 || b.At-b.HourAt > procOwnSec+5 {
		t.Errorf("%d stretches to %d at %d", b.HourN, b.HourAt, b.At)
	}
	told := 0
	for _, p := range b.Procs {
		if len(p.Hour) > b.HourN || (len(p.Hour) > 0) != (len(p.Top) == 2) {
			t.Errorf("%d %s: %v, %v of %d", p.PID, p.Name, p.Hour, p.Top, b.HourN)
		}
		if len(p.Hour) > 0 {
			told++
		}
		if p.PID == os.Getpid() && (len(p.Hour) == 0 || p.Hour[len(p.Hour)-1] <= 0) {
			t.Errorf("this process worked for a second and its hour is %v", p.Hour)
		}
	}
	t.Logf("%d of %d programs used any", told, len(b.Procs))
}

// What does not fit loses the idle programs' hours before it loses a word of
// a command line or a row.
func TestPortsFitHours(t *testing.T) {
	hour := make([]float64, procOwnN)
	for i := range hour {
		hour[i] = 12.3
	}
	b := portsListBody{V: 1, All: true}
	for i := range 300 {
		b.Procs = append(b.Procs, portProc{Key: fmt.Sprint(i), PID: i + 1, Name: "program", Kind: "proc", Ports: []portAddr{},
			Cmd: fmt.Sprintf("%0180d", i), Hour: hour, Top: []float64{50, 1_800_000_000}})
	}
	if j, _ := json.Marshal(b); len(j) <= portsBodyMax {
		t.Fatalf("%d bytes fit already", len(j))
	}
	portsFit(&b)
	j, _ := json.Marshal(b)
	if len(j) > portsBodyMax || b.Cut || len(b.Procs) != 300 || len(b.Procs[0].Cmd) != 180 {
		t.Fatalf("%d bytes, cut %v, %d rows, %d of the command", len(j), b.Cut, len(b.Procs), len(b.Procs[0].Cmd))
	}
	if !b.HourCut {
		t.Error("the hours left off are not told")
	}
	for i, p := range b.Procs {
		if (i < portsHourKept) != (len(p.Hour) > 0 && len(p.Top) > 0) {
			t.Fatalf("row %d: %v %v", i, p.Hour, p.Top)
		}
	}
}
