package main

// procs.go — the Task Manager (index.html #panel-demos, demos-app.js): every
// program on this machine, not only those holding a port, with how much of
// a processor each is using (user 2026-11-30: make it a task manager, tied
// to the usage Monitor shows, a fuller view that is about processes).
//
// WHAT IS LISTED. procs-list answers as ports-list does (portsListBody), the
// same rows for the programs that hold ports, then a row for each program
// that holds none. Each row carries CPU: the share of ONE processor it used
// (100 is a whole core, as top counts), measured over procsSample on Linux
// and as ps reports it on macOS. A program of this helper's account is read
// as ports-list reads it (command line, folder, unit, app, icon); another
// account's is named and weighed and no more, and is not ended from here
// (portsGuard). The kernel's own threads are left out. The busiest come
// first, so what a cut leaves off (procsRowsMax, portsBodyMax) is idle.
//
// DISK. Each row whose counters may be read carries what it read from and
// wrote to storage over the same wait, in bytes a second (user 2026-12-01:
// the Task Manager sorted by Disk, as Windows' is): /proc/<pid>/io on Linux
// (read_bytes and write_bytes, as iotop counts), proc_pid_rusage on macOS
// (the disk's two counters Activity Monitor shows). Both answer for this
// account's programs, and for every one only as root; a row without the
// figure is one whose counters were not to be read, and the body's Disk
// says the figure is read here at all. Read twice with the processors'
// clocks, on demand like the rest of the list: nothing stays running.
//
// THREADS, PROCESSOR TIME AND STATE (user 2026-12-01: the Task Manager
// sorted by more than CPU and memory, and a way to see what is not
// responding on each machine). Each row carries how many threads it runs
// and the processor time it has used since it started, read with its CPU
// figure (/proc/<pid>/stat on Linux, ps on macOS, which answers for every
// account), and what is wrong with it, if anything (procsState): an app
// macOS finds not answering (asked of a child, procs_darwin.go procsHung),
// a program that has ended and waits for its parent to collect it, one
// paused, one waiting on storage at both readings. A program that has ended
// is listed now too, with nothing to end (Guard zombie).
//
// ITS PAST. The page draws a program's past hours from the archive, which
// keeps names and not processes (prochist.go). Past is the name to look for
// there, on a row shown under another one (an app's own name over its
// program's). Hour is the process's own, which no name tells where several
// share one (prochist_own.go).
//
// WHO MAY, and ending one: as ports.go (ports-end is the same command).

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"time"
)

const (
	procsRowsMax     = 400
	procsSample      = 400 * time.Millisecond
	procsFlaggedKept = 64
)

func procsList(ctx context.Context) portsListBody {
	out := portsListBody{V: 1, OS: runtime.GOOS, Me: portsMe(), Procs: []portProc{}, At: time.Now().Unix(), All: true, Cores: procsCores()}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		out.Home = filepath.Clean(home)
	}
	// The first reading of the disks' counters and of the processors'
	// clocks, before the slower work, which then stands in for part of the
	// wait; each with the time it was read, so neither scan lengthens the
	// other's wait (amp review 2026-12-01: a CPU figure read against a clock
	// started after the disk scan came out high).
	io0, ioAt0 := procsIO(), time.Now()
	t0, at0 := procsTicks(ctx), time.Now()
	procs, limited := portsScan(ctx)
	// Ports that could not be read leave the programs to be listed alone.
	out.Limited = limited
	if limited != "" {
		procs = nil
	}
	if limited == "" {
		if cs, st := dockerContainers(ctx); st != "" {
			out.Docker = st
			procs = portsWithContainers(procs, cs)
		}
	}
	have := map[int]bool{}
	for _, p := range procs {
		if p.PID > 0 {
			have[p.PID] = true
		}
	}
	procs = append(procs, procsRest(ctx, have)...)
	if d := procsSample - time.Since(at0); d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
		}
	}
	cpu, t1 := procsCPU(ctx, t0, time.Since(at0))
	disk := procsIORate(io0, procsIO(), time.Since(ioAt0))
	hung, hungOK := procsHung(ctx, procs)
	out.Tasks, out.Hung = len(t1) > 0, hungOK
	out.Cut = ctx.Err() != nil
	self, anc := os.Getpid(), portsAncestors()
	// Read here at all: this very process's counters could be read. Shown
	// for this account's programs, and for every one only as root: a helper
	// let in further (a capability) does not pass on what it was let see.
	_, out.Disk = io0[self]
	root := os.Geteuid() == 0
	var hours map[int]procOwnHour
	hours, out.HourAt, out.HourN = procOwnNow(out.Cores)
	for i := range procs {
		p := &procs[i]
		if p.PID == self {
			p.Kind = "helper"
		}
		if p.Key == "" {
			p.Key = strconv.Itoa(p.PID) + ":" + p.Start
		}
		portsTidy(p)
		if p.past != p.Name {
			p.Past = p.past
		}
		if p.Kind != "other" {
			p.Guard = portsGuard(p, self, anc)
		}
		if p.iconPath != "" {
			p.Icon = portsIconKey(p.iconPath)
		}
		if v, ok := cpu[p.PID]; ok && p.PID > 0 {
			p.CPU = float64(int(v*10+0.5)) / 10
		}
		if h, ok := hours[p.PID]; ok && p.PID > 0 && procOwnIs(h.start, p) {
			p.Hour, p.Top = h.hour, h.top
		}
		if v, ok := disk[p.PID]; ok && p.PID > 0 && (p.Own || root) {
			p.Disk = &v
		}
		if r, ok := t1[p.PID]; ok && p.PID > 0 {
			p.Threads, p.CPUTime = r.threads, float64(int64(r.cpuSec*10+0.5))/10
			// One found ended when listed stays so, whatever the second
			// reading missed (amp review 2026-12-02: it was offered an End).
			if st := procsState(t0[p.PID], r, hung[p.PID]); st != "" || p.State != "zombie" {
				p.State = st
			}
		}
		// Ended already: nothing is left to end, only for its parent to collect.
		if p.State == "zombie" {
			p.Guard = "zombie"
		}
	}
	// The machine's own totals, before the rows are cut to size: what is cut
	// is idle now, not idle for its whole life (amp review 2026-12-02).
	for _, p := range procs {
		if p.PID > 0 && p.Kind != "other" {
			out.Programs++
			out.ThreadsAll += p.Threads
			out.CPUTimeAll += p.CPUTime
		}
	}
	out.CPUTimeAll = float64(int64(out.CPUTimeAll*10+0.5)) / 10
	sort.SliceStable(procs, func(a, b int) bool {
		if procs[a].CPU != procs[b].CPU {
			return procs[a].CPU > procs[b].CPU
		}
		if procs[a].RSS != procs[b].RSS {
			return procs[a].RSS > procs[b].RSS
		}
		return procs[a].Key < procs[b].Key
	})
	// What is wrong with a program is kept whatever a cut leaves off: an
	// ended or stuck one uses no processor and would come last. Up to
	// procsFlaggedKept of them, so a parent that leaves thousands of ended
	// children does not crowd out every other program.
	flagged := make([]portProc, 0, len(procs))
	rest := make([]portProc, 0, len(procs))
	for _, p := range procs {
		if p.State != "" && len(flagged) < procsFlaggedKept {
			flagged = append(flagged, p)
		} else {
			rest = append(rest, p)
		}
	}
	procs = append(flagged, rest...)
	if len(procs) > procsRowsMax {
		procs, out.Cut = procs[:procsRowsMax], true
	}
	out.Procs = procs
	portsFit(&out)
	return out
}

// taskRead: one reading of a program. ticks: the processor time it has used,
// in clock ticks (Linux); cpuSec: the same in seconds; state: the system's
// letter for it (R, S, D or U, T, Z…); threads: how many it runs.
type taskRead struct {
	ticks   uint64
	cpuSec  float64
	state   byte
	threads int
}

// procsState: what is wrong with a program, if anything. hung: an app the
// window server finds not answering (macOS); zombie: it has ended and its
// parent has not collected it; stopped: paused, by a signal or a debugger;
// disk: in an uninterruptible wait at both readings, which is a wait on
// storage (or on a mount that does not answer) — Linux's D, macOS's U. One
// wait at a single reading is ordinary and is not told.
func procsState(first, now taskRead, hung bool) string {
	switch {
	case hung:
		return "hung"
	case now.state == 'Z':
		return "zombie"
	case now.state == 'T' || now.state == 't':
		return "stopped"
	case (now.state == 'D' || now.state == 'U') && first.state == now.state:
		return "disk"
	}
	return ""
}

// procsIORate: bytes a second each program read and wrote between the two
// readings; one in only one of them (started or ended between) has none.
func procsIORate(before, after map[int]uint64, over time.Duration) map[int]int64 {
	out := map[int]int64{}
	sec := over.Seconds()
	if sec <= 0 {
		return out
	}
	for pid, now := range after {
		was, ok := before[pid]
		if !ok || now < was {
			continue
		}
		out[pid] = int64(float64(now-was)/sec + 0.5)
	}
	return out
}
