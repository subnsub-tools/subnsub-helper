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
	procsRowsMax = 400
	procsSample  = 400 * time.Millisecond
)

func procsList(ctx context.Context) portsListBody {
	out := portsListBody{V: 1, OS: runtime.GOOS, Me: portsMe(), Procs: []portProc{}, At: time.Now().Unix(), All: true, Cores: runtime.NumCPU()}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		out.Home = filepath.Clean(home)
	}
	// The first reading of the disks' counters and of the processors'
	// clocks, before the slower work, which then stands in for part of the
	// wait; each with the time it was read, so neither scan lengthens the
	// other's wait (amp review 2026-12-01: a CPU figure read against a clock
	// started after the disk scan came out high).
	io0, ioAt0 := procsIO(), time.Now()
	t0, at0 := procsTicks(), time.Now()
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
	cpu := procsCPU(ctx, t0, time.Since(at0))
	disk := procsIORate(io0, procsIO(), time.Since(ioAt0))
	out.Cut = ctx.Err() != nil
	self, anc := os.Getpid(), portsAncestors()
	// Read here at all: this very process's counters could be read. Shown
	// for this account's programs, and for every one only as root: a helper
	// let in further (a capability) does not pass on what it was let see.
	_, out.Disk = io0[self]
	root := os.Geteuid() == 0
	for i := range procs {
		p := &procs[i]
		if p.PID == self {
			p.Kind = "helper"
		}
		if p.Key == "" {
			p.Key = strconv.Itoa(p.PID) + ":" + p.Start
		}
		portsTidy(p)
		if p.Kind != "other" {
			p.Guard = portsGuard(p, self, anc)
		}
		if p.iconPath != "" {
			p.Icon = portsIconKey(p.iconPath)
		}
		if v, ok := cpu[p.PID]; ok && p.PID > 0 {
			p.CPU = float64(int(v*10+0.5)) / 10
		}
		if v, ok := disk[p.PID]; ok && p.PID > 0 && (p.Own || root) {
			p.Disk = &v
		}
	}
	sort.SliceStable(procs, func(a, b int) bool {
		if procs[a].CPU != procs[b].CPU {
			return procs[a].CPU > procs[b].CPU
		}
		if procs[a].RSS != procs[b].RSS {
			return procs[a].RSS > procs[b].RSS
		}
		return procs[a].Key < procs[b].Key
	})
	if len(procs) > procsRowsMax {
		procs, out.Cut = procs[:procsRowsMax], true
	}
	out.Procs = procs
	portsFit(&out)
	return out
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
