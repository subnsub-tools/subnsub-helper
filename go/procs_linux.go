//go:build linux

package main

import (
	"context"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// procsTicks: every program's processor time so far, in clock ticks (utime +
// stime of /proc/<pid>/stat), with its state and its threads.
func procsTicks(context.Context) map[int]taskRead {
	out := map[int]taskRead{}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid < 1 {
			continue
		}
		raw, ok := readSmall("/proc/" + e.Name() + "/stat")
		if !ok {
			continue
		}
		if t, ok := procsParseTicks(raw); ok {
			out[pid] = t
		}
	}
	return out
}

// procsParseTicks: fields 3 (state), 14 and 15 (utime, stime) and 20
// (num_threads), counted after the LAST ") ". 100 ticks a second, as Linux
// counts on every port Go runs on.
func procsParseTicks(raw string) (taskRead, bool) {
	end := strings.LastIndex(raw, ") ")
	if end < 0 {
		return taskRead{}, false
	}
	f := strings.Fields(raw[end+2:])
	if len(f) < 18 || f[0] == "" {
		return taskRead{}, false
	}
	u, e1 := strconv.ParseUint(f[11], 10, 64)
	s, e2 := strconv.ParseUint(f[12], 10, 64)
	th, e3 := strconv.Atoi(f[17])
	if e1 != nil || e2 != nil || e3 != nil {
		return taskRead{}, false
	}
	return taskRead{ticks: u + s, cpuSec: float64(u+s) / 100, state: f[0][0], threads: th}, true
}

// procsIO: each program's bytes read from and written to storage so far,
// where this account may read its counters (its own programs; every one as
// root). Another account's is refused at the open, and left out.
func procsIO() map[int]uint64 {
	out := map[int]uint64{}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid < 1 {
			continue
		}
		raw, ok := readSmall("/proc/" + e.Name() + "/io")
		if !ok {
			continue
		}
		if n, ok := procsParseIO(raw); ok {
			out[pid] = n
		}
	}
	return out
}

// procsCPU: the share of one processor each program used since the first
// reading, and the second reading itself.
func procsCPU(ctx context.Context, before map[int]taskRead, over time.Duration) (map[int]float64, map[int]taskRead) {
	out := map[int]float64{}
	now := procsTicks(ctx)
	sec := over.Seconds()
	if sec <= 0 {
		return out, now
	}
	for pid, t := range now {
		was, ok := before[pid]
		if !ok || t.ticks < was.ticks {
			continue
		}
		out[pid] = float64(t.ticks-was.ticks) / 100 / sec * 100
	}
	return out, now
}

// procsHung: Linux keeps no judgment of a program as not answering.
func procsHung(context.Context, []portProc) (map[int]bool, bool) { return nil, false }

// procsRest: the programs that hold no port (those in have are listed).
func procsRest(ctx context.Context, have map[int]bool) []portProc {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	me, boot := os.Geteuid(), systemBootUnix()
	var desk *deskIndex
	var out []portProc
	for _, e := range ents {
		if ctx.Err() != nil {
			break
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid < 1 || have[pid] {
			continue
		}
		p := portProc{PID: pid, Ports: []portAddr{}}
		// Whose it is first: another account's command line and folder are
		// never read, so they cannot leave this machine.
		if !linuxProcInto(&p, me, boot, false) {
			if z, ok := linuxZombie(pid, me, boot); ok {
				out = append(out, z)
			}
			continue
		}
		if p.Own && !linuxProcInto(&p, me, boot, true) {
			continue
		}
		// The kernel's own threads: kthreadd and its children.
		if pid == 2 || p.PPID == 2 {
			continue
		}
		if p.Own {
			if desk == nil {
				desk = linuxDesktops()
			}
			linuxClassify(&p, desk)
		} else {
			// Another account's: named and weighed, not looked into.
			p.Kind, p.Cwd, p.Exe, p.Cmd = "sys", "", "", ""
		}
		out = append(out, p)
	}
	return out
}

// linuxZombie: a program that has ended and waits for its parent to collect
// it, named, dated and placed under its parent (it has no command line,
// folder or memory left to read). Not one of the kernel's own.
func linuxZombie(pid, me int, boot int64) (portProc, bool) {
	dir := "/proc/" + strconv.Itoa(pid)
	raw, ok := readSmall(dir + "/stat")
	if !ok {
		return portProc{}, false
	}
	st, ok := portsParseStat(raw)
	if !ok || st.state != "Z" || pid == 2 || st.ppid == 2 {
		return portProc{}, false
	}
	p := portProc{PID: pid, PPID: st.ppid, Ports: []portAddr{}, Start: strconv.FormatUint(st.start, 10), Kind: "sys", State: "zombie"}
	if boot > 0 {
		p.Since = boot + int64(st.start/100)
	}
	if fi, err := os.Stat(dir); err == nil {
		if sys, ok := fi.Sys().(*syscall.Stat_t); ok {
			p.Own = int(sys.Uid) == me
			p.User = portsUserName(int(sys.Uid))
		}
	}
	if c, ok := readSmall(dir + "/comm"); ok {
		p.Name = strings.TrimSpace(c)
	}
	if p.Own {
		p.Kind = "proc"
		if c, ok := readSmall("/proc/" + strconv.Itoa(st.ppid) + "/comm"); ok {
			p.Parent = strings.TrimSpace(c)
		}
	}
	return p, true
}
