//go:build linux

package main

import (
	"context"
	"os"
	"strconv"
	"strings"
	"time"
)

// procsTicks: every program's processor time so far, in clock ticks
// (utime + stime of /proc/<pid>/stat).
func procsTicks() map[int]uint64 {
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

// procsParseTicks: fields 14 and 15, counted after the LAST ") ".
func procsParseTicks(raw string) (uint64, bool) {
	end := strings.LastIndex(raw, ") ")
	if end < 0 {
		return 0, false
	}
	f := strings.Fields(raw[end+2:])
	if len(f) < 13 {
		return 0, false
	}
	u, e1 := strconv.ParseUint(f[11], 10, 64)
	s, e2 := strconv.ParseUint(f[12], 10, 64)
	if e1 != nil || e2 != nil {
		return 0, false
	}
	return u + s, true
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
// reading (100 ticks a second, as Linux counts on every port Go runs on).
func procsCPU(_ context.Context, before map[int]uint64, over time.Duration) map[int]float64 {
	out := map[int]float64{}
	sec := over.Seconds()
	if sec <= 0 {
		return out
	}
	for pid, now := range procsTicks() {
		was, ok := before[pid]
		if !ok || now < was {
			continue
		}
		out[pid] = float64(now-was) / 100 / sec * 100
	}
	return out
}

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
