//go:build darwin

package main

import (
	"context"
	"os"
	"strconv"
	"strings"
	"time"
)

// macOS keeps its own running figure for each program (ps pcpu), so there
// is nothing to read twice.
func procsTicks() map[int]uint64 { return nil }

func procsCPU(ctx context.Context, _ map[int]uint64, _ time.Duration) map[int]float64 {
	out := map[int]float64{}
	ps := agTool(agPsPaths)
	if ps == "" {
		return out
	}
	raw, err := macRun(ctx, ps, "-axo", "pid=,pcpu=")
	if err != nil {
		return out
	}
	for pid, v := range procsParsePcpu(raw) {
		out[pid] = v
	}
	return out
}

// procsRest: the programs that hold no port (those in have are listed).
func procsRest(ctx context.Context, have map[int]bool) []portProc {
	ps := agTool(agPsPaths)
	if ps == "" {
		return nil
	}
	raw, err := macRun(ctx, ps, "-axo", "pid=,ppid=,uid=,rss=,tty=,state=,lstart=,comm=")
	if err != nil {
		return nil
	}
	table := portsParsePS(raw)
	args := map[int]string{}
	if a, err := macRun(ctx, ps, "-axo", "pid=,args="); err == nil {
		args = portsParseArgs(a)
	}
	me, meName := os.Geteuid(), portsMe()
	var out []portProc
	for pid, r := range table {
		if have[pid] || pid < 1 || strings.HasPrefix(r.state, "Z") {
			continue
		}
		p := portProc{PID: pid, Ports: []portAddr{}}
		macFromPS(&p, r, me, table)
		if p.Start == "" {
			p.Start = strconv.FormatInt(r.since, 10)
		}
		if p.Own {
			p.User, p.Cmd = meName, args[pid]
			macClassify(ctx, &p)
		} else {
			p.User, p.Kind, p.Exe = portsUserName(r.uid), "sys", ""
		}
		out = append(out, p)
	}
	return out
}
