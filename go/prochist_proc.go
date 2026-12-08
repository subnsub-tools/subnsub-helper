//go:build !darwin && !windows

package main

// prochist.go's reading where /proc says it: Linux, and Android where the
// system lets this account see other processes. Compiled everywhere but macOS
// and run only where the probe finds such a /proc.

import (
	"os"
	"runtime"
	"strconv"
	"strings"
)

// procHistAvailable: whether the names can be read here. The same question
// the on-demand diagnostics ask (inspect.go).
func procHistAvailable() bool { return diagnosticsAvailable() }

// procOwnIs: the program a list read at p's pid is the one the sweep counted.
func procOwnIs(start float64, p *portProc) bool {
	return p.Start == strconv.FormatFloat(start, 'f', 0, 64)
}

// procsCores: how many processors the shares here are shares of. Not
// runtime.NumCPU, which answers for this process: a helper kept to one of
// eight (a CPU affinity) would say one while /proc/stat counts all eight.
func procsCores() int {
	if raw, ok := readSmall("/proc/stat"); ok {
		if n := statCores(raw); n > 0 {
			return n
		}
	}
	return runtime.NumCPU()
}

// statCores: the processors /proc/stat has a line for, right after the line
// for them all.
func statCores(stat string) (n int) {
	for _, l := range strings.Split(stat, "\n") {
		if !strings.HasPrefix(l, "cpu") {
			break
		}
		if len(l) > 3 && l[3] >= '0' && l[3] <= '9' {
			n++
		}
	}
	return n
}

// readProcTicks is inspect.go's readProcessSample on a diet. That one is
// called when a person presses a button; this one runs for the life of the
// helper, and readSmall's 64 KiB buffer per file — two files per process —
// would be tens of megabytes of garbage every sweep. One small buffer, reused:
// a stat line is a few hundred bytes and comm is sixteen.
func readProcTicks() (procs map[int]procRead, total, busy, uptime float64, ok bool) {
	buf := make([]byte, 4096)
	read := func(path string) (string, bool) {
		f, err := os.Open(path)
		if err != nil {
			return "", false
		}
		n, _ := f.Read(buf)
		f.Close()
		if n <= 0 {
			return "", false
		}
		return string(buf[:n]), true
	}
	stat, ok := read("/proc/stat")
	if !ok {
		return nil, 0, 0, 0, false
	}
	if i := strings.IndexByte(stat, '\n'); i >= 0 {
		stat = stat[:i]
	}
	total, busy, ok = parseBusyCPUTicks(stat)
	if !ok {
		return nil, 0, 0, 0, false
	}
	up, ok := read("/proc/uptime")
	if !ok {
		return nil, 0, 0, 0, false
	}
	if f := strings.Fields(up); len(f) > 0 {
		uptime, _ = strconv.ParseFloat(f[0], 64)
	}
	if !(uptime > 0) || !finite(uptime) {
		return nil, 0, 0, 0, false
	}
	dir, err := os.Open("/proc")
	if err != nil {
		return nil, 0, 0, 0, false
	}
	names, err := dir.Readdirnames(-1)
	dir.Close()
	if err != nil {
		return nil, 0, 0, 0, false
	}
	procs = make(map[int]procRead, len(names))
	for _, n := range names {
		if n == "" || n[0] < '1' || n[0] > '9' {
			continue
		}
		pid, err := strconv.Atoi(n)
		if err != nil {
			continue
		}
		raw, ok := read("/proc/" + n + "/stat")
		if !ok {
			continue // exited between the listing and the read
		}
		start, ticks, _, ok := parseProcessStat(raw)
		if !ok {
			continue
		}
		// comm from its own file rather than from between stat's brackets:
		// one rule for what a name is, shared with the live inspector.
		nameRaw, ok := read("/proc/" + n + "/comm")
		if !ok {
			continue
		}
		name := cleanProcessName(nameRaw)
		if name == "" {
			continue
		}
		procs[pid] = procRead{start: start, ticks: ticks, name: name}
	}
	return procs, total, busy, uptime, true
}

// parseBusyCPUTicks: the aggregate cpu line as (all ticks, busy ticks), busy
// by linuxCPU's rule — idle and iowait are not work, steal is time this
// machine did not get and is counted as gone. guest and guest_nice are left
// off for the reason parseTotalCPUTicks gives.
func parseBusyCPUTicks(line string) (total, busy float64, ok bool) {
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0, false
	}
	values := f[1:]
	if len(values) > 8 {
		values = values[:8]
	}
	var idle float64
	for i, raw := range values {
		n, err := strconv.ParseFloat(raw, 64)
		if err != nil || n < 0 || !finite(n) {
			return 0, 0, false
		}
		total += n
		if i == 3 || i == 4 {
			idle += n
		}
	}
	return total, total - idle, total > 0
}
