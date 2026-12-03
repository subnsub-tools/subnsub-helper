//go:build darwin

package main

// prochist.go's reading on macOS, where no file says it: ps for each program's
// processor time so far, and the kernel's count of the processors' ticks for
// what that is a share of (the count top reads for the CPU tile).
//
// ps AND NOT proc_pid_rusage (procs_darwin.go), though it costs a process
// every ten seconds: the call answers for this account's programs only, and
// what holds a Mac's processors is as often the system's (WindowServer,
// mds_stores). Of some 900 programs ps printed 160 KB in 25 ms of processor
// time (an M1, macOS 27). The kernel itself (kernel_task) is in no list ps
// gives, so its share stays in the remainder.

import (
	"runtime"
	"sync"
	"time"
)

const (
	hostCPULoadInfo = 3 // HOST_CPU_LOAD_INFO: user, system, idle, nice
	// ps's list: some 180 bytes a program, most of it paths.
	procPSMax  = 4 << 20
	procPSWait = 5 * time.Second
)

// host_statistics, bound once through purego as proc_pid_rusage is
// (procs_darwin.go): it writes four numbers into memory this file holds. The
// host's port is asked for once, since each asking leaves this process one
// more reference to it.
var hostCPU struct {
	once sync.Once
	self uint32
	fn   func(host uint32, flavor int32, info *[4]uint32, count *uint32) int32
}

func hostCPUBound() bool {
	hostCPU.once.Do(func() {
		lib, ok := openLib(libSystem)
		if !ok {
			return
		}
		var hostSelf func() uint32
		var stats func(host uint32, flavor int32, info *[4]uint32, count *uint32) int32
		if !bindSym(lib, "mach_host_self", &hostSelf) || !bindSym(lib, "host_statistics", &stats) {
			return
		}
		if hostCPU.self = hostSelf(); hostCPU.self != 0 {
			hostCPU.fn = stats
		}
	})
	return hostCPU.fn != nil
}

// macHostTicks: every processor's ticks since the machine started, and of
// them those it worked. Each of the four is 32 bits wide and comes round after
// two months of eight processors; the sweep that sees it happen reads less
// than the one before, which procFold takes for a first reading.
func macHostTicks() (total, busy float64, ok bool) {
	if !hostCPUBound() {
		return 0, 0, false
	}
	info, count := new([4]uint32), new(uint32)
	*count = uint32(len(info))
	if hostCPU.fn(hostCPU.self, hostCPULoadInfo, info, count) != 0 || int(*count) != len(info) {
		return 0, 0, false
	}
	user, system, idle, nice := float64(info[0]), float64(info[1]), float64(info[2]), float64(info[3])
	busy = user + system + nice
	return busy + idle, busy, busy+idle > 0
}

// procHistAvailable: whether the names can be read here.
func procHistAvailable() bool { return hostCPUBound() && agTool(agPsPaths) != "" }

// procsCores: how many processors the shares here are shares of.
func procsCores() int { return runtime.NumCPU() }

// procOwnIs: the program a list read at p's pid is the one the sweep counted.
func procOwnIs(start float64, p *portProc) bool {
	return p.Since == int64(start/procUserHZ)
}

// readProcTicks: uptime is the wall clock here, which is how ps says when a
// program started — to the second, so the clock is cut to it as well. In UTC
// on both sides: a laptop that changes its time zone would otherwise find
// every program started anew.
func readProcTicks() (procs map[int]procRead, total, busy, uptime float64, ok bool) {
	at := time.Now().Unix()
	if total, busy, ok = macHostTicks(); !ok {
		return nil, 0, 0, 0, false
	}
	procs = procsParseMacSweep(runMacToolMax(agTool(agPsPaths),
		[]string{"-axo", "pid=,lstart=,time=,comm="}, procPSWait, false, procPSMax, "TZ=UTC"))
	if len(procs) == 0 {
		return nil, 0, 0, 0, false
	}
	return procs, total, busy, float64(at), true
}
