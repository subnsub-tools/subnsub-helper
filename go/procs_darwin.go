//go:build darwin

package main

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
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

// rusageInfoV2 is struct rusage_info_v2 (sys/resource.h), 160 bytes, of
// which only the disk's two counters are read; the tail is room to spare, so
// a kernel that wrote a longer struct for the same flavor would write into it.
type rusageInfoV2 struct {
	_           [16]byte   // ri_uuid
	_           [16]uint64 // ri_user_time … ri_child_elapsed_abstime
	diskRead    uint64     // ri_diskio_bytesread
	diskWritten uint64     // ri_diskio_byteswritten
	_           [32]uint64
}

const rusageInfoV2Flavor = 2 // RUSAGE_INFO_V2

// proc_pid_rusage, bound once through purego (temps_darwin.go's openLib and
// bindSym). Called here, not from a child as the sensors are (mactemps.go):
// it hands back no object to release and writes a struct of a fixed size
// into memory this file allocated larger than that, where IOKit's calls
// walk structures through pointers computed in this program.
var pidRusage struct {
	once sync.Once
	fn   func(pid, flavor int32, buf *rusageInfoV2) int32
}

// procsIO: each program's bytes read from and written to storage so far,
// where this account may read its counters: its own programs (kern.proc.uid
// lists them by the account they run as), every one as root.
func procsIO() map[int]uint64 {
	pidRusage.once.Do(func() {
		if lib, ok := openLib(libSystem); ok {
			bindSym(lib, "proc_pid_rusage", &pidRusage.fn)
		}
	})
	if pidRusage.fn == nil {
		return nil
	}
	var (
		kps []unix.KinfoProc
		err error
	)
	if me := os.Geteuid(); me == 0 {
		kps, err = unix.SysctlKinfoProcSlice("kern.proc.all")
	} else {
		kps, err = unix.SysctlKinfoProcSlice("kern.proc.uid", me)
	}
	out := map[int]uint64{}
	if err != nil {
		return out
	}
	ri := new(rusageInfoV2)
	for i := range kps {
		pid := int(kps[i].Proc.P_pid)
		if pid < 1 {
			continue
		}
		if pidRusage.fn(int32(pid), rusageInfoV2Flavor, ri) != 0 {
			continue
		}
		out[pid] = ri.diskRead + ri.diskWritten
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
