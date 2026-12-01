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

// macOS keeps its own running figure for each program (ps pcpu), so the
// first reading is only of each program's state, which the second is held
// against (procsState: waiting on the disk at both).
func procsTicks(ctx context.Context) map[int]taskRead {
	ps := agTool(agPsPaths)
	if ps == "" {
		return nil
	}
	raw, err := macRun(ctx, ps, "-axo", "pid=,state=")
	if err != nil {
		return nil
	}
	return procsParseMacStates(raw)
}

// procsCPU: each program's share of a processor, its state and processor
// time (ps, which answers for every account), and its threads (ps -M, a line
// a thread, whose own columns come first and the pid asked for last).
func procsCPU(ctx context.Context, _ map[int]taskRead, _ time.Duration) (map[int]float64, map[int]taskRead) {
	out := map[int]float64{}
	ps := agTool(agPsPaths)
	if ps == "" {
		return out, nil
	}
	raw, err := macRun(ctx, ps, "-axo", "pid=,pcpu=,state=,time=")
	if err != nil {
		return out, nil
	}
	out, now := procsParseMacPS(raw)
	if th, err := macRunCap(ctx, 8<<20, ps, "-axM", "-o", "pid="); err == nil {
		for pid, n := range procsParseThreads(th) {
			if r, ok := now[pid]; ok {
				r.threads = n
				now[pid] = r
			}
		}
	}
	return out, now
}

// How many apps are asked about at most, and for how long.
const (
	procsHungMax  = 300
	procsHungWait = 3 * time.Second
)

// procsHung: this account's apps the window server finds not answering, as
// Activity Monitor tells them, asked by a child (hung_darwin.go says why):
// `subnsub-helper hung <pid>…` prints the ones it finds. ok: it answered
// (or there was no app to ask about); a child that failed is no answer, and
// the page then says nothing of what answers.
func procsHung(ctx context.Context, procs []portProc) (map[int]bool, bool) {
	var args []string
	for _, p := range procs {
		if p.Own && p.Kind == "app" && p.PID > 1 && len(args) < procsHungMax {
			args = append(args, strconv.Itoa(p.PID))
		}
	}
	if len(args) == 0 {
		return nil, true
	}
	got := procsParseHung(hungChild(ctx, args))
	return got, got != nil
}

// hungChild runs the child, within what is left of the list's own time.
// A variable so that a test, whose binary is not the helper, can stand in.
var hungChild = func(ctx context.Context, pids []string) string {
	wait := procsHungWait
	if dl, ok := ctx.Deadline(); ok {
		if left := time.Until(dl); left < wait {
			wait = left
		}
	}
	exe, err := os.Executable()
	if err != nil || wait <= 0 || ctx.Err() != nil {
		return ""
	}
	return runMacTool(exe, append([]string{"hung"}, pids...), wait, false)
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
	var zombies []int
	for pid, r := range table {
		if have[pid] || pid < 1 {
			continue
		}
		p := portProc{PID: pid, Ports: []portAddr{}}
		macFromPS(&p, r, me, table)
		if p.Start == "" {
			p.Start = strconv.FormatInt(r.since, 10)
		}
		// Ended, waiting for its parent to collect it: placed under its
		// parent and named below (ps calls it <defunct>), not looked into.
		if strings.HasPrefix(r.state, "Z") {
			p.Exe, p.Kind, p.User, p.State = "", "sys", portsUserName(r.uid), "zombie"
			if p.Own {
				p.Kind, p.User = "proc", meName
			}
			zombies = append(zombies, len(out))
			out = append(out, p)
			continue
		}
		if p.Own {
			p.User, p.Cmd = meName, args[pid]
			macClassify(ctx, &p)
		} else {
			p.User, p.Kind, p.Exe = portsUserName(r.uid), "sys", ""
		}
		out = append(out, p)
	}
	// What each ended program was: its accounting name, kept after the end.
	if len(zombies) > 0 {
		ids := make([]string, len(zombies))
		for i, j := range zombies {
			ids[i] = strconv.Itoa(out[j].PID)
		}
		if raw, err := macRun(ctx, ps, "-o", "pid=,ucomm=", "-p", strings.Join(ids, ",")); err == nil {
			names := portsParseArgs(raw)
			for _, j := range zombies {
				if n := names[out[j].PID]; n != "" {
					out[j].Name = n
				}
			}
		}
	}
	return out
}
