//go:build darwin

package main

import (
	"context"
	"os"
	"testing"
	"time"
	"unsafe"
)

// The struct is the size sys/resource.h gives (checked against clang on
// macOS 15), the counters where it puts them.
func TestRusageInfoV2Layout(t *testing.T) {
	var ri rusageInfoV2
	if off := unsafe.Offsetof(ri.diskRead); off != 144 {
		t.Fatalf("ri_diskio_bytesread at %d", off)
	}
	if off := unsafe.Offsetof(ri.diskWritten); off != 152 {
		t.Fatalf("ri_diskio_byteswritten at %d", off)
	}
}

// This process's counters are read; launchd's (root's) are not, unless
// this runs as root.
func TestProcsIO(t *testing.T) {
	io := procsIO()
	if _, ok := io[os.Getpid()]; !ok {
		t.Fatalf("no counters for this process (%d programs read)", len(io))
	}
	if _, ok := io[1]; ok && os.Geteuid() != 0 {
		t.Fatal("launchd's counters read from another account")
	}
}

// This process's threads, time and state through ps; the hung child's own
// question answered with none (a test binary has no place in the window
// server, launchd neither).
func TestProcsTasksDarwin(t *testing.T) {
	_, now := procsCPU(context.Background(), procsTicks(context.Background()), 0)
	me := now[os.Getpid()]
	if me.threads < 2 || me.cpuSec <= 0 || me.state == 0 {
		t.Fatalf("self: %+v", me)
	}
	if got := localHung([]int{os.Getpid(), 1}); got == nil || len(got) != 0 {
		t.Fatalf("hung: %v", got)
	}
}

// The whole list: threads and time for launchd (another account's), and an
// ended program named, with nothing to end.
func TestProcsListDarwin(t *testing.T) {
	// The test binary is not the helper: its own run as `hung` would be the
	// whole suite again. The child is stood in for.
	was := hungChild
	hungChild = func(context.Context, []string) string { return "[]" }
	defer func() { hungChild = was }()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	b := procsList(ctx)
	rows := 0
	for _, p := range b.Procs {
		if p.PID > 0 && p.Kind != "other" {
			rows++
		}
	}
	if !b.Tasks || !b.Hung || b.Programs < rows || b.ThreadsAll <= 0 {
		t.Fatalf("tasks %v, hung %v, programs %d, threads %d, rows %d", b.Tasks, b.Hung, b.Programs, b.ThreadsAll, len(b.Procs))
	}
	n := 0
	for _, p := range b.Procs {
		if p.State == "zombie" {
			n++
			if p.Guard != "zombie" || p.Name == "" {
				t.Errorf("ended: %+v", p)
			}
		}
		if p.PID == 1 && (p.Threads < 1 || p.CPUTime <= 0) {
			t.Errorf("launchd: threads %d, time %v", p.Threads, p.CPUTime)
		}
	}
	t.Logf("%d programs, %d ended and not collected", len(b.Procs), n)
}
