//go:build linux

package main

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestProcsParseTicks(t *testing.T) {
	raw := "4100 (a b) c) S 1 4100 4100 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 1 0 12345 1000000 300 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 1 0 0 0 0 0"
	if v, ok := procsParseTicks(raw); !ok || v.ticks != 300 || v.cpuSec != 3 || v.state != 'S' || v.threads != 1 {
		t.Fatalf("ticks: %+v %v", v, ok)
	}
	if _, ok := procsParseTicks("garbage"); ok {
		t.Fatal("garbage parsed")
	}
}

// The list holds this very process, with what a program of this account
// is told with, no kernel thread, and a figure for a process kept busy.
func TestProcsList(t *testing.T) {
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	b := procsList(ctx)
	if !b.All || b.Cores < 1 {
		t.Fatalf("all=%v cores=%d", b.All, b.Cores)
	}
	var self *portProc
	for i := range b.Procs {
		p := &b.Procs[i]
		if p.PID == os.Getpid() {
			self = p
		}
		if p.PID == 2 || p.PPID == 2 {
			t.Errorf("kernel thread listed: %d %s", p.PID, p.Name)
		}
		if !p.Own && p.Kind != "other" && p.Container == nil && (p.Cwd != "" || p.Exe != "" || p.Cmd != "") {
			t.Errorf("another account's program looked into: %d", p.PID)
		}
	}
	if self == nil {
		t.Fatal("this process is not in the list")
	}
	if self.Kind != "helper" || self.Guard != "self" || !self.Own || self.Start == "" || self.RSS <= 0 {
		t.Errorf("self: %+v", *self)
	}
	if self.CPU < 20 {
		t.Errorf("a busy process shows %.1f%% of a processor", self.CPU)
	}
	// Its threads (the Go runtime runs several) and the time it has used.
	if !b.Tasks || self.Threads < 2 || self.CPUTime <= 0 || self.State != "" {
		t.Errorf("tasks %v: threads %d, time %v, state %q", b.Tasks, self.Threads, self.CPUTime, self.State)
	}
	// The machine's totals are summed before any cut: at least what is listed.
	n := 0
	for _, p := range b.Procs {
		if p.PID > 0 && p.Kind != "other" {
			n++
		}
	}
	if b.Programs < n || b.ThreadsAll < self.Threads || b.CPUTimeAll < self.CPUTime {
		t.Errorf("totals: %d programs, %d threads, %v s for %d rows", b.Programs, b.ThreadsAll, b.CPUTimeAll, len(b.Procs))
	}
	// Its own counters are read; another account's are not.
	if _, err := os.ReadFile("/proc/self/io"); err == nil {
		if !b.Disk || self.Disk == nil || *self.Disk < 0 {
			t.Errorf("disk: body %v, self %v", b.Disk, self.Disk)
		}
	}
	if os.Geteuid() != 0 {
		for _, p := range b.Procs {
			if !p.Own && p.Disk != nil {
				t.Errorf("another account's program has a disk figure: %d %s", p.PID, p.Name)
			}
		}
	}
}
