//go:build linux

package main

import (
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

// A child started and never waited for, as one the old binary left behind,
// is collected: it is gone from the process table once it has ended.
func TestReapInherited(t *testing.T) {
	cmd := exec.Command("true")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	pid := cmd.Process.Pid
	found := false
	for _, c := range childPIDs(os.Getpid()) {
		found = found || c == pid
	}
	if !found {
		t.Fatalf("child %d not among this process's children", pid)
	}
	reapInherited()
	for i := 0; i < 100; i++ {
		if _, err := os.Stat("/proc/" + strconv.Itoa(pid)); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("child %d still in the process table", pid)
}
