//go:build windows

package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The Task Manager's list on a Windows machine: this process is in it as
// this account's own, with its path, its command line, its threads and
// its memory; a program of the system's is named and not looked into; a
// port this process listens on is its own.
func TestWindowsProcsList(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	b := procsList(ctx)
	if b.Limited != "" || !b.Tasks || !b.Disk || b.Cores < 1 || b.Programs < 5 {
		t.Fatalf("the list: limited %q tasks %v disk %v cores %d programs %d", b.Limited, b.Tasks, b.Disk, b.Cores, b.Programs)
	}
	var me, sys *portProc
	for i := range b.Procs {
		p := &b.Procs[i]
		if p.PID == os.Getpid() {
			me = p
		}
		if p.PID == 4 {
			sys = p
		}
	}
	if me == nil {
		t.Fatal("this process is not in the list")
	}
	if !me.Own || me.Exe == "" || me.Cmd == "" || me.Threads < 1 || me.RSS <= 0 || me.Since <= 0 || me.Guard != "self" || me.User == "" {
		t.Errorf("this process: %+v", *me)
	}
	found := false
	for _, a := range me.Ports {
		found = found || a.P == port && a.A == "127.0.0.1"
	}
	if !found {
		t.Errorf("port %d is not this process's: %+v", port, me.Ports)
	}
	if sys != nil && (sys.Own || sys.Cmd != "" || sys.Exe != "" || sys.Kind != "sys") {
		t.Errorf("the system's own: %+v", *sys)
	}
	t.Logf("%d programs, %d rows, this one: %s %d threads %d bytes, cpu %.1f", b.Programs, len(b.Procs), me.Name, me.Threads, me.RSS, me.CPU)
}

// A program this account started is ended from the list, by its id and
// start; with another start it is left alone.
func TestWindowsPortsEnd(t *testing.T) {
	cmd := exec.Command("ping", "-n", "600", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	defer cmd.Process.Kill()
	pid := cmd.Process.Pid
	p, ok := portsProcNow(pid)
	if !ok || !p.Own || !strings.EqualFold(p.Name, "ping") || p.Start == "" {
		t.Fatalf("the program now: %+v %v", p, ok)
	}
	if portsPPID(pid) != os.Getpid() {
		t.Errorf("its parent is %d, not this process %d", portsPPID(pid), os.Getpid())
	}
	if _, code := portsEnd(pid, p.Start+"1", false); code != "changed" {
		t.Fatalf("another start: %q", code)
	}
	res, code := portsEnd(pid, p.Start, false)
	if code != "" {
		t.Fatalf("end: %q", code)
	}
	if m, _ := res.(map[string]any); m["gone"] != true {
		t.Fatalf("end: %v", res)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("still running")
	}
	if _, ok := portsProcNow(pid); ok {
		t.Error("an ended program is still there to be asked")
	}
	if _, code := portsEnd(os.Getpid(), strconv.Itoa(1), false); code != "changed" && code != "guard-self" {
		t.Errorf("this process: %q", code)
	}
}

// The history's reading: this process is in it under its name, and the
// processors' clocks move.
func TestWindowsProcTicks(t *testing.T) {
	procs, total, busy, up, ok := readProcTicks()
	if !ok || total <= 0 || busy < 0 || busy > total || up <= 0 {
		t.Fatalf("reading: %v %v %v %v", ok, total, busy, up)
	}
	me, hit := procs[os.Getpid()]
	if !hit || me.name == "" || me.start <= 0 {
		t.Fatalf("this process: %+v %v", me, hit)
	}
	p := portProc{Since: int64(me.start / procUserHZ)}
	if !procOwnIs(me.start, &p) {
		t.Error("the start does not match its own")
	}
}
