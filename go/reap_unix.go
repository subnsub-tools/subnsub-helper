//go:build linux || darwin

package main

import (
	"os"
	"syscall"
)

// reapInherited: the children this process did not start. An update puts the
// new binary in place of the old one in the same process (restart_unix.go),
// and a child the old one was still waiting for becomes a child nobody waits
// for: when it ends it stays in the process table as a zombie for as long as
// this process runs (2026-12-02: thirty-five `top`, run for every CPU reading
// on macOS, under one helper that had updated itself about as many times).
// Called first thing in a process an update started, before it starts any
// child of its own, so every child there is was the old binary's; each is
// waited for by its pid, never by -1, so what this process starts later is
// still os/exec's to collect.
func reapInherited() {
	for _, pid := range childPIDs(os.Getpid()) {
		go func(pid int) {
			var ws syscall.WaitStatus
			for {
				if _, err := syscall.Wait4(pid, &ws, 0, nil); err != syscall.EINTR {
					return
				}
			}
		}(pid)
	}
}
