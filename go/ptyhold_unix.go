//go:build linux || darwin || freebsd

package main

// How a holder (ptyhold.go) is started here: in a session of its own, and
// where systemd runs the helper, in a scope of its own.

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// ptyHoldTries is the ways to start stage 2, the best first.
func ptyHoldTries(id, exe string, args []string) []*exec.Cmd {
	var out []*exec.Cmd
	if sd := ptySystemdRun(id); sd != nil {
		argv := append(append(sd, exe), args...)
		out = append(out, exec.Command(argv[0], argv[1:]...))
	}
	out = append(out, exec.Command(exe, args...))
	for _, c := range out {
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
	return out
}

// ptySystemdRun is the command line that puts the holder in a scope of its
// own, where systemd runs this helper: without it, stopping or restarting
// the service would take every holder in its control group. Nil elsewhere.
func ptySystemdRun(id string) []string {
	if os.Getenv("INVOCATION_ID") == "" {
		return nil
	}
	bin, err := exec.LookPath("systemd-run")
	if err != nil {
		return nil
	}
	argv := []string{bin}
	if b, err := os.ReadFile("/proc/self/cgroup"); err == nil && strings.Contains(string(b), "/user@") {
		argv = append(argv, "--user")
	} else if os.Getuid() != 0 {
		return nil
	}
	return append(argv, "--scope", "--quiet", "--collect", "--unit=subnsub-pty-"+id, "--")
}
