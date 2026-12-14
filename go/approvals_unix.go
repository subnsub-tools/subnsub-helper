//go:build linux || darwin || freebsd

package main

import "syscall"

// approvalAlive: the hook that asked is still running. A pid nobody may
// signal (EPERM) is somebody's, so it counts.
func approvalAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}
