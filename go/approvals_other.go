//go:build !linux && !darwin && !freebsd

package main

// approvalAlive: no cheap way to ask here; a question's age bounds it instead.
func approvalAlive(pid int) bool { return pid > 0 }
