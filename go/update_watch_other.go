//go:build !darwin

package main

// Elsewhere a handover that fails returns to a process that still runs
// (restart_unix.go), or is the service manager's to make (restart_windows.go).

func watchHandover(self, version string) {}

func runUpdateWatch(args []string) int { return 2 }
