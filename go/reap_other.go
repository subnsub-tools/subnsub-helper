//go:build !linux && !darwin

package main

// Windows leaves an update to its supervisor (restart_windows.go): the new
// binary is a new process, and no child is handed over to it.
func reapInherited() {}
