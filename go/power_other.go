//go:build !darwin && !linux && !windows

package main

// powerOnMains: not asked here; the automatic switch takes it for mains.
func powerOnMains() (on, known bool) { return false, false }
