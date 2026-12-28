//go:build !darwin

package main

// Only macOS guards folders this way.
const accessSupported = false

func accessFullSys() bool   { return true }
func accessOpenSys() string { return "unsupported" }

func accessGuideSys(string) bool { return false }
