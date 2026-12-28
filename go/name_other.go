//go:build !darwin

package main

// The file's own name is shown to nobody but on a Mac (name_darwin.go).
func runTakeName() int {
	warnf("take-name is for a Mac")
	return 2
}

func accessNameSys() {}
