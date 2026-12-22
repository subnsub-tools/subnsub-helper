//go:build !linux && !darwin && !windows && !freebsd && !openbsd && !netbsd && !dragonfly

package main

// No reader here: the page names the system by its platform alone.
func readOS() OSInfo { return OSInfo{} }
