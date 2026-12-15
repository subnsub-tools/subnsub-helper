//go:build linux && !(android && arm64)

package main

// Only the build phones run carries it (phonelinux_shim_android.go).
var phoneLinkShim []byte
