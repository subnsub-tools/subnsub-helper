//go:build !linux

package main

// memLimitSmall: the machines with little memory run Linux
// (memlimit_linux.go).
func memLimitSmall() {}
