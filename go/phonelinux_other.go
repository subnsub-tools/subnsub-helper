//go:build !linux

package main

import (
	"fmt"
	"os"
)

// The Linux for a phone's Terminal (phonelinux.go) is for Android alone.

func phoneLinuxState() string                { return "" }
func phoneLinuxTerminal() (string, []string) { return "", nil }
func phoneLinuxBin(string) string            { return "" }
func runPhoneLinuxIn([]string) int           { return 2 }
func phoneLinuxGone() error                  { return nil }

func runPhoneLinux([]string) int {
	fmt.Fprintln(os.Stderr, "This is for a 64-bit Android phone with the helper installed over USB.")
	return 2
}
