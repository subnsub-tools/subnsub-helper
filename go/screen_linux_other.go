//go:build !linux || android

package main

import (
	"errors"
	"net"
)

// Only Linux has this host (screen_linux.go); a phone has its own
// (screen_android_linux.go).
func linuxScreenOK() bool { return false }

func linuxScreenDial() (net.Conn, error) { return nil, errors.New("not Linux") }
