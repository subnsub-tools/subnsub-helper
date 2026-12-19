//go:build !linux

package main

import (
	"errors"
	"net"
)

// Only Android has a phone's screen to serve (screen_android_linux.go).
func androidScreenOK() bool { return false }

func androidScreenDial() (net.Conn, error) { return nil, errors.New("not a phone") }
