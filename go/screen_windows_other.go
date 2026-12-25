//go:build !windows || !(amd64 || arm64)

package main

import (
	"errors"
	"net"
)

// Only Windows has the helper's own screen host (screen_windows.go).
func windowsScreenOK() bool { return false }

func windowsScreenDial() (net.Conn, error) { return nil, errors.New("not Windows") }

func runScreenHost([]string) int { return 2 }
