//go:build linux

package main

import "golang.org/x/sys/unix"

const (
	sshTermGet  = unix.TCGETS
	sshTermSet  = unix.TCSETS
	sshVDisable = 0
)
