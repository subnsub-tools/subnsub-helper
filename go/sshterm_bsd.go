//go:build darwin || freebsd

package main

import "golang.org/x/sys/unix"

const (
	sshTermGet  = unix.TIOCGETA
	sshTermSet  = unix.TIOCSETA
	sshVDisable = 0xff
)
