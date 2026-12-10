//go:build !linux

package main

// sock_linux.go's two calls where a socket is always a file.

import (
	"net"
	"time"
)

func sockListen(path string) (ln net.Listener, abstract bool, err error) {
	ln, err = net.Listen("unix", path)
	return ln, false, err
}

func sockDial(path string, wait time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", path, wait)
}
