//go:build !windows

package main

import (
	"syscall"
	"testing"
)

func fdCloexec(t *testing.T, fd int) bool {
	t.Helper()
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if errno != 0 {
		t.Fatalf("F_GETFD on %d: %v", fd, errno)
	}
	return flags&syscall.FD_CLOEXEC != 0
}

// A socket opened the way a library opens one, without the flag, has it
// after sealFDs, and is listed among the open descriptors.
func TestSealFDs(t *testing.T) {
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Skipf("no socket: %v", err)
	}
	defer syscall.Close(fd)
	if fdCloexec(t, fd) {
		t.Skip("this system opens sockets close-on-exec")
	}
	for name, list := range map[string][]int{"fdsOpen": fdsOpen(), "fdsProbe": fdsProbe()} {
		listed := false
		for _, n := range list {
			listed = listed || n == fd
		}
		if !listed {
			t.Fatalf("descriptor %d is open and %s did not list it", fd, name)
		}
	}
	sealFDs()
	if !fdCloexec(t, fd) {
		t.Fatalf("descriptor %d is still inherited by children", fd)
	}
}

// closeSockets closes a socket and leaves a pipe.
func TestCloseSockets(t *testing.T) {
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Skipf("no socket: %v", err)
	}
	var p [2]int
	if err := syscall.Pipe(p[:]); err != nil {
		syscall.Close(fd)
		t.Skipf("no pipe: %v", err)
	}
	defer syscall.Close(p[0])
	defer syscall.Close(p[1])
	closeSockets([]int{fd, p[0], p[1]})
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) == nil {
		syscall.Close(fd)
		t.Fatalf("socket %d is still open", fd)
	}
	if syscall.Fstat(p[0], &st) != nil || syscall.Fstat(p[1], &st) != nil {
		t.Fatal("a pipe was closed")
	}
}
