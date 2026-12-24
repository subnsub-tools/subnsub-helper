//go:build !(linux || darwin || freebsd || openbsd || netbsd || dragonfly || windows)

package main

import (
	"errors"
	"os"
)

// twinLockFile: no lock on this platform, and never busy (twin.go twinAlone).
func twinLockFile(path string) (f *os.File, busy bool, err error) {
	return nil, false, errors.New("no file locks on this platform")
}
