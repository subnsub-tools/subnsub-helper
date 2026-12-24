//go:build windows

package main

import (
	"errors"
	"os"
	"syscall"
)

// twinLockFile takes the directory's lock (twin.go twinAlone): the file is
// opened sharing nothing, so a second open fails for as long as this handle
// lives, and the system closes the handle when the process ends. busy is
// another process holding it.
func twinLockFile(path string) (f *os.File, busy bool, err error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, false, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
		syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		const sharingViolation = syscall.Errno(32)
		return nil, errors.Is(err, sharingViolation), err
	}
	return os.NewFile(uintptr(h), path), false, nil
}
