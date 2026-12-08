//go:build linux

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// sshRenameNoReplace renames from to to unless something goes by that name,
// in one step where the kernel and the filesystem have it.
func sshRenameNoReplace(from, to string) error {
	err := unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOTSUP) {
		return sshRenameCheck(from, to)
	}
	if err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	return nil
}
