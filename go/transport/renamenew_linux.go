package transport

import "golang.org/x/sys/unix"

// renameNew renames a file unless the new name is taken, in one step: the
// error is then fs.ErrExist. Android is linux here.
func renameNew(from, to string) error {
	return unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
}
