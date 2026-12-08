//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// Where a session starts when the user has no home folder to name.
const sshFSRoot = `C:\`

// sshFSLocal is a path as an sftp client names it, as Windows writes it:
// /C:/Users/me is C:\Users\me, as under OpenSSH for Windows. Anything else is
// left for the caller to refuse as not a full path.
func sshFSLocal(p string) string {
	if len(p) >= 3 && p[0] == '/' && p[2] == ':' && (p[1] >= 'A' && p[1] <= 'Z' || p[1] >= 'a' && p[1] <= 'z') {
		p = p[1:]
		if len(p) == 2 {
			p += "/"
		}
	}
	return filepath.FromSlash(p)
}

// sshFSRemote is the other way: C:\Users\me as a client is told of it.
func sshFSRemote(p string) string {
	p = filepath.ToSlash(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

// sshFSRooted: p is on a drive of this computer. A share on another computer
// (\\server\share) and a device (\\.\, \\?\) are not reached through sftp:
// looking at one would be this helper signing in somewhere as its user.
func sshFSRooted(p string) bool {
	v := filepath.VolumeName(p)
	return len(v) == 2 && v[1] == ':'
}

// sshFSLong is p with its last part under its long name, where the client
// gave the short one a volume may keep beside it (PHOTOS~1.PHO): a library
// is told by its name. The folder before it is resolved already; an entry
// that is not there keeps the name it was given.
func sshFSLong(p string) string {
	in, err := windows.UTF16FromString(p)
	if err != nil {
		return p
	}
	buf := make([]uint16, len(in)+windows.MAX_PATH)
	for {
		n, err := windows.GetLongPathName(&in[0], &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			return p
		}
		if int(n) <= len(buf) {
			return filepath.Join(filepath.Dir(p), filepath.Base(windows.UTF16ToString(buf[:n])))
		}
		buf = make([]uint16, n)
	}
}

// sshFSLinkOut is where a link leads, as a client reads paths: a full one as
// sshFSRemote writes it, another with the client's own separator.
func sshFSLinkOut(t string) string {
	if filepath.IsAbs(t) {
		return sshFSRemote(t)
	}
	return filepath.ToSlash(t)
}

func sshRmdir(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return syscall.ENOTDIR
	}
	return os.Remove(p)
}

func sshUnlink(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	// A link to a folder is a folder to Windows, and is removed as the link
	// it is.
	if fi.IsDir() && fi.Mode()&os.ModeSymlink == 0 {
		return syscall.EISDIR
	}
	return os.Remove(p)
}

// sshRenameNoReplace renames from to to unless something goes by that name:
// MoveFileEx without the leave to replace, which is one step.
func sshRenameNoReplace(from, to string) error {
	f, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	t, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(f, t, 0); err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	return nil
}
