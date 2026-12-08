//go:build linux || darwin || freebsd || windows

package main

// sftp for the helper's own SSH (mesh_ssh.go): this program again, run
// as the session's process with the protocol on its standard input and
// output. A process of its own because a folder macOS asks a person about
// does not open until someone answers (storage.go): what waits there is this
// one session's, and ends when the caller closes it.
//
// The files are the ones the user this helper runs as can reach, as in a
// shell, with the one refusal the helper makes everywhere: a Photos or Music
// library is never opened, read, changed or listed (private.go). The folder
// around one still names it.
//
// A path is checked as it was sent, link by link, and again as the system
// resolves it, and the work is done on the resolved path. What is not closed:
// the same user changing a folder into a link between the check and the work,
// which takes a shell here, where the libraries are that user's to read
// anyway. And the library this is built on (pkg/sftp's request server) hands
// a change asked of an open file (fsetstat) over by the name the file was
// opened under, so after that name has been given to another file the change
// lands on the other.

import (
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pkg/sftp"
)

// Files and folders one sftp session may hold open at once.
const sshFSMaxOpen = 256

var sshFSOpen atomic.Int32

func sshFSTake() bool {
	if sshFSOpen.Add(1) > sshFSMaxOpen {
		sshFSOpen.Add(-1)
		return false
	}
	return true
}

type sshFS struct{}

// sshFSClean is the path a client sent as this system writes it. On Windows a
// client names a file as OpenSSH for Windows has it, /C:/Users/me/file
// (sshFSLocal); there is nothing at the root above the drives.
func sshFSClean(p string) (string, error) {
	p = filepath.Clean(sshFSLocal(p))
	if !filepath.IsAbs(p) {
		return "", syscall.EINVAL
	}
	// On this computer's own disks: not a share on another one, nor a device
	// (sshFSRooted; a difference on Windows alone).
	if !sshFSRooted(p) {
		return "", syscall.EACCES
	}
	return p, nil
}

// sshFSEntry is a path whose last part is named and not followed: what is
// looked at as it is, read as a link, removed, renamed or made. The folder it
// is in is resolved; a library's own name there is refused too.
func sshFSEntry(raw string) (string, error) {
	p, err := sshFSClean(raw)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(p)
	if dir == p {
		return p, nil
	}
	if privateIn(dir) {
		return "", syscall.EACCES
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	// By the name the entry has, where a client may give another for it
	// (sshFSLong: a short name on Windows).
	p = sshFSLong(filepath.Join(real, filepath.Base(p)))
	if privatePath(p) {
		return "", syscall.EACCES
	}
	return p, nil
}

// sshFSFollow is a path followed to its end: what is opened, listed, looked
// at through its links or changed. One that is not there yet (a file about
// to be made) is its folder resolved and its own name.
func sshFSFollow(raw string) (string, error) {
	p, err := sshFSClean(raw)
	if err != nil {
		return "", err
	}
	if privateIn(p) {
		return "", syscall.EACCES
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return sshFSEntry(raw)
	}
	if privatePath(real) {
		return "", syscall.EACCES
	}
	return real, nil
}

// sshFile is an open file: its place among the session's given back when it
// is closed, and, opened to append, every write at its end wherever the
// client says it goes.
type sshFile struct {
	f      *os.File
	app    bool
	closed sync.Once
}

func (f *sshFile) ReadAt(b []byte, off int64) (int, error) { return f.f.ReadAt(b, off) }

func (f *sshFile) WriteAt(b []byte, off int64) (int, error) {
	if f.app {
		return f.f.Write(b)
	}
	return f.f.WriteAt(b, off)
}

func (f *sshFile) Close() error {
	err := os.ErrClosed
	f.closed.Do(func() {
		err = f.f.Close()
		sshFSOpen.Add(-1)
	})
	return err
}

func (fs sshFS) Fileread(r *sftp.Request) (io.ReaderAt, error) { return fs.OpenFile(r) }

func (fs sshFS) Filewrite(r *sftp.Request) (io.WriterAt, error) { return fs.OpenFile(r) }

func (fs sshFS) OpenFile(r *sftp.Request) (sftp.WriterAtReaderAt, error) {
	p, err := sshFSFollow(r.Filepath)
	if err != nil {
		return nil, err
	}
	fl := r.Pflags()
	if (fl.Creat || fl.Trunc || fl.Append) && !fl.Write || fl.Excl && !fl.Creat || !fl.Read && !fl.Write {
		return nil, syscall.EINVAL
	}
	mode := os.O_RDONLY
	switch {
	case fl.Read && fl.Write:
		mode = os.O_RDWR
	case fl.Write:
		mode = os.O_WRONLY
	}
	if fl.Creat {
		mode |= os.O_CREATE
	}
	if fl.Trunc {
		mode |= os.O_TRUNC
	}
	if fl.Excl {
		mode |= os.O_EXCL
	}
	if fl.Append {
		mode |= os.O_APPEND
	}
	// The mode a new file gets: the one asked for where that is all the
	// request carries (the library keeps the attributes without saying
	// which they are, and four bytes can only be a mode), and otherwise the
	// owner's alone until the client says (Setstat).
	perm := os.FileMode(0o600)
	if len(r.Attrs) == 4 {
		perm = os.FileMode(binary.BigEndian.Uint32(r.Attrs)) & 0o777
	}
	if !sshFSTake() {
		return nil, syscall.EMFILE
	}
	f, err := os.OpenFile(p, mode, perm)
	if err != nil {
		sshFSOpen.Add(-1)
		return nil, err
	}
	return &sshFile{f: f, app: fl.Append}, nil
}

func (fs sshFS) Filecmd(r *sftp.Request) error {
	switch r.Method {
	case "Setstat":
		p, err := sshFSFollow(r.Filepath)
		if err != nil {
			return err
		}
		fl, at := r.AttrFlags(), r.Attributes()
		if at == nil {
			return syscall.EINVAL
		}
		if fl.Size {
			if err := os.Truncate(p, int64(at.Size)); err != nil {
				return err
			}
		}
		if fl.Permissions {
			if err := os.Chmod(p, at.FileMode()); err != nil {
				return err
			}
		}
		if fl.UidGid {
			if err := os.Chown(p, int(at.UID), int(at.GID)); err != nil {
				return err
			}
		}
		if fl.Acmodtime {
			if err := os.Chtimes(p, time.Unix(int64(at.Atime), 0), time.Unix(int64(at.Mtime), 0)); err != nil {
				return err
			}
		}
		return nil
	case "Symlink":
		// Filepath is what the link says, as it was sent; Target is the
		// link. A link that would lead into a library is not made: nothing
		// here could read it back or follow it.
		link, err := sshFSEntry(r.Target)
		if err != nil {
			return err
		}
		says := sshFSLocal(r.Filepath)
		to := says
		if !filepath.IsAbs(to) {
			to = filepath.Join(filepath.Dir(link), to)
		}
		if privateIn(to) {
			return syscall.EACCES
		}
		return os.Symlink(says, link)
	case "Link":
		p, err := sshFSFollow(r.Filepath)
		if err != nil {
			return err
		}
		to, err := sshFSEntry(r.Target)
		if err != nil {
			return err
		}
		return os.Link(p, to)
	}
	p, err := sshFSEntry(r.Filepath)
	if err != nil {
		return err
	}
	switch r.Method {
	case "Rename", "PosixRename":
		to, err := sshFSEntry(r.Target)
		if err != nil {
			return err
		}
		// The protocol's own rename does not replace a file; the POSIX one,
		// which clients ask for where they can, does.
		if r.Method == "Rename" {
			return sshRenameNoReplace(p, to)
		}
		return os.Rename(p, to)
	case "Rmdir":
		return sshRmdir(p)
	case "Remove":
		return sshUnlink(p)
	case "Mkdir":
		// The library keeps no mode for a new folder: the owner's alone
		// until the client says.
		return os.Mkdir(p, 0o700)
	}
	return syscall.ENOTSUP
}

func (fs sshFS) PosixRename(r *sftp.Request) error { return fs.Filecmd(r) }

// sshRenameCheck is rename where the system has no way to refuse a name
// already taken in the same step: looked at, then renamed.
func sshRenameCheck(from, to string) error {
	if _, err := os.Lstat(to); err == nil {
		return os.ErrExist
	}
	return os.Rename(from, to)
}

type sshFSOne []os.FileInfo

func (l sshFSOne) ListAt(to []os.FileInfo, off int64) (int, error) {
	if off >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(to, l[off:])
	if n < len(to) {
		return n, io.EOF
	}
	return n, nil
}

// sshDir is an open folder read a piece at a time, in the order the client
// asks, which is from its start to its end.
type sshDir struct {
	f      *os.File
	closed sync.Once
}

func (d *sshDir) ListAt(to []os.FileInfo, _ int64) (int, error) {
	list, err := d.f.Readdir(len(to))
	n := copy(to, list)
	if n == 0 && err == nil {
		err = io.EOF
	}
	return n, err
}

func (d *sshDir) Close() error {
	err := os.ErrClosed
	d.closed.Do(func() {
		err = d.f.Close()
		sshFSOpen.Add(-1)
	})
	return err
}

func (fs sshFS) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	p, err := sshFSFollow(r.Filepath)
	if err != nil {
		return nil, err
	}
	switch r.Method {
	case "List":
		if !sshFSTake() {
			return nil, syscall.EMFILE
		}
		f, err := os.Open(p)
		if err == nil {
			var fi os.FileInfo
			if fi, err = f.Stat(); err == nil && !fi.IsDir() {
				err = syscall.ENOTDIR
			}
			if err != nil {
				f.Close()
			}
		}
		if err != nil {
			sshFSOpen.Add(-1)
			return nil, err
		}
		return &sshDir{f: f}, nil
	case "Stat":
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		return sshFSOne{fi}, nil
	}
	return nil, syscall.ENOTSUP
}

func (fs sshFS) Lstat(r *sftp.Request) (sftp.ListerAt, error) {
	p, err := sshFSEntry(r.Filepath)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	return sshFSOne{fi}, nil
}

func (fs sshFS) Readlink(name string) (string, error) {
	p, err := sshFSEntry(name)
	if err != nil {
		return "", err
	}
	t, err := os.Readlink(p)
	if err != nil {
		return "", err
	}
	return sshFSLinkOut(t), nil
}

type sshStdio struct{}

func (sshStdio) Read(b []byte) (int, error)  { return os.Stdin.Read(b) }
func (sshStdio) Write(b []byte) (int, error) { return os.Stdout.Write(b) }
func (sshStdio) Close() error {
	os.Stdin.Close()
	return os.Stdout.Close()
}

// runSftpServerCLI is the sftp subsystem: not a command a person types.
func runSftpServerCLI() int {
	home, _ := os.UserHomeDir()
	if home == "" {
		home = sshFSRoot
	}
	fs := sshFS{}
	srv := sftp.NewRequestServer(sshStdio{}, sftp.Handlers{FileGet: fs, FilePut: fs, FileCmd: fs, FileList: fs},
		sftp.WithStartDirectory(sshFSRemote(home)))
	if err := srv.Serve(); err != nil && err != io.EOF {
		return 1
	}
	return 0
}
