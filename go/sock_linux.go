//go:build linux

package main

// The helper's own Unix sockets, where a socket file cannot be made.
//
// Everywhere but one place a socket is a file in a directory only its owner
// can enter, and that directory is the whole of who may connect. The one
// place is Android's shell user, which is who a helper installed over USB
// runs as: SELinux lets it create files and directories under
// /data/local/tmp and not sockets (bind: permission denied, on an emulator
// and on a phone alike), so the terminal's holders, the socket `nc` and
// `peers` ask, put's and the one custom metrics are pushed to all had
// nowhere to listen there.
//
// There the socket is an abstract one: a name in the kernel, no file. Two
// things stand in for what the directory did. A plain file is left at the
// path, holding the name, so everything that looks for the socket by path
// (the holders' directory scan, the "is it still mine" check) finds one, and
// a dialler learns the name from a file only its owner could have written.
// The name is drawn afresh for each listener: one that could be worked out
// from the path could be taken first by another program on the device, and
// the helper would have nowhere to listen. And an abstract
// name has no owner or mode, so both ends ask the kernel who is on the
// other: a listener hangs up on a peer that is neither this user nor root,
// and a dialler refuses a listener that is neither. Without the second,
// another program on the device could take the name first and be handed
// what was meant for the helper.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

// What the file standing for an abstract socket begins with; the socket's
// name follows.
const (
	sockMarkerMagic = "subnsub-helper abstract socket\n"
	sockNamePrefix  = "@subnsub-helper-"
)

func sockNewName() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return sockNamePrefix + hex.EncodeToString(b[:]), nil
}

// sockMarker is the abstract name the file at path stands for, or "" when
// what is there is not such a file: not a plain file (a link is not
// followed), not this user's or root's, or not written by sockListen.
func sockMarker(path string) string {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 256 {
		return ""
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || (st.Uid != 0 && int(st.Uid) != os.Geteuid()) {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(f, 257))
	if err != nil || !strings.HasPrefix(string(b), sockMarkerMagic) {
		return ""
	}
	name := strings.TrimSpace(string(b[len(sockMarkerMagic):]))
	if !strings.HasPrefix(name, sockNamePrefix) || len(name) != len(sockNamePrefix)+32 {
		return ""
	}
	if _, err := hex.DecodeString(name[len(sockNamePrefix):]); err != nil {
		return ""
	}
	return name
}

// Whether the other end of c is this user or root.
func sockPeerOwn(c net.Conn) bool {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || cerr != nil || cred == nil {
		return false
	}
	// The kernel reports the peer's effective user; so compare with ours.
	return cred.Uid == 0 || int(cred.Uid) == os.Geteuid()
}

// A listener that hands on only its owner's connections.
type sockOwnListener struct{ net.Listener }

func (l sockOwnListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if sockPeerOwn(c) {
			return c, nil
		}
		c.Close()
	}
}

// Whether a failed bind at path is the one an abstract socket answers: on
// Android, refused by policy, or the path taken by the file an earlier
// abstract listener left there.
func sockWantsAbstract(path string, err error) bool {
	if !onAndroid() {
		return false
	}
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return true
	}
	// A path longer than a socket address holds is turned away before
	// policy is asked; the abstract name is short whatever the path.
	if errors.Is(err, syscall.EINVAL) && len(path) >= len(syscall.RawSockaddrUnix{}.Path) {
		return true
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		return sockMarker(path) != ""
	}
	return false
}

// sockListen listens at path. abstract says the listener is an abstract
// socket with a plain file at path in its place.
func sockListen(path string) (ln net.Listener, abstract bool, err error) {
	ln, err = net.Listen("unix", path)
	if err == nil {
		return ln, false, nil
	}
	if !sockWantsAbstract(path, err) {
		return nil, false, err
	}
	// What is at the path already is replaced only when it is an earlier
	// listener's file and that listener is gone, as a socket file in use is
	// not bound over. Anything else there is not ours to write to.
	if _, serr := os.Lstat(path); serr == nil {
		old := sockMarker(path)
		if old == "" {
			return nil, false, err
		}
		if c, derr := net.DialTimeout("unix", old, time.Second); derr == nil {
			c.Close()
			return nil, false, &net.OpError{Op: "listen", Net: "unix", Err: syscall.EADDRINUSE}
		}
		if rerr := os.Remove(path); rerr != nil {
			return nil, false, rerr
		}
	}
	name, nerr := sockNewName()
	if nerr != nil {
		return nil, false, nerr
	}
	al, aerr := net.Listen("unix", name)
	if aerr != nil {
		return nil, false, aerr
	}
	// O_EXCL: a new file, never one already there and never through a link.
	f, ferr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if ferr == nil {
		_, ferr = f.WriteString(sockMarkerMagic + name + "\n")
		if cerr := f.Close(); ferr == nil {
			ferr = cerr
		}
		if ferr != nil {
			os.Remove(path)
		}
	}
	if ferr != nil {
		al.Close()
		return nil, false, ferr
	}
	return sockOwnListener{al}, true, nil
}

// sockDial connects to the socket at path, or to the abstract one a plain
// file there stands for.
func sockDial(path string, wait time.Duration) (net.Conn, error) {
	c, err := net.DialTimeout("unix", path, wait)
	if err == nil || !onAndroid() {
		return c, err
	}
	name := sockMarker(path)
	if name == "" {
		return nil, err
	}
	c, aerr := net.DialTimeout("unix", name, wait)
	if aerr != nil {
		return nil, aerr
	}
	if !sockPeerOwn(c) {
		c.Close()
		return nil, errors.New("the socket is held by another user")
	}
	return c, nil
}
