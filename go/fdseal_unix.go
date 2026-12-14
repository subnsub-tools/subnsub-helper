//go:build !windows

package main

import (
	"os"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

// Descriptors that outlive an exec.
//
// Go opens everything close-on-exec, but a library that calls socket(2)
// itself may not: the network monitor under tailcat opens a routing socket
// on macOS without the flag, one for every tailcat client and server. Such
// a descriptor goes to every child — a terminal's shell on a Mac starts with
// room for 256 and found them taken, so nothing in it could open a file —
// and it survives the exec that puts an update in this process's place,
// where no code knows it and nothing ever closes it: a dozen more with
// every update.
//
// So the flag is set here on whatever is open: now and then while the
// helper runs (sealFDsLoop), before the exec of an update (restartInto),
// before a shell or a console command is started (the terminal's holder,
// the helper's own SSH, console.go) and in the holder before it starts the
// shell (runPtyHold). A child started some other way in the moments after a
// client was made can still get that client's descriptor: only the library
// could close that gap. Setting
// it takes nothing from this process, and a child handed a descriptor on
// purpose gets a copy made without the flag (exec.Cmd's ExtraFiles, Stdin,
// Stdout and Stderr).

// fdsOpen lists the descriptors above stderr that this process has open.
// /dev/fd says which, where it can: FreeBSD's shows only the first three
// unless fdescfs is mounted, and reading a directory takes a descriptor,
// which is what there may be none of. Then the numbers are tried one by one.
func fdsOpen() []int {
	if runtime.GOOS != "freebsd" {
		if ents, err := os.ReadDir("/dev/fd"); err == nil {
			var out []int
			for _, e := range ents {
				if n, err := strconv.Atoi(e.Name()); err == nil && n > 2 {
					out = append(out, n)
				}
			}
			return out
		}
	}
	return fdsProbe()
}

// fdsProbeMax bounds the numbers fdsProbe tries: a process may be allowed
// a million descriptors, and the ones a library leaves open are low.
const fdsProbeMax = 4096

// fdsProbe finds the open descriptors above stderr by asking about each
// number, opening nothing.
func fdsProbe() []int {
	max := int64(fdsProbeMax)
	var lim syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim) == nil {
		if c := int64(lim.Cur); c > 0 && c < max {
			max = c
		}
	}
	var out []int
	var st syscall.Stat_t
	for fd := 3; int64(fd) < max; fd++ {
		if syscall.Fstat(fd, &st) == nil {
			out = append(out, fd)
		}
	}
	return out
}

// sealFDs marks every descriptor above stderr close-on-exec. One that was
// closed since it was listed is not an error.
func sealFDs() {
	for _, fd := range fdsOpen() {
		syscall.CloseOnExec(fd)
	}
}

// sealFDsLoop keeps the helper's descriptors sealed while it runs: a client
// made a moment ago is sealed before most children start.
func sealFDsLoop() {
	for {
		sealFDs()
		time.Sleep(20 * time.Second)
	}
}

// closeInheritedSockets closes the sockets this process was started with. It
// is for the image an update put in the old one's place, called before
// anything here opens one: a socket open then is the old image's, left
// without the flag, and nobody's now. Files, pipes and terminals are left
// alone.
func closeInheritedSockets() { closeSockets(fdsOpen()) }

// closeSockets closes those of the descriptors that are sockets.
func closeSockets(fds []int) {
	for _, fd := range fds {
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFSOCK {
			syscall.Close(fd)
		}
	}
}
