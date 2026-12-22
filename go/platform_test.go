package main

import (
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"subnsubmonitor/transport"
)

// What differs between the platforms the tests run on, in one place.

// GitHub's Windows machines name the temporary folder by its short name
// (C:\Users\RUNNER~1\…). A path the helper has resolved comes back by the
// long one, and a test that compares the two is not about that: every test's
// folders are made under the long name.
func TestMain(m *testing.M) {
	// The sftp subsystem is this program run again (sshfs.go), and
	// under test this program is the test binary.
	if len(os.Args) > 1 && os.Args[1] == sshSftpArg {
		os.Exit(runSftpServerCLI())
	}
	if len(os.Args) > 1 && os.Args[1] == sshAgentArg {
		os.Exit(runAgentServerCLI())
	}
	cloudFreeFiled = false
	if runtime.GOOS == "windows" {
		if long, err := filepath.EvalSymlinks(os.TempDir()); err == nil {
			os.Setenv("TMP", long)
			os.Setenv("TEMP", long)
		}
	}
	os.Exit(inScratchHome(m))
}

// No test runs in the home of whoever runs it. setHome gives one a home of
// its own, but what a test leaves running outlives it, and finds the home
// from before: on 2026-12-19 that was the main helper's own, and its Telegram
// accounts were signed out and deleted (telegram_keep.go).
func inScratchHome(m *testing.M) int {
	home, err := os.MkdirTemp("", "home")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(home)
	os.Setenv("HOME", home)
	os.Setenv("USERPROFILE", home)
	for _, k := range []string{"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"} {
		os.Unsetenv(k)
	}
	return m.Run()
}

// setHome makes dir this test's home on every platform: os.UserHomeDir reads
// HOME on Unix and USERPROFILE on Windows, so a test that set only the first
// read and wrote the real home of whoever ran it on Windows, and the tests
// after it found what it left there.
func setHome(t testing.TB, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
}

// noPermBits is true where a file has no permission bits to set or read:
// on Windows Go makes them up from the read-only flag, chmod changes that
// flag alone, and who may read a file is its access list (ownerOnly).
const noPermBits = runtime.GOOS == "windows"

// ownerOnly reports whether the file at path is its owner's alone: by its
// permission bits, or on Windows by its access list.
func ownerOnly(path string, fi os.FileInfo) bool { return transport.OwnerOnly(path, fi) }

// permIs reports whether the file's permission bits are want, where there
// are any.
func permIs(fi os.FileInfo, want os.FileMode) bool {
	return noPermBits || fi.Mode().Perm() == want
}

// needsPermBits skips a test of what a mode refuses or allows.
func needsPermBits(t testing.TB) {
	t.Helper()
	if noPermBits {
		t.Skip("this platform's files have no permission bits")
	}
	if os.Geteuid() == 0 {
		t.Skip("root is not held by permission bits")
	}
}

// needsSh skips a test whose fixture is a shell script or a line for sh.
func needsSh(t testing.TB) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fixture is for sh")
	}
}

// needsPutSocket skips a test that talks to the helper over the socket the
// Mac app uses: a Unix socket in the config directory, whose path under a
// Windows temporary folder is longer than a socket's name may be.
func needsPutSocket(t testing.TB) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the Mac app's socket is not opened on Windows")
	}
}

// needsCursorNames skips a test that makes the folder Cursor keeps a
// project's chats in: how Cursor names it from a Windows path has not been
// looked at, and the name made here from one would hold a colon.
func needsCursorNames(t testing.TB) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Cursor's folder names on Windows are not known here")
	}
	// A folder's name is found again by listing every folder on the way
	// down to it. Android's shell user may enter /data and not list it.
	for dir := os.TempDir(); ; dir = filepath.Dir(dir) {
		if _, err := os.ReadDir(dir); err != nil {
			t.Skipf("%s cannot be listed here, so no folder under it is found by name", dir)
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
}

// uniqueNano is the clock in nanoseconds, and never the same number twice.
// The fixtures name their commands by it and by a count of their own that
// starts again with each test, and the helper refuses a name it has seen
// (rememberCommand). On a clock that ticks once a millisecond or less often
// (Windows), two tests ran within one tick, the second's command took the
// first's name and was refused as a replay; a test that did not look at
// that answer went on to read a list nothing had been added to.
var lastNano atomic.Int64

func uniqueNano() int64 {
	for {
		now, last := time.Now().UnixNano(), lastNano.Load()
		if now <= last {
			now = last + 1
		}
		if lastNano.CompareAndSwap(last, now) {
			return now
		}
	}
}
