//go:build linux || darwin || freebsd

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// "ssh" is answered by the helper: a rule is the login, and what comes in
// is the user this helper runs as.
func TestMeshSSHSessions(t *testing.T) {
	f := newMeshFixture(t)
	t.Setenv("SHELL", "/bin/sh")
	if r := f.peer(t, "macOther01", sshEntry(t, f, "ssh")); r.Code != 0 {
		t.Fatal(r)
	}
	cl, done := sshOver(t, f)
	defer done()

	run := func(cmd, in string) (string, string, int) {
		t.Helper()
		s, err := cl.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		var out, eb bytes.Buffer
		s.Stdout, s.Stderr = &out, &eb
		if in != "" {
			s.Stdin = strings.NewReader(in)
		}
		code := 0
		if err := s.Run(cmd); err != nil {
			var ee *ssh.ExitError
			if !errors.As(err, &ee) {
				t.Fatalf("%s: %v", cmd, err)
			}
			code = ee.ExitStatus()
		}
		return out.String(), eb.String(), code
	}
	if out, eb, code := run("echo out; echo err >&2; exit 3", ""); out != "out\n" || eb != "err\n" || code != 3 {
		t.Fatalf("a command: %q %q %d", out, eb, code)
	}
	// What the caller writes arrives, and so does the end of it.
	if out, _, code := run("cat", "to the end"); out != "to the end" || code != 0 {
		t.Fatalf("standard input: %q %d", out, code)
	}
	if out, _, _ := run("pwd; echo $SSH_CONNECTION; test -t 0 || echo no-tty", ""); out != f.home+"\n127.0.0.1 0 127.0.0.1 22\nno-tty\n" {
		t.Fatalf("where a command runs: %q", out)
	}
	if _, _, code := run("kill -TERM $$", ""); code != 128+int(syscall.SIGTERM) {
		t.Fatalf("a command a signal ended: %d", code)
	}

	// A terminal, when one is asked for, of the size and kind asked for.
	s, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RequestPty("vt100", 33, 77, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		t.Fatal(err)
	}
	if err := s.Setenv("LC_TEST", "x y"); err != nil {
		t.Fatalf("a language setting refused: %v", err)
	}
	if s.Setenv("PATH", "/nowhere") == nil {
		t.Fatal("the caller set PATH")
	}
	// The modes the client sent are the terminal's: it asked for no echo.
	out, err := s.Output("test -t 0 && echo tty; echo $TERM; stty size; echo $LC_TEST; test -n \"$SSH_TTY\" && echo named; stty -a | tr ' ' '\\n' | grep -x -- -echo")
	s.Close()
	if err != nil || strings.ReplaceAll(string(out), "\r", "") != "tty\nvt100\n33 77\nx y\nnamed\n-echo\n" {
		t.Fatalf("a terminal: %q %v", out, err)
	}

	// A login shell with no terminal reads its commands from the caller.
	s, err = cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	s.Stdin = strings.NewReader("echo from-the-shell\n")
	var sh bytes.Buffer
	s.Stdout = &sh
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	if err := s.Wait(); err != nil || sh.String() != "from-the-shell\n" {
		t.Fatalf("a shell: %q %v", sh.String(), err)
	}
	s.Close()

	// No subsystem but sftp, no agent, no listening for the caller.
	s, _ = cl.NewSession()
	if s.RequestSubsystem("netconf") == nil {
		t.Fatal("a subsystem that is not sftp")
	}
	s.Close()
	if ln, err := cl.Listen("tcp", "127.0.0.1:0"); err == nil {
		ln.Close()
		t.Fatal("a port listened on for the caller")
	}
}

// A port of this machine's loopback through the connection, and no other.
func TestMeshSSHPorts(t *testing.T) {
	f := newMeshFixture(t)
	if r := f.peer(t, "macOther01", sshEntry(t, f, "ssh")); r.Code != 0 {
		t.Fatal(r)
	}
	cl, done := sshOver(t, f)
	defer done()
	c, err := cl.Dial("tcp", "127.0.0.1:"+strconv.Itoa(echoPort(t)))
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c, "ping")
	c.Close()
	if c, err := cl.Dial("tcp", "127.0.0.1:"+strconv.Itoa(deadPort(t))); err == nil {
		c.Close()
		t.Fatal("a port nothing listens on")
	}
	// The loopback address named is the one dialed: what listens on
	// 127.0.0.1 is not what [::1] at the same port would be.
	if c, err := cl.Dial("tcp", "[::1]:"+strconv.Itoa(echoPort(t))); err == nil {
		c.Close()
		t.Fatal("[::1] reached a port that listens on 127.0.0.1 alone")
	}
	for _, a := range []string{"192.0.2.1:80", "example.com:80", "0.0.0.0:22"} {
		if c, err := cl.Dial("tcp", a); err == nil {
			c.Close()
			t.Fatalf("%s opened: not this machine's loopback", a)
		}
	}
}

// The rule is the login: without "ssh" in the entry there is none, with the
// console off there is none, and a session ends when the rule does.
func TestMeshSSHStandsOnTheRule(t *testing.T) {
	f := newMeshFixture(t)
	t.Setenv("SHELL", "/bin/sh")
	if r := f.peer(t, "macOther01", sshEntry(t, f, "tcp:22")); r.Code != 0 {
		t.Fatal(r)
	}
	f.open(t, "macOther01", nil, "ssh", "not-allowed")
	// The machine's own sshd is a port like any other now, and nothing
	// stands in for it: with nothing on it, it is refused.
	wasAddrs := meshLocalAddrs
	dead := deadPort(t)
	meshLocalAddrs = func(int) []string { return []string{"127.0.0.1:" + strconv.Itoa(dead)} }
	f.open(t, "macOther01", nil, "tcp:22", "refused")
	meshLocalAddrs = wasAddrs

	if r := f.peer(t, "macOther01", sshEntry(t, f, "ssh")); r.Code != 0 {
		t.Fatal(r)
	}
	t.Setenv(consoleEnvVar, "0")
	f.open(t, "macOther01", nil, "ssh", "console-off")
	t.Setenv(consoleEnvVar, "1")

	cl, done := sshOver(t, f)
	defer done()
	s, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	mark := filepath.Join(f.home, "pid")
	if err := s.Start("echo $$ > " + mark + "; exec sleep 300"); err != nil {
		t.Fatal(err)
	}
	var pid int
	for i := 0; i < 100 && pid == 0; i++ {
		time.Sleep(50 * time.Millisecond)
		if b, err := os.ReadFile(mark); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
	}
	if pid == 0 {
		t.Fatal("the command did not start")
	}
	// The entry no longer names ssh: the connection ends, and what ran on
	// it with it.
	if r := f.peer(t, "macOther01", sshEntry(t, f, "tcp:22")); r.Code != 0 {
		t.Fatal(r)
	}
	ended := make(chan error, 1)
	go func() { ended <- cl.Wait() }()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection outlived its rule")
	}
	for i := 0; ; i++ {
		if syscall.Kill(pid, 0) != nil {
			break
		}
		if i > 100 {
			t.Fatalf("process %d outlived the connection", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// sftp: the user's files, and never a Photos or Music library.
func TestMeshSSHSftp(t *testing.T) {
	f := newMeshFixture(t)
	if r := f.peer(t, "macOther01", sshEntry(t, f, "ssh")); r.Code != 0 {
		t.Fatal(r)
	}
	lib := filepath.Join(f.home, "Pictures", "Photos Library.photoslibrary")
	if err := os.MkdirAll(lib, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lib, "inside.jpg"), []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(lib, filepath.Join(f.home, "way-in")); err != nil {
		t.Fatal(err)
	}
	cl, done := sshOver(t, f)
	defer done()
	sc, err := sftp.NewClient(cl)
	if err != nil {
		t.Fatalf("no sftp: %v", err)
	}
	defer sc.Close()
	if wd, err := sc.Getwd(); err != nil || wd != filepath.ToSlash(f.home) {
		t.Fatalf("sftp starts in %q %v", wd, err)
	}
	w, err := sc.Create("notes/../a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("hello sftp")); err != nil {
		t.Fatal(err)
	}
	w.Close()
	// A new file is its owner's alone until the client says otherwise.
	if fi, err := os.Stat(filepath.Join(f.home, "a.txt")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("a new file's mode: %v %v", fi.Mode(), err)
	}
	if err := sc.Chmod("a.txt", 0o640); err != nil {
		t.Fatal(err)
	}
	// Opened to append, a write goes to the end wherever the client puts it.
	a, err := sc.OpenFile("a.txt", os.O_WRONLY|os.O_APPEND)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	a.Close()
	if err := sc.Truncate("a.txt", 10); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(f.home, "a.txt")); err != nil || string(b) != "hello sftp" {
		t.Fatalf("written: %q %v", b, err)
	}
	if fh, err := sc.OpenFile("a.txt", os.O_RDONLY|os.O_TRUNC); err == nil {
		fh.Close()
		t.Fatal("a file emptied by an open that may not write")
	}
	if fi, err := os.Stat(filepath.Join(f.home, "a.txt")); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("its mode: %v %v", fi.Mode(), err)
	}
	r, err := sc.Open("a.txt")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r)
	r.Close()
	if string(got) != "hello sftp" {
		t.Fatalf("read back: %q", got)
	}
	if err := sc.Mkdir("d"); err != nil {
		t.Fatal(err)
	}
	if err := sc.Rename("a.txt", "d/b.txt"); err != nil {
		t.Fatal(err)
	}
	// The protocol's own rename takes no name already given.
	if w, err := sc.Create("other.txt"); err != nil {
		t.Fatal(err)
	} else {
		w.Close()
	}
	if sc.Rename("other.txt", "d/b.txt") == nil {
		t.Fatal("a rename over a file that is there")
	}
	if fi, err := os.Stat(filepath.Join(f.home, "d", "b.txt")); err != nil || fi.Size() != 10 {
		t.Fatalf("the file it was renamed over: %v", err)
	}
	if err := sc.Remove("other.txt"); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(f.home, "d")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("a new folder's mode: %v %v", fi.Mode(), err)
	}
	if err := sc.PosixRename("d/b.txt", "d/c.txt"); err != nil {
		t.Fatal(err)
	}
	if list, err := sc.ReadDir("d"); err != nil || len(list) != 1 || list[0].Name() != "c.txt" || list[0].Size() != 10 {
		t.Fatalf("a folder's listing: %v %v", list, err)
	}
	if err := sc.Remove("d/c.txt"); err != nil {
		t.Fatal(err)
	}
	if err := sc.RemoveDirectory("d"); err != nil {
		t.Fatal(err)
	}
	// The folder around a library names it; nothing goes inside, by its
	// own path or through a link.
	list, err := sc.ReadDir("Pictures")
	if err != nil || len(list) != 1 || list[0].Name() != "Photos Library.photoslibrary" {
		t.Fatalf("the folder around a library: %v %v", list, err)
	}
	for _, p := range []string{"Pictures/Photos Library.photoslibrary", "way-in"} {
		if _, err := sc.ReadDir(p); err == nil {
			t.Fatalf("%s listed", p)
		}
		if fh, err := sc.Open(p + "/inside.jpg"); err == nil {
			fh.Close()
			t.Fatalf("%s/inside.jpg opened", p)
		}
		if _, err := sc.Stat(p + "/inside.jpg"); err == nil {
			t.Fatalf("%s/inside.jpg looked at", p)
		}
		if fh, err := sc.Create(p + "/new.jpg"); err == nil {
			fh.Close()
			t.Fatalf("a file made in %s", p)
		}
		if sc.Remove(p+"/inside.jpg") == nil {
			t.Fatalf("a file removed from %s", p)
		}
	}
	if sc.Rename("Pictures/Photos Library.photoslibrary", "moved") == nil {
		t.Fatal("a library moved")
	}
	// No link into a library is made; one that is there is a name like any
	// other, read and removed without being followed.
	if sc.Symlink(lib, "another-way") == nil || sc.Symlink("Pictures/Photos Library.photoslibrary/inside.jpg", "third-way") == nil {
		t.Fatal("a link into a library made")
	}
	if to, err := sc.ReadLink("way-in"); err != nil || to != lib {
		t.Fatalf("the link itself: %q %v", to, err)
	}
	if fi, err := sc.Lstat("way-in"); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link looked at as a link: %v", err)
	}
	if err := sc.Remove("way-in"); err != nil {
		t.Fatalf("the link removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(lib, "inside.jpg")); err != nil {
		t.Fatalf("the library was touched: %v", err)
	}
}

// Before this process becomes its successor, what ran on its SSH is ended:
// the new image would keep no connection to end it by.
func TestMeshSSHStop(t *testing.T) {
	f := newMeshFixture(t)
	t.Setenv("SHELL", "/bin/sh")
	if r := f.peer(t, "macOther01", sshEntry(t, f, "ssh")); r.Code != 0 {
		t.Fatal(r)
	}
	cl, done := sshOver(t, f)
	defer done()
	s, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	mark := filepath.Join(f.home, "pid")
	// A command that ignores the hangup: it gets no more than a moment.
	if err := s.Start("trap '' HUP; echo $$ > " + mark + "; while :; do sleep 1; done"); err != nil {
		t.Fatal(err)
	}
	var pid int
	for i := 0; i < 100 && pid == 0; i++ {
		time.Sleep(50 * time.Millisecond)
		if b, err := os.ReadFile(mark); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
	}
	if pid == 0 {
		t.Fatal("the command did not start")
	}
	t0 := time.Now()
	meshSSHStop()
	if d := time.Since(t0); d > sshStopWait+2*time.Second {
		t.Fatalf("stopping took %s", d)
	}
	for i := 0; ; i++ {
		if syscall.Kill(pid, 0) != nil {
			break
		}
		if i > 40 {
			t.Fatalf("process %d outlived the stop", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
