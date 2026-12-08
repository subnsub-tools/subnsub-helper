//go:build windows

package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"

	"subnsubmonitor/transport"
)

// What mesh_local.go goes by when it clears a socket an earlier helper left:
// Go says a Unix socket's name on Windows is a socket, and its access list
// can be read without opening what it stands for.
func TestUnixSocketNameWindows(t *testing.T) {
	dir, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "x.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("a socket's name has the mode %v", fi.Mode())
	}
	di, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if transport.OwnerOnly(dir, di) != transport.OwnerOnlyEntry(path) {
		t.Fatalf("the folder is closed to others: %v; the socket in it: %v", transport.OwnerOnly(dir, di), transport.OwnerOnlyEntry(path))
	}
}

func sshAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	ev, _ := windows.WaitForSingleObject(h, 0)
	return ev == uint32(windows.WAIT_TIMEOUT)
}

// "ssh" on Windows: the session is cmd.exe as the user this helper runs as.
func TestMeshSSHWindows(t *testing.T) {
	f := newMeshFixture(t)
	if r := f.peer(t, "macOther01", sshEntry(t, f, "ssh")); r.Code != 0 {
		t.Fatal(r)
	}
	cl, done := sshOver(t, f)
	defer done()
	unix := func(s string) string { return strings.ReplaceAll(s, "\r", "") }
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
		return unix(out.String()), unix(eb.String()), code
	}
	if out, eb, code := run("echo out&(echo err)1>&2&exit 3", ""); out != "out\n" || eb != "err\n" || code != 3 {
		t.Fatalf("a command: %q %q %d", out, eb, code)
	}
	// A line's quotes reach cmd as they were written.
	if out, _, code := run(`echo "a b" "c"`, ""); out != "\"a b\" \"c\"\n" || code != 0 {
		t.Fatalf("quotes: %q %d", out, code)
	}
	// What the caller writes arrives, and so does the end of it.
	if out, _, code := run(`findstr "^"`, "to the end\r\n"); out != "to the end\n" || code != 0 {
		t.Fatalf("standard input: %q %d", out, code)
	}
	if out, _, _ := run("cd&echo %SSH_CONNECTION%", ""); !strings.EqualFold(out, f.home+"\n127.0.0.1 0 127.0.0.1 22\n") {
		t.Fatalf("where a command runs: %q, not in %s", out, f.home)
	}

	// A terminal: a pseudo console, of the size asked for.
	s, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RequestPty("xterm-256color", 33, 77, ssh.TerminalModes{}); err != nil {
		t.Fatalf("no terminal: %v", err)
	}
	out, err := s.Output("echo on-a-console&mode con&exit 5")
	s.Close()
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != 5 || !strings.Contains(string(out), "on-a-console") {
		t.Fatalf("on a terminal: %q %v", out, err)
	}
	if !strings.Contains(string(out), "77") || !strings.Contains(string(out), "33") {
		t.Fatalf("the terminal's size is not the one asked for: %q", out)
	}

	// A shell with no terminal reads what it is to run.
	s, err = cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var sb bytes.Buffer
	s.Stdout = &sb
	s.Stdin = strings.NewReader("echo from-the-shell\r\nexit 4\r\n")
	err = s.Shell()
	if err == nil {
		err = s.Wait()
	}
	s.Close()
	if !errors.As(err, &ee) || ee.ExitStatus() != 4 || !strings.Contains(sb.String(), "from-the-shell") {
		t.Fatalf("a shell: %q %v", sb.String(), err)
	}

	// Files.
	sc, err := sftp.NewClient(cl)
	if err != nil {
		t.Fatal(err)
	}
	if wd, err := sc.Getwd(); err != nil || !strings.EqualFold(wd, "/"+filepath.ToSlash(f.home)) {
		t.Fatalf("where sftp starts: %q %v", wd, err)
	}
	w, err := sc.Create("a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("hello sftp")); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if b, err := os.ReadFile(filepath.Join(f.home, "a.txt")); err != nil || string(b) != "hello sftp" {
		t.Fatalf("written: %q %v", b, err)
	}
	r, err := sc.Open("/" + filepath.ToSlash(filepath.Join(f.home, "a.txt")))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	r.Close()
	if string(b) != "hello sftp" {
		t.Fatalf("read by its full name: %q", b)
	}
	if err := sc.Mkdir("d"); err != nil {
		t.Fatal(err)
	}
	if err := sc.Rename("a.txt", "d/b.txt"); err != nil {
		t.Fatal(err)
	}
	if w, err := sc.Create("other.txt"); err != nil {
		t.Fatal(err)
	} else {
		w.Close()
	}
	if sc.Rename("other.txt", "d/b.txt") == nil {
		t.Fatal("a rename over a file that is there")
	}
	if err := sc.PosixRename("other.txt", "d/b.txt"); err != nil {
		t.Fatalf("a rename that may replace: %v", err)
	}
	if list, err := sc.ReadDir("d"); err != nil || len(list) != 1 || list[0].Name() != "b.txt" {
		t.Fatalf("the folder: %v %v", list, err)
	}
	if sc.RemoveDirectory("d/b.txt") == nil {
		t.Fatal("a file removed as a folder")
	}
	if err := sc.Remove("d/b.txt"); err != nil {
		t.Fatal(err)
	}
	if err := sc.RemoveDirectory("d"); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.Stat("/"); err == nil {
		t.Fatal("something above the drives")
	}
	sc.Close()

	// The rule gone: the connection ends, and with it everything the
	// session started, also what the shell itself started.
	s, err = cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(`powershell -NoProfile -Command "$PID | Out-File -Encoding ascii pid.txt; Start-Sleep 300"`); err != nil {
		t.Fatal(err)
	}
	var pid int
	for i := 0; i < 600 && pid == 0; i++ {
		time.Sleep(50 * time.Millisecond)
		if b, err := os.ReadFile(filepath.Join(f.home, "pid.txt")); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
	}
	if pid == 0 || !sshAlive(pid) {
		t.Fatalf("the command did not start (pid %d)", pid)
	}
	if r := f.peer(t, "macOther01", sshEntry(t, f)); r.Code != 0 {
		t.Fatal(r)
	}
	ended := make(chan struct{})
	go func() { cl.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection outlived the rule")
	}
	for i := 0; sshAlive(pid); i++ {
		if i > 100 {
			t.Fatalf("process %d outlived the rule", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A path as a client names it and as Windows writes it.
func TestSSHFSWindowsPaths(t *testing.T) {
	for in, want := range map[string]string{
		"/C:/Users/me/a.txt": `C:\Users\me\a.txt`,
		"/c:":                `c:\`,
		"/D:/":               `D:\`,
	} {
		if got, err := sshFSClean(in); err != nil || got != want {
			t.Errorf("%s: %q %v, not %q", in, got, err, want)
		}
	}
	for _, in := range []string{"/", "/Users/me", "a.txt", "/C/Users"} {
		if got, err := sshFSClean(in); err == nil {
			t.Errorf("%s was taken as %q", in, got)
		}
	}
	if got := sshFSRemote(`C:\Users\me`); got != "/C:/Users/me" {
		t.Errorf("a home as a client is told of it: %q", got)
	}
}
