//go:build linux || darwin || freebsd

package main

// The process side of the helper's own SSH (mesh_ssh.go) where there are
// pseudo-terminals, process groups and signals: a session is the user's
// login shell, on a terminal when one was asked for and on three pipes
// otherwise.

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
)

// sshProc is a session's process here: its id, which is its process group's
// and its session's, and the terminal or the pipes it is reached through.
type sshProc struct {
	pid  int
	ptmx *os.File
	// What the session reads the process through, closed to let go of it.
	pipes []*os.File
}

// resize gives the terminal its new size (se.mu held).
func (se *sshSession) resize(cols, rows uint16) bool {
	if se.ptmx == nil {
		return false
	}
	return pty.Setsize(se.ptmx, &pty.Winsize{Cols: cols, Rows: rows}) == nil
}

// signal passes a signal the caller names to the session's process group
// (se.mu held).
func (se *sshSession) signal(name string) bool {
	sig, ok := map[string]syscall.Signal{"HUP": syscall.SIGHUP, "INT": syscall.SIGINT, "QUIT": syscall.SIGQUIT,
		"KILL": syscall.SIGKILL, "TERM": syscall.SIGTERM, "USR1": syscall.SIGUSR1, "USR2": syscall.SIGUSR2}[name]
	if !ok || se.pid == 0 {
		return false
	}
	return syscall.Kill(-se.pid, sig) == nil
}

// sshEnviron is what a session's process is started with: this helper's own
// environment, as the page's terminal has it (pty_unix.go), the names a
// login gives, and what the client asked for last.
func sshEnviron(shell, term, tty string, asked []string) []string {
	env := make([]string, 0, len(os.Environ())+len(asked)+10)
	has := map[string]bool{}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if name == "TERM" || name == "COLORTERM" || name == "SHELL" || strings.HasPrefix(name, "SSH_") {
			continue
		}
		has[name] = true
		env = append(env, kv)
	}
	env = append(env, "SHELL="+shell)
	home, _ := os.UserHomeDir()
	if !has["HOME"] && home != "" {
		env = append(env, "HOME="+home)
	}
	if u, err := user.Current(); err == nil && u.Username != "" {
		if !has["USER"] {
			env = append(env, "USER="+u.Username)
		}
		if !has["LOGNAME"] {
			env = append(env, "LOGNAME="+u.Username)
		}
	}
	if !has["LANG"] && !has["LC_ALL"] && !has["LC_CTYPE"] {
		if runtime.GOOS == "darwin" {
			env = append(env, "LANG=en_US.UTF-8")
		} else {
			env = append(env, "LANG=C.UTF-8")
		}
	}
	// How a shell and the tools under it tell a session that came in over
	// SSH (bash reads ~/.bashrc for a command on seeing it). The stream has
	// no address of the caller's to give, so this machine's own stands there.
	env = append(env, "SSH_CLIENT=127.0.0.1 0 22", "SSH_CONNECTION=127.0.0.1 0 127.0.0.1 22")
	if tty != "" {
		if !sshTermOK(term) {
			term = "xterm-256color"
		}
		env = append(env, "TERM="+term, "SSH_TTY="+tty)
	}
	return append(env, asked...)
}

// start runs the session's one process. An error: nothing was started, and
// the session may ask again.
func (se *sshSession) start(kind int, command string, done chan<- uint32) error {
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.started || se.gone {
		return errors.New("ssh: the session has its process")
	}
	shell := ptyShell()
	var cmd *exec.Cmd
	switch kind {
	case sshShell:
		// A leading dash is how a shell is told it is a login shell.
		cmd = exec.Command(shell)
		cmd.Args = []string{"-" + filepath.Base(shell)}
	case sshExec:
		cmd = exec.Command(shell, "-c", command)
	default:
		self, err := os.Executable()
		if err != nil {
			return err
		}
		cmd = exec.Command(self, sshSubArg(kind))
	}
	if home, _ := os.UserHomeDir(); home != "" {
		if fi, err := os.Stat(home); err == nil && fi.IsDir() {
			cmd.Dir = home
		}
	}
	if se.wantTTY && sshSubArg(kind) == "" {
		ptmx, tty, err := pty.Open()
		if err != nil {
			return err
		}
		pty.Setsize(ptmx, &pty.Winsize{Cols: sshSide(se.cols), Rows: sshSide(se.rows)})
		sshApplyModes(tty, se.modes)
		cmd.Env = sshEnviron(shell, se.term, tty.Name(), se.env)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		sealFDs() // fdseal_unix.go
		err = cmd.Start()
		tty.Close()
		if err != nil {
			ptmx.Close()
			return err
		}
		se.pid, se.ptmx = cmd.Process.Pid, ptmx
		se.begun()
		// As under sshd, the end of the caller's input is not told to a
		// terminal: it has no half to close.
		go io.Copy(ptmx, se.ch)
		// What the terminal says, passed on; and whether a piece of it is
		// on its way to the caller right now, which may take as long as the
		// caller takes to read.
		var (
			out     = make(chan struct{})
			outMu   sync.Mutex
			sending bool
			quiet   = time.Now()
		)
		go func() {
			defer close(out)
			buf := make([]byte, 32<<10)
			for {
				n, err := ptmx.Read(buf)
				if n > 0 {
					outMu.Lock()
					sending = true
					outMu.Unlock()
					_, werr := se.ch.Write(buf[:n])
					outMu.Lock()
					sending, quiet = false, time.Now()
					outMu.Unlock()
					if werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
		go func() {
			code := sshExitCode(cmd.Wait())
			close(se.waited)
			// The shell is gone. What it wrote is delivered, however long
			// the caller takes; a job it left on the terminal keeps the
			// terminal open, and once that says nothing it is not waited for.
			gone := time.Now()
			for idle := false; !idle; {
				select {
				case <-out:
					idle = true
				case <-time.After(50 * time.Millisecond):
					outMu.Lock()
					since := quiet
					if since.Before(gone) {
						since = gone
					}
					idle = !sending && time.Since(since) >= sshDrainWait
					outMu.Unlock()
				}
			}
			se.ended(code, done)
		}()
		return nil
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		return err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		for _, f := range []*os.File{inR, inW, outR, outW} {
			f.Close()
		}
		return err
	}
	cmd.Env = sshEnviron(shell, "", "", se.env)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, errW
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	sealFDs() // fdseal_unix.go
	err = cmd.Start()
	inR.Close()
	outW.Close()
	errW.Close()
	if err != nil {
		inW.Close()
		outR.Close()
		errR.Close()
		return err
	}
	se.pid, se.pipes = cmd.Process.Pid, []*os.File{inW, outR, errR}
	se.begun()
	go func() {
		io.Copy(inW, se.ch)
		// The caller is done writing: the process reads the end of its input.
		inW.Close()
	}()
	var outs sync.WaitGroup
	outs.Add(2)
	go func() { defer outs.Done(); io.Copy(se.ch, outR) }()
	go func() { defer outs.Done(); io.Copy(se.ch.Stderr(), errR) }()
	go func() {
		code := sshExitCode(cmd.Wait())
		close(se.waited)
		// As sshd does: what the process left holding its output is waited
		// for, until the caller closes the session (kill).
		outs.Wait()
		se.ch.CloseWrite()
		se.ended(code, done)
	}()
	return nil
}

func sshExitCode(err error) uint32 {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
			if ws.Signaled() {
				return 128 + uint32(ws.Signal())
			}
			return uint32(ws.ExitStatus())
		}
	}
	return 255
}

// hang is the first half of ending a session: its process and everything in
// its session told to go. A session that ran to its own end is only let go
// of: what it left running stays, as under sshd, and closing its terminal is
// the kernel's hangup to whatever holds the foreground. Otherwise — the rule
// gone, the caller gone, the helper about to become its successor, also when
// the shell itself has exited and a child of it still holds the output — a
// hangup goes to its process group and the terminal's foreground group, and
// off says what is left to do.
func (se *sshSession) hang() (off func(), ok bool) {
	se.mu.Lock()
	if se.gone {
		se.mu.Unlock()
		return nil, false
	}
	se.gone = true
	pid, ptmx, pipes, finished := se.pid, se.ptmx, se.pipes, se.finished
	se.mu.Unlock()
	sshLive.Lock()
	delete(sshLive.m, se)
	sshLive.Unlock()
	if pid == 0 {
		return nil, false
	}
	for _, f := range pipes {
		f.Close()
	}
	if finished {
		if ptmx != nil {
			ptmx.Close()
		}
		return nil, false
	}
	groups := func() []int {
		g := []int{pid}
		if ptmx != nil {
			if fg := ptyForeground(ptmx); fg > 1 && fg != pid {
				g = append(g, fg)
			}
		}
		return g
	}
	for _, g := range groups() {
		syscall.Kill(-g, syscall.SIGHUP)
	}
	// No appeal: the group, the foreground group as the terminal names it
	// now (it is kept open until here to be asked), and where the system
	// lists them every process still in the session. The numbers are the
	// session's own for as long as one process is left in it: a process id
	// is not given out again while a group or a session goes by it.
	return func() {
		for _, g := range groups() {
			syscall.Kill(-g, syscall.SIGKILL)
		}
		for _, p := range sessionMembers(pid) {
			syscall.Kill(p, syscall.SIGKILL)
		}
		if ptmx != nil {
			ptmx.Close()
		}
	}, true
}
