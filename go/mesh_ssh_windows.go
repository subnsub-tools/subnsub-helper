//go:build windows

package main

// The process side of the helper's own SSH (mesh_ssh.go) on Windows.
//
// A command is cmd.exe /d /s /c "LINE", as the page's console's is
// (console_windows.go) and as OpenSSH for Windows gives by default. A shell
// is cmd.exe without a terminal and PowerShell on one, as the page's
// terminal is (pty_windows.go). Asked for a terminal, the session gets a pseudo
// console (Windows 10 1809 and later; where there is none the request for a
// terminal is refused and the client goes on without one); otherwise three
// pipes.
//
// There are no process groups and no hangup here. Everything a session starts
// is in one job object, and the end of the session is the end of the job:
// whatever is still in it goes at once, also what a session that ran to its
// own end left behind. No signal is passed on.

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// How long a pseudo console may say nothing, once its process is gone and it
// has been closed, before its output is taken to have ended. Time spent
// handing bytes to a slow client does not count.
const sshConWait = 5 * time.Second

const threadSuspendResume = 0x0002

type sshProc struct {
	// Pipe sessions: the command, whose job consoleKill ends.
	cmd *exec.Cmd
	// What the session reads the process through, closed to let go of it.
	pipes []*os.File
	// Terminal sessions: the pseudo console, its two ends, the process and
	// the job it is in (0 when none could be made).
	con    windows.Handle
	conIn  *os.File
	conOut *os.File
	proc   windows.Handle
	job    syscall.Handle
	// con is read and closed under conMu: a change of size must not reach a
	// console that is being closed, or has been.
	conMu sync.Mutex
	// When the console's output last reached the client, and whether a
	// piece of it is on its way there now.
	conLast atomic.Int64
	conBusy atomic.Bool
}

func (se *sshSession) resize(cols, rows uint16) bool {
	se.conMu.Lock()
	defer se.conMu.Unlock()
	if se.con == 0 {
		return false
	}
	return windows.ResizePseudoConsole(se.con, windows.Coord{X: int16(cols), Y: int16(rows)}) == nil
}

func (se *sshSession) signal(string) bool { return false }

// sshEnviron is what a session's process is started with: this helper's own
// environment, which is the user's, and what the client asked for last.
func sshEnviron(asked []string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(strings.ToUpper(kv), "SSH_") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "SSH_CLIENT=127.0.0.1 0 22", "SSH_CONNECTION=127.0.0.1 0 127.0.0.1 22")
	return append(env, asked...)
}

func sshHome() string {
	if home, _ := os.UserHomeDir(); home != "" {
		if fi, err := os.Stat(home); err == nil && fi.IsDir() {
			return home
		}
	}
	return ""
}

func (se *sshSession) start(kind int, command string, done chan<- uint32) error {
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.started || se.gone {
		return errors.New("ssh: the session has its process")
	}
	shell := winShell()
	if se.wantTTY && sshSubArg(kind) == "" {
		// A shell on a terminal is the one the page's terminal gives
		// (PowerShell, pty_windows.go); a command is cmd.exe's, as without
		// a terminal.
		line := winTermShell()
		if kind == sshExec {
			line = `"` + shell + `" /d /s /c "` + command + `"`
		}
		return se.startCon(line, done)
	}
	var cmd *exec.Cmd
	switch kind {
	case sshShell:
		cmd = exec.Command(shell)
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	case sshExec:
		cmd = consoleCommand(context.Background(), command)
	default:
		self, err := os.Executable()
		if err != nil {
			return err
		}
		cmd = exec.Command(self, sshSubArg(kind))
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	}
	cmd.Dir = sshHome()
	cmd.Env = sshEnviron(se.env)
	// Started suspended, and let run once it is in its job (sshAdopt): what
	// it starts is then in the job too, from the first.
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED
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
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, errW
	err = cmd.Start()
	inR.Close()
	outW.Close()
	errW.Close()
	if err != nil {
		for _, f := range []*os.File{inW, outR, errR} {
			f.Close()
		}
		return err
	}
	if err := sshAdopt(cmd); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		for _, f := range []*os.File{inW, outR, errR} {
			f.Close()
		}
		return err
	}
	se.cmd, se.pipes = cmd, []*os.File{inW, outR, errR}
	se.begun()
	go func() {
		io.Copy(inW, se.ch)
		inW.Close()
	}()
	var outs sync.WaitGroup
	outs.Add(2)
	go func() {
		io.Copy(se.ch, outR)
		outs.Done()
	}()
	go func() {
		io.Copy(se.ch.Stderr(), errR)
		outs.Done()
	}()
	go func() {
		code := uint32(0)
		if err := cmd.Wait(); err != nil {
			code = 255
			var ee *exec.ExitError
			if errors.As(err, &ee) && ee.ExitCode() >= 0 {
				code = uint32(ee.ExitCode())
			}
		}
		close(se.waited)
		// What the shell left running holds its output open, and would go
		// with the session in any case: it goes now, so that the output ends
		// and the client is told how the shell ended.
		consoleKill(cmd)
		outs.Wait()
		se.ch.CloseWrite()
		se.ended(code, done)
	}()
	return nil
}

// sshEnvBlock is an environment as CreateProcess takes it: each NAME=value
// ended by a zero, and the whole by one more.
func sshEnvBlock(env []string) *uint16 {
	var b []uint16
	for _, kv := range env {
		if kv == "" || strings.ContainsRune(kv, 0) {
			continue
		}
		b = append(b, utf16.Encode([]rune(kv))...)
		b = append(b, 0)
	}
	b = append(b, 0, 0)
	return &b[0]
}

// startCon starts the session's process on a pseudo console (se.mu held).
func (se *sshSession) startCon(line string, done chan<- uint32) error {
	if windows.NewLazySystemDLL("kernel32.dll").NewProc("CreatePseudoConsole").Find() != nil {
		return errors.New("ssh: no pseudo console on this Windows")
	}
	var inR, inW, outR, outW windows.Handle
	if err := windows.CreatePipe(&inR, &inW, nil, 0); err != nil {
		return err
	}
	if err := windows.CreatePipe(&outR, &outW, nil, 0); err != nil {
		windows.CloseHandle(inR)
		windows.CloseHandle(inW)
		return err
	}
	var con windows.Handle
	err := windows.CreatePseudoConsole(windows.Coord{X: int16(sshSide(se.cols)), Y: int16(sshSide(se.rows))}, inR, outW, 0, &con)
	// The console holds its own copies of the two ends it was given.
	windows.CloseHandle(inR)
	windows.CloseHandle(outW)
	fail := func(err error) error {
		if con != 0 {
			windows.ClosePseudoConsole(con)
		}
		windows.CloseHandle(inW)
		windows.CloseHandle(outR)
		return err
	}
	if err != nil {
		con = 0
		return fail(err)
	}
	al, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return fail(err)
	}
	defer al.Delete()
	// The attribute's value is the console's handle itself, not a pointer to
	// where it is kept.
	if err := al.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, *(*unsafe.Pointer)(unsafe.Pointer(&con)), unsafe.Sizeof(con)); err != nil {
		return fail(err)
	}
	si := &windows.StartupInfoEx{ProcThreadAttributeList: al.List()}
	si.Cb = uint32(unsafe.Sizeof(*si))
	// Standard handles said to be given, and none given: the process takes
	// the console's, not the ones this helper was started with.
	si.Flags = windows.STARTF_USESTDHANDLES
	cl, err := windows.UTF16PtrFromString(line)
	if err != nil {
		return fail(err)
	}
	var dir *uint16
	if home := sshHome(); home != "" {
		if dir, err = windows.UTF16PtrFromString(home); err != nil {
			return fail(err)
		}
	}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(nil, cl, nil, nil, false,
		windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT|windows.CREATE_SUSPENDED,
		sshEnvBlock(sshEnviron(se.env)), dir, &si.StartupInfo, &pi); err != nil {
		return fail(err)
	}
	// Started suspended, and let run once it is in its job: what it starts
	// is in the job too, from the first. With no job there is no session.
	job, err := newKillOnCloseJob()
	if err == nil {
		if err = sshAssign(job, syscall.Handle(pi.Process)); err == nil {
			_, err = windows.ResumeThread(pi.Thread)
		}
		if err != nil {
			syscall.CloseHandle(job)
		}
	}
	windows.CloseHandle(pi.Thread)
	if err != nil {
		windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Process)
		return fail(err)
	}
	se.job = job
	se.conMu.Lock()
	se.con = con
	se.conMu.Unlock()
	se.proc = pi.Process
	se.conIn, se.conOut = os.NewFile(uintptr(inW), "conin"), os.NewFile(uintptr(outR), "conout")
	se.begun()
	conIn, conOut, proc := se.conIn, se.conOut, se.proc
	go io.Copy(conIn, se.ch)
	out := make(chan struct{})
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := conOut.Read(buf)
			if n > 0 {
				se.conBusy.Store(true)
				_, werr := se.ch.Write(buf[:n])
				se.conLast.Store(time.Now().UnixNano())
				se.conBusy.Store(false)
				if werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		close(out)
	}()
	go func() {
		windows.WaitForSingleObject(proc, windows.INFINITE)
		var code uint32
		if windows.GetExitCodeProcess(proc, &code) != nil {
			code = 255
		}
		close(se.waited)
		// The console hands over what it still holds when it is closed, and
		// only then does its output end.
		go se.shutCon()
		se.conLast.Store(time.Now().UnixNano())
		tick := time.NewTicker(200 * time.Millisecond)
	drain:
		for {
			select {
			case <-out:
				break drain
			case <-tick.C:
				if !se.conBusy.Load() && time.Since(time.Unix(0, se.conLast.Load())) > sshConWait {
					break drain
				}
			}
		}
		tick.Stop()
		se.ended(code, done)
	}()
	return nil
}

// shutCon closes the pseudo console, once: whoever gets there first takes
// the handle, and nobody is given it again.
func (se *sshSession) shutCon() {
	se.conMu.Lock()
	con := se.con
	se.con = 0
	se.conMu.Unlock()
	if con != 0 {
		windows.ClosePseudoConsole(con)
	}
}

func sshAssign(job, proc syscall.Handle) error {
	if err := procAssignProcessToJobObject.Find(); err != nil {
		return err
	}
	if r, _, e := syscall.SyscallN(procAssignProcessToJobObject.Addr(), uintptr(job), uintptr(proc)); r == 0 {
		return e
	}
	return nil
}

// sshAdopt puts a command that was started suspended into a job of its own,
// where consoleKill finds it, and lets it run. Unlike the console's
// (consoleAdopt) it does not go on without one: a session whose processes
// could outlive it is not started.
func sshAdopt(cmd *exec.Cmd) error {
	job, err := newKillOnCloseJob()
	if err != nil {
		return err
	}
	pid := uint32(cmd.Process.Pid)
	h, err := syscall.OpenProcess(processSetQuota|processTerminate, false, pid)
	if err != nil {
		syscall.CloseHandle(job)
		return err
	}
	err = sshAssign(job, h)
	syscall.CloseHandle(h)
	if err == nil {
		err = sshResume(pid)
	}
	if err != nil {
		syscall.CloseHandle(job)
		return err
	}
	consoleJobs.Store(cmd, job)
	return nil
}

// sshResume lets a process that was started suspended run: its one thread.
func sshResume(pid uint32) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	var te windows.ThreadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	n := 0
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if te.OwnerProcessID != pid {
			continue
		}
		th, err := windows.OpenThread(threadSuspendResume, false, te.ThreadID)
		if err != nil {
			return err
		}
		_, err = windows.ResumeThread(th)
		windows.CloseHandle(th)
		if err != nil {
			return err
		}
		n++
	}
	if n == 0 {
		return errors.New("ssh: the new process has no thread to let run")
	}
	return nil
}

// hang ends the session: its job, and with it everything the session
// started; the pseudo console; and what the session was read through. There
// is nothing to wait for afterwards, so it never has a second half.
func (se *sshSession) hang() (off func(), ok bool) {
	se.mu.Lock()
	if se.gone {
		se.mu.Unlock()
		return nil, false
	}
	se.gone = true
	started := se.started
	se.mu.Unlock()
	sshLive.Lock()
	delete(sshLive.m, se)
	sshLive.Unlock()
	if !started {
		return nil, false
	}
	for _, f := range se.pipes {
		f.Close()
	}
	if se.cmd != nil {
		consoleKill(se.cmd)
	}
	if se.proc != 0 {
		if se.job != 0 {
			syscall.CloseHandle(se.job)
		} else {
			windows.TerminateProcess(se.proc, 1)
		}
		// The reading end first: closing a console waits for its output to
		// be taken, and with no reader left that would be for ever. And in
		// the background, since it may still take a moment.
		go func() {
			se.conIn.Close()
			se.conOut.Close()
			se.shutCon()
			<-se.waited
			windows.CloseHandle(se.proc)
		}()
	}
	return nil, false
}
