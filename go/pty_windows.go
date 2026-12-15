//go:build windows

package main

// The terminal's shell (pty.go) on Windows: PowerShell on a pseudo console
// (Windows 10 1809 and later), in the home directory of the user this helper
// runs as. The holder (ptyhold.go) keeps it as it keeps a pseudo-terminal's
// master elsewhere.
//
// There is no hangup and there are no process groups here. Everything the
// shell starts is in one job, and the end of the session is the end of the
// job, as it is for the helper's own SSH (mesh_ssh_windows.go).

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const ptySupported = true

// How long a pseudo console may say nothing, once its shell is gone and it
// has been closed, before its output is taken to have ended.
const ptyConWait = 1500 * time.Millisecond

// ptyTTY is the helper's end of a session's terminal.
type ptyTTY = *winCon

type winCon struct {
	in, out *os.File
	proc    windows.Handle
	pid     uint32
	job     syscall.Handle
	// con is read and closed under mu: a change of size must not reach a
	// console that is being closed, or has been.
	mu   sync.Mutex
	con  windows.Handle
	last atomic.Int64
	// Closed once the output has ended.
	eof     chan struct{}
	eofOnce sync.Once
}

func (c *winCon) Read(p []byte) (int, error) {
	n, err := c.out.Read(p)
	c.last.Store(time.Now().UnixNano())
	if err != nil {
		c.eofOnce.Do(func() { close(c.eof) })
	}
	return n, err
}

func (c *winCon) Write(p []byte) (int, error) { return c.in.Write(p) }

func (c *winCon) shut() {
	c.mu.Lock()
	con := c.con
	c.con = 0
	c.mu.Unlock()
	if con != 0 {
		windows.ClosePseudoConsole(con)
	}
}

// winTermShell is the command line of a terminal's shell: PowerShell 7
// where it is installed in its usual place, Windows PowerShell otherwise,
// and cmd.exe where neither is. Fixed paths, never PATH.
func winTermShell() string {
	if pf := strings.TrimSpace(os.Getenv("ProgramFiles")); filepath.IsAbs(pf) {
		if p := filepath.Join(pf, "PowerShell", "7", "pwsh.exe"); usableBinary(p) {
			return `"` + p + `" -NoLogo`
		}
	}
	if root := strings.TrimSpace(os.Getenv("SystemRoot")); filepath.IsAbs(root) {
		if p := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"); usableBinary(p) {
			return `"` + p + `" -NoLogo`
		}
	}
	return `"` + winShell() + `"`
}

// winConStart runs line on a new pseudo console of the given size, in a job
// of its own, with env (nil: this process's) in the user's home directory.
func winConStart(line string, env []string, cols, rows int) (*winCon, error) {
	if windows.NewLazySystemDLL("kernel32.dll").NewProc("CreatePseudoConsole").Find() != nil {
		return nil, errors.New("no pseudo console on this Windows")
	}
	var inR, inW, outR, outW windows.Handle
	if err := windows.CreatePipe(&inR, &inW, nil, 0); err != nil {
		return nil, err
	}
	if err := windows.CreatePipe(&outR, &outW, nil, 0); err != nil {
		windows.CloseHandle(inR)
		windows.CloseHandle(inW)
		return nil, err
	}
	var con windows.Handle
	err := windows.CreatePseudoConsole(windows.Coord{X: int16(cols), Y: int16(rows)}, inR, outW, 0, &con)
	// The console holds its own copies of the two ends it was given.
	windows.CloseHandle(inR)
	windows.CloseHandle(outW)
	fail := func(err error) (*winCon, error) {
		// The reading end first: closing a console waits for its output to
		// be taken, and nobody is reading it yet.
		windows.CloseHandle(inW)
		windows.CloseHandle(outR)
		if con != 0 {
			windows.ClosePseudoConsole(con)
		}
		return nil, err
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
	if env == nil {
		env = os.Environ()
	}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(nil, cl, nil, nil, false,
		windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT|windows.CREATE_SUSPENDED,
		sshEnvBlock(env), dir, &si.StartupInfo, &pi); err != nil {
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
	c := &winCon{in: os.NewFile(uintptr(inW), "conin"), out: os.NewFile(uintptr(outR), "conout"),
		proc: pi.Process, pid: pi.ProcessId, job: job, con: con, eof: make(chan struct{})}
	c.last.Store(time.Now().UnixNano())
	return c, nil
}

// ptyStart runs the shell on a new pseudo console of the given size. kill
// ends the session's job, and with it everything the shell started; wait
// lasts until the shell is gone.
func ptyStart(cols, rows int, _ bool) (tty ptyTTY, kill func(), wait func(), err error) {
	c, err := winConStart(winTermShell(), nil, cols, rows)
	if err != nil {
		return nil, nil, nil, err
	}
	gone := make(chan struct{})
	go func() {
		windows.WaitForSingleObject(c.proc, windows.INFINITE)
		// The console hands over what it still holds when it is closed, and
		// its output ends then — or, on a Windows where it does not, says
		// nothing more: silence counted from now, not from before the shell
		// went.
		c.last.Store(time.Now().UnixNano())
		go c.shut()
		tick := time.NewTicker(200 * time.Millisecond)
	drain:
		for {
			select {
			case <-c.eof:
				break drain
			case <-tick.C:
				if time.Since(time.Unix(0, c.last.Load())) > ptyConWait {
					break drain
				}
			}
		}
		tick.Stop()
		c.out.Close()
		close(gone)
	}()
	var killed atomic.Bool
	kill = func() {
		if !killed.CompareAndSwap(false, true) {
			return
		}
		syscall.CloseHandle(c.job)
		// The reading end first: closing a console waits for its output to
		// be taken, and with no reader left that would be for ever.
		go func() {
			c.in.Close()
			c.out.Close()
			c.shut()
		}()
	}
	wait = func() {
		<-gone
		windows.CloseHandle(c.proc)
	}
	return c, kill, wait, nil
}

func ptyResizeTTY(c ptyTTY, cols, rows int) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.con != 0 {
		windows.ResizePseudoConsole(c.con, windows.Coord{X: int16(cols), Y: int16(rows)})
	}
}

// winProcTable is every process's parent and program name, by id.
func winProcTable() (parent map[uint32]uint32, name map[uint32]string, order []uint32) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, nil, nil
	}
	defer windows.CloseHandle(snap)
	parent, name = map[uint32]uint32{}, map[uint32]string{}
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		parent[pe.ProcessID] = pe.ParentProcessID
		name[pe.ProcessID] = windows.UTF16ToString(pe.ExeFile[:])
		order = append(order, pe.ProcessID)
	}
	return parent, name, order
}

// ptyForeground is the program a terminal is most likely showing: there is
// no foreground group to ask for here, so it is the shell's last descendant
// by way of each one's newest child, the console's own host left out. 0
// when the shell is gone.
func ptyForeground(c ptyTTY) int {
	if c == nil {
		return 0
	}
	parent, name, order := winProcTable()
	if _, ok := parent[c.pid]; !ok {
		return 0
	}
	at := c.pid
	for depth := 0; depth < 16; depth++ {
		next := uint32(0)
		for _, p := range order {
			if parent[p] != at || p == at {
				continue
			}
			switch strings.ToLower(name[p]) {
			case "conhost.exe", "openconsole.exe":
				continue
			}
			next = p
		}
		if next == 0 {
			break
		}
		at = next
	}
	return int(at)
}

// ptyProgName is a process's program name without its .exe, in lower case,
// or "".
func ptyProgName(pid int) string {
	if pid <= 0 {
		return ""
	}
	_, name, _ := winProcTable()
	n := strings.ToLower(name[uint32(pid)])
	return ptyProgClean(strings.TrimSuffix(n, ".exe"))
}

const (
	winDetachedProcess       = 0x00000008
	winCreateNewProcessGroup = 0x00000200
	winCreateBreakawayJob    = 0x01000000
)

// ptyHoldTries is the ways to start stage 2, the best first: with no
// console and outside the job this helper is in (Task Scheduler ends a
// task's job with the task), and where the job does not let a process
// leave it, inside it.
func ptyHoldTries(id, exe string, args []string) []*exec.Cmd {
	var out []*exec.Cmd
	for _, flags := range []uint32{winCreateBreakawayJob, 0} {
		c := exec.Command(exe, args...)
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: winDetachedProcess | winCreateNewProcessGroup | flags}
		out = append(out, c)
	}
	return out
}
