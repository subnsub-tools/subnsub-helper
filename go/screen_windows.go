//go:build windows && (amd64 || arm64)

package main

// A Windows computer's screen without a VNC server (screen.go, eco mode):
// the helper's own host (screenhost_windows.go), one for each session,
// started when a page opens the screen and gone when it closes.
//
// The host has to run in the desktop of the user who is signed in. A helper
// its task started for that user at sign-in is there already, and starts the
// host itself. One that runs whether or not anybody is signed in is in
// session 0, where there is no desktop to copy and no input to send: it has
// Task Scheduler start the host as the same user, in that user's desktop,
// through a task of one use. That takes no privilege; it works only while
// that user is signed in, and otherwise the page is told so and connects to
// the VNC server as before.
//
// The two meet on a socket in a directory named at random inside the
// helper's own (in the user's profile), handed to the host on its command
// line.

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

const (
	// How long a host may take to connect, and how long one whose viewer
	// is gone has to end by itself.
	winScreenWait   = 8 * time.Second
	winScreenLinger = 2 * time.Second
	// After a host that did not come (nobody signed in), how long the next
	// page is told so at once.
	winScreenRest = 20 * time.Second
)

var winScreenFailed struct {
	mu sync.Mutex
	at time.Time
}

// windowsScreenOK is whether this computer can serve its own screen: the
// system's H.264 encoder is there.
func windowsScreenOK() bool { return wshEncoderFiles() }

// windowsScreenDial starts a host and returns the connection to it; closing
// that ends the host.
func windowsScreenDial() (net.Conn, error) {
	winScreenFailed.mu.Lock()
	rest := time.Since(winScreenFailed.at) < winScreenRest
	winScreenFailed.mu.Unlock()
	if rest {
		return nil, errors.New("the screen host did not start a moment ago")
	}
	c, err := winScreenStart()
	if err != nil {
		winScreenFailed.mu.Lock()
		winScreenFailed.at = time.Now()
		winScreenFailed.mu.Unlock()
	}
	return c, err
}

func winScreenStart() (net.Conn, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	// In the helper's own directory, inside the user's profile, which
	// other users of this computer cannot enter; the temporary directory
	// may be one they share.
	conf := configDir()
	if conf == "" {
		return nil, errors.New("no directory of the helper's own")
	}
	dir, err := os.MkdirTemp(conf, "screen-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return nil, err
	}
	defer ln.Close()

	var session uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &session); err != nil {
		return nil, err
	}
	var cmd *exec.Cmd
	exited := make(chan struct{})
	if session != 0 {
		cmd = exec.Command(self, "screen-host", sock)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		go func() { cmd.Wait(); close(exited) }()
	} else {
		task, err := winScreenTask(self, sock, dir)
		if err != nil {
			return nil, err
		}
		// Its one use is this start: the host goes on without it.
		defer winSchtasks("/Delete", "/TN", task, "/F")
	}

	ln.(*net.UnixListener).SetDeadline(time.Now().Add(winScreenWait))
	type accepted struct {
		c   net.Conn
		err error
	}
	got := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		got <- accepted{c, err}
	}()
	select {
	case a := <-got:
		if a.err != nil {
			if cmd != nil {
				cmd.Process.Kill()
			}
			return nil, errors.New("the screen host did not connect (is the helper's user signed in?)")
		}
		return &winScreenConn{Conn: a.c, cmd: cmd, exited: exited}, nil
	case <-exited:
		ln.Close()
		<-got
		return nil, errors.New("the screen host ended as it started")
	}
}

// winScreenTask registers a task that runs the host as this user in that
// user's desktop, starts it, and returns its name.
func winScreenTask(self, sock, dir string) (string, error) {
	tok := windows.GetCurrentProcessToken()
	user, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	name := "subnsub-screen-" + hex.EncodeToString(raw[:])
	esc := func(s string) string {
		var b bytes.Buffer
		xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	// On battery as well, with no limit on how long, at an ordinary
	// program's priority (a task's own is below it).
	doc := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>subnsub-helper - shows this screen to the Dashboard while its viewer is open</Description>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>` + esc(user.User.Sid.String()) + `</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>` + esc(self) + `</Command>
      <Arguments>` + esc(`screen-host "`+sock+`"`) + `</Arguments>
    </Exec>
  </Actions>
</Task>
`
	units := utf16.Encode([]rune(strings.ReplaceAll(doc, "\n", "\r\n")))
	file := make([]byte, 2, 2+2*len(units))
	file[0], file[1] = 0xff, 0xfe
	for _, u := range units {
		file = binary.LittleEndian.AppendUint16(file, u)
	}
	path := filepath.Join(dir, "task.xml")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		return "", err
	}
	if out, err := winSchtasks("/Create", "/TN", name, "/XML", path, "/F"); err != nil {
		return "", fmt.Errorf("the screen host's task was not registered: %v: %s", err, out)
	}
	// /I: at once, whatever the task's conditions.
	if out, err := winSchtasks("/Run", "/I", "/TN", name); err != nil {
		winSchtasks("/Delete", "/TN", name, "/F")
		return "", fmt.Errorf("the screen host's task did not start: %v: %s", err, out)
	}
	return name, nil
}

func winSchtasks(args ...string) (string, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	cmd := exec.Command(filepath.Join(dir, "schtasks.exe"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.CombinedOutput()
	if len(out) > 300 {
		out = out[:300]
	}
	return strings.TrimSpace(string(out)), err
}

// winScreenConn is a session's connection to its host. The host ends once
// its viewer is gone; one this helper started itself is made to after
// winScreenLinger.
type winScreenConn struct {
	net.Conn
	cmd    *exec.Cmd
	exited chan struct{}
	once   sync.Once
}

func (c *winScreenConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.cmd == nil {
			return
		}
		go func() {
			select {
			case <-c.exited:
			case <-time.After(winScreenLinger):
				c.cmd.Process.Kill()
			}
		}()
	})
	return err
}
