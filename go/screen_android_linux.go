//go:build linux

package main

// A phone's screen (screen.go, eco mode, on Android): androidscreen's host,
// run by app_process as the shell user as the probe is (phone_linux.go),
// serves the page's screen-eco viewer the frames Out! serves a Mac's with —
// the phone's display mirrored into its hardware encoder, the page's pointer
// and keys injected as touches and keys. The shell may do both; no root and
// no installed app.
//
// One host a session: it listens on an abstract socket named for that
// session alone, takes the one viewer, and is gone when that viewer is (or
// when none has come within its own wait). The helper dials it and hands
// the connection to the session as out's parked one is on a Mac; closing
// the connection ends the host.

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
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
)

//go:embed androidscreen/screen.dex
var screenHostDex []byte

const (
	// Where a root helper leaves the host for the shell user to read, as
	// the probe's phoneProbeShared.
	screenHostShared = "/data/local/tmp/subnsub-screen.dex"
	// How long a host has to start listening (a cold app_process takes
	// well under a second).
	screenHostWait = 8 * time.Second
	// How long a host whose viewer has gone may take to end by itself.
	screenHostLinger = 2 * time.Second
)

// androidScreenOK is whether this machine is a phone whose screen the host
// can serve.
func androidScreenOK() bool {
	if !onAndroid() {
		return false
	}
	_, err := os.Stat(androidAppProcess)
	return err == nil
}

// androidScreenDial starts a host for one session and connects to it.
func androidScreenDial() (net.Conn, error) {
	root := os.Geteuid() == 0
	dex := filepath.Join(configDir(), "phone-screen.dex")
	if root {
		dex = screenHostShared
	}
	if err := androidDexHere(dex, screenHostDex, root); err != nil {
		return nil, err
	}
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	name := "subnsub-screen-" + hex.EncodeToString(raw[:])
	cmd := exec.Command(androidAppProcess, "/system/bin", "com.subnsub.screen.Main", name, "once")
	cmd.Env = append(os.Environ(), "CLASSPATH="+dex)
	cmd.Dir = "/"
	attr := &syscall.SysProcAttr{Setsid: true}
	if root {
		attr.Credential = &syscall.Credential{Uid: 2000, Gid: 2000, Groups: androidShellGroups}
	}
	cmd.SysProcAttr = attr
	tail := &tailBuffer{max: 2048}
	cmd.Stderr = tail
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	deadline := time.Now().Add(screenHostWait)
	for {
		c, err := net.DialTimeout("unix", "@"+name, time.Second)
		if err == nil {
			return &screenHostConn{Conn: c, cmd: cmd, exited: exited}, nil
		}
		select {
		case <-exited:
			return nil, fmt.Errorf("the screen host ended: %s", tail.last())
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			cmd.Process.Kill()
			<-exited
			return nil, errors.New("the screen host did not listen: " + tail.last())
		}
	}
}

// screenHostConn is a session's connection to its host; closing it ends the
// host, which goes by itself once its viewer is gone and is made to after
// screenHostLinger.
type screenHostConn struct {
	net.Conn
	cmd    *exec.Cmd
	exited chan struct{}
	once   sync.Once
}

func (c *screenHostConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		go func() {
			select {
			case <-c.exited:
			case <-time.After(screenHostLinger):
				c.cmd.Process.Kill()
			}
		}()
	})
	return err
}

// tailBuffer keeps the last max bytes written to it: a host's last words,
// for the log when it does not start.
type tailBuffer struct {
	mu  sync.Mutex
	b   []byte
	max int
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = t.b[len(t.b)-t.max:]
	}
	t.mu.Unlock()
	return len(p), nil
}

func (t *tailBuffer) last() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := strings.TrimSpace(string(t.b))
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return s
}
