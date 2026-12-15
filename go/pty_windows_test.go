//go:build windows

package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

// The process's own table starts its holders in this process: the test
// binary is not a helper that knows `pty-hold`.
func init() {
	ptySessions.spawn = func(dir, id string, cols, rows int, _ bool, keep, ceil time.Duration, signer ed25519.PublicKey) error {
		sg := ""
		if signer != nil {
			sg = base64.StdEncoding.EncodeToString(signer)
		}
		h := newPtyHolder(dir, id, cols, rows, keep, ceil, sg)
		if err := h.start(); err != nil {
			return err
		}
		go h.run()
		return nil
	}
}

type winPtyOut struct {
	mu   sync.Mutex
	buf  []byte
	done chan struct{}
}

func winPtyRead(t *testing.T, sock string) *winPtyOut {
	t.Helper()
	c, err := ptyDial(sock)
	if err != nil {
		t.Fatalf("out: %v", err)
	}
	b, _ := json.Marshal(ptyHoldReq{Op: "out"})
	c.Write(append(b, '\n'))
	o := &winPtyOut{done: make(chan struct{})}
	go func() {
		buf := make([]byte, 8<<10)
		for {
			n, err := c.Read(buf)
			o.mu.Lock()
			o.buf = append(o.buf, buf[:n]...)
			o.mu.Unlock()
			if err != nil {
				break
			}
		}
		c.Close()
		close(o.done)
	}()
	return o
}

func (o *winPtyOut) waitFor(t *testing.T, s string, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		o.mu.Lock()
		ok := bytes.Contains(o.buf, []byte(s))
		got := string(o.buf)
		o.mu.Unlock()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %q in the output: %q", s, got)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func winPtyType(t *testing.T, sock, text string) {
	t.Helper()
	c, err := ptyDial(sock)
	if err != nil {
		t.Fatalf("in: %v", err)
	}
	defer c.Close()
	b, _ := json.Marshal(ptyHoldReq{Op: "in"})
	w := bufio.NewWriter(c)
	w.Write(append(b, '\n'))
	w.WriteString(text)
	w.Flush()
	time.Sleep(100 * time.Millisecond)
}

func winPtyHolder(t *testing.T, id string) (*ptyHolder, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "pty")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	h := newPtyHolder(dir, id, 100, 30, time.Hour, time.Hour, "")
	if err := h.start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	go h.run()
	t.Cleanup(h.end)
	return h, ptyHoldSock(dir, id)
}

// A session on a pseudo console: what is typed runs, its output comes
// back, the program it runs is named, a new size reaches it, and its end
// takes what it started and its socket.
func TestWinPtySession(t *testing.T) {
	h, sock := winPtyHolder(t, "00000000000000a1")
	out := winPtyRead(t, sock)
	winPtyType(t, sock, "echo ('mar'+'ker-'+(6*7))\r")
	out.waitFor(t, "marker-42", 30*time.Second)

	var in ptyHoldInfo
	if err := ptyAsk(sock, ptyHoldReq{Op: "info"}, &in); err != nil || in.Cols != 100 || in.Rows != 30 || in.Ended {
		t.Fatalf("info: %+v %v", in, err)
	}
	if !ptyIsShell(in.Prog) {
		t.Errorf("at the prompt the program is %q", in.Prog)
	}
	if err := ptyAsk(sock, ptyHoldReq{Op: "resize", Cols: 120, Rows: 40}, nil); err != nil {
		t.Fatalf("resize: %v", err)
	}
	winPtyType(t, sock, "echo ('wide-'+$Host.UI.RawUI.WindowSize.Width)\r")
	out.waitFor(t, "wide-120", 15*time.Second)

	// A program in the shell's foreground is named, and goes with the session.
	winPtyType(t, sock, "ping -n 600 127.0.0.1\r")
	deadline := time.Now().Add(15 * time.Second)
	for {
		ptyAsk(sock, ptyHoldReq{Op: "info"}, &in)
		if in.Prog == "ping" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the program in front is %q, not ping", in.Prog)
		}
		time.Sleep(200 * time.Millisecond)
	}
	child := ptyForeground(h.tty)
	if err := ptyAsk(sock, ptyHoldReq{Op: "end"}, nil); err != nil {
		t.Fatalf("end: %v", err)
	}
	select {
	case <-out.done:
	case <-time.After(15 * time.Second):
		t.Fatal("the output did not end with the session")
	}
	select {
	case <-h.done:
	case <-time.After(15 * time.Second):
		t.Fatal("the session's shell was not waited for")
	}
	if _, err := os.Lstat(sock); err == nil {
		t.Error("the socket outlived the session")
	}
	time.Sleep(500 * time.Millisecond)
	if parent, _, _ := winProcTable(); parent != nil {
		if _, ok := parent[uint32(child)]; ok {
			t.Errorf("process %d outlived the session", child)
		}
	}
}

// A shell that exits ends its session, and what it printed last arrives.
func TestWinPtyShellExit(t *testing.T) {
	h, sock := winPtyHolder(t, "00000000000000a2")
	out := winPtyRead(t, sock)
	winPtyType(t, sock, "echo ('la'+'st-line'); exit\r")
	select {
	case <-out.done:
	case <-time.After(40 * time.Second):
		t.Fatal("the session did not end when its shell exited")
	}
	out.waitFor(t, "last-line", time.Second)
	select {
	case <-h.done:
	case <-time.After(10 * time.Second):
		t.Fatal("not waited for")
	}
}

// The holder as a process of its own (set PTY_HOLD_E2E to a built helper):
// started by a helper, it answers, runs what is typed, and ends when asked.
func TestWinPtyHoldProcess(t *testing.T) {
	if os.Getenv("PTY_HOLD_E2E") == "" {
		t.Skip("set PTY_HOLD_E2E=<path to a built helper> to run")
	}
	noteInstalledAt(os.Getenv("PTY_HOLD_E2E"))
	defer noteInstalledAt("")
	dir, _ := os.MkdirTemp("", "pty")
	defer os.RemoveAll(dir)
	id := "00000000000000b1"
	if err := ptyHoldSpawn(dir, id, 80, 24, false, time.Hour, time.Hour, nil); err != nil {
		t.Fatalf("spawn: %v", err)
	}
	sock := ptyHoldSock(dir, id)
	var in ptyHoldInfo
	if err := ptyAsk(sock, ptyHoldReq{Op: "info"}, &in); err != nil || in.ID != id || in.Keep != 3600 {
		t.Fatalf("info: %+v %v", in, err)
	}
	out := winPtyRead(t, sock)
	winPtyType(t, sock, "echo ('proc-'+(2*21))\r")
	out.waitFor(t, "proc-42", 30*time.Second)
	ptyAsk(sock, ptyHoldReq{Op: "end"}, nil)
	select {
	case <-out.done:
	case <-time.After(15 * time.Second):
		t.Fatal("the output did not end")
	}
	deadline := time.Now().Add(8 * time.Second)
	for {
		if _, err := os.Lstat(sock); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the holder's socket outlived it")
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = net.IPv4zero
}
