//go:build linux && !android

package main

// A Linux computer's screen without a VNC server (screen.go, eco mode): the
// helper's own host (screenhost_linux.go), one for each session, started
// when a page opens the screen and gone when it closes.
//
// Where: a computer with an X display the helper's user may open, and an
// ffmpeg that encodes H.264 (libx264 or libopenh264). Nothing is installed
// or bundled for it. A Wayland desktop is not served (its X server shows
// only the programs that still speak X), nor a phone, which has its own
// host; there, and where the host does not start, the page connects to the
// VNC server as before.
//
// MON_SCREEN_DISPLAY names the display where it is not the desktop's own
// (":1", a virtual one), and is taken as it is.

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// How long what was found out about this computer is good for.
	linuxScreenFresh = 30 * time.Second
	// After a host that did not come, how long the next page is told so at
	// once.
	linuxScreenRest = 20 * time.Second
)

var linuxScreenState struct {
	mu       sync.Mutex
	at       time.Time
	ok       bool
	failed   time.Time
	ffmpeg   string // the program the encoders below were read from
	ffmpegAt time.Time
	codec    string
}

// linuxScreenDisplays is the displays to try, in order: the one named for
// the helper, or the environment's and then every one that listens here.
func linuxScreenDisplays() (list []x11Display, named bool) {
	if s := os.Getenv("MON_SCREEN_DISPLAY"); s != "" {
		if d, ok := x11ParseDisplay(s); ok {
			return []x11Display{d}, true
		}
		return nil, true
	}
	seen := map[int]bool{}
	if d, ok := x11ParseDisplay(os.Getenv("DISPLAY")); ok {
		list, seen[d.number] = append(list, d), true
	}
	var rest []int
	if names, err := filepath.Glob("/tmp/.X11-unix/X*"); err == nil {
		for _, name := range names {
			if n, err := strconv.Atoi(strings.TrimPrefix(filepath.Base(name), "X")); err == nil && !seen[n] {
				rest = append(rest, n)
			}
		}
	}
	sort.Ints(rest)
	for _, n := range rest {
		list = append(list, x11Display{number: n, path: "/tmp/.X11-unix/X" + strconv.Itoa(n)})
	}
	return list, false
}

// linuxScreenWayland is whether this user's desktop is a Wayland one.
func linuxScreenWayland() bool {
	if os.Getenv("WAYLAND_DISPLAY") != "" {
		return true
	}
	run := os.Getenv("XDG_RUNTIME_DIR")
	if run == "" {
		run = "/run/user/" + strconv.Itoa(os.Getuid())
	}
	// The sockets alone: the lock beside one stays when its desktop is gone.
	m, _ := filepath.Glob(filepath.Join(run, "wayland-*"))
	for _, name := range m {
		if info, err := os.Stat(name); err == nil && info.Mode()&os.ModeSocket != 0 {
			return true
		}
	}
	return false
}

// linuxScreenOpen connects to the display whose screen can be served: four
// bytes a pixel, least significant first, and a server that draws the
// screen itself.
func linuxScreenOpen() (*x11Conn, error) {
	displays, named := linuxScreenDisplays()
	if !named && linuxScreenWayland() {
		return nil, errors.New("a Wayland desktop, which this host cannot copy")
	}
	last := errors.New("no X display here")
	for _, d := range displays {
		x, err := x11Open(d, false)
		if err != nil {
			last = err
			continue
		}
		switch _, _, wayland := x.extension("XWAYLAND"); {
		case wayland && !named:
			last = errors.New("the display is a Wayland desktop's, which shows only some programs")
		case x.bpp != 32 || !x.lsb || (x.depth != 24 && x.depth != 32):
			last = errors.New("the display keeps its pixels in a form this host does not read")
		default:
			return x, nil
		}
		x.close()
	}
	return nil, last
}

// linuxScreenEncoder is the ffmpeg on this computer and the H.264 encoder
// it has, or nothing. Asked of the program once, and again when the
// program changes.
func linuxScreenEncoder() (string, string) {
	path, err := exec.LookPath("ffmpeg")
	if err != nil {
		return "", ""
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", ""
	}
	linuxScreenState.mu.Lock()
	defer linuxScreenState.mu.Unlock()
	if linuxScreenState.ffmpeg == path && linuxScreenState.ffmpegAt.Equal(info.ModTime()) {
		return linuxScreenCodec(path, linuxScreenState.codec)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "-hide_banner", "-encoders").Output()
	if err != nil {
		return "", ""
	}
	linuxScreenState.ffmpeg, linuxScreenState.ffmpegAt = path, info.ModTime()
	linuxScreenState.codec = linuxScreenPickCodec(string(out))
	return linuxScreenCodec(path, linuxScreenState.codec)
}

func linuxScreenCodec(path, codec string) (string, string) {
	if codec == "" {
		return "", ""
	}
	return path, codec
}

// linuxScreenPickCodec reads ffmpeg's list of encoders: x264 where it is,
// OpenH264 otherwise.
func linuxScreenPickCodec(list string) string {
	have := map[string]bool{}
	for _, line := range strings.Split(list, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && strings.HasPrefix(f[0], "V") {
			have[f[1]] = true
		}
	}
	for _, c := range []string{"libx264", "libopenh264"} {
		if have[c] {
			return c
		}
	}
	return ""
}

// linuxScreenOK is whether this computer can serve its own screen now: a
// display to copy and an encoder. Found out at most every linuxScreenFresh.
func linuxScreenOK() bool {
	if onAndroid() {
		return false
	}
	linuxScreenState.mu.Lock()
	if time.Since(linuxScreenState.at) < linuxScreenFresh {
		ok := linuxScreenState.ok
		linuxScreenState.mu.Unlock()
		return ok
	}
	linuxScreenState.mu.Unlock()
	ok := false
	if path, _ := linuxScreenEncoder(); path != "" {
		if x, err := linuxScreenOpen(); err == nil {
			x.close()
			ok = true
		}
	}
	linuxScreenState.mu.Lock()
	linuxScreenState.at, linuxScreenState.ok = time.Now(), ok
	linuxScreenState.mu.Unlock()
	return ok
}

// linuxScreenDial starts a host and returns the connection to it; closing
// that ends the host.
func linuxScreenDial() (net.Conn, error) {
	linuxScreenState.mu.Lock()
	rest := time.Since(linuxScreenState.failed) < linuxScreenRest
	linuxScreenState.mu.Unlock()
	if rest {
		return nil, errors.New("the screen host did not start a moment ago")
	}
	c, err := linuxScreenStart()
	if err != nil {
		linuxScreenState.mu.Lock()
		linuxScreenState.failed = time.Now()
		// And whether there is a screen to serve is found out anew.
		linuxScreenState.at = time.Time{}
		linuxScreenState.mu.Unlock()
	}
	return c, err
}

func linuxScreenStart() (net.Conn, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	// In the helper's own directory, which other users of this computer
	// cannot enter.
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
	cmd := exec.Command(self, "screen-host", sock)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	tail := &tailBuffer{max: 2048}
	cmd.Stderr = tail
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	ln.(*net.UnixListener).SetDeadline(time.Now().Add(screenHostWait))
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
			cmd.Process.Kill()
			<-exited
			return nil, errors.New("the screen host did not connect: " + tail.last())
		}
		return &screenHostConn{Conn: a.c, cmd: cmd, exited: exited}, nil
	case <-exited:
		ln.Close()
		<-got
		return nil, errors.New("the screen host ended as it started: " + tail.last())
	}
}
