//go:build linux && !android

package main

// A Linux computer's screen, served to the page's screen-eco viewer by the
// helper itself: `subnsub-helper screen-host <socket>`, started by the
// helper as the user it runs as (screen_linux.go), never typed.
//
// Picture: the X display's root window, copied at wshFPS while it changes
// (through shared memory where the server has it), and encoded by the
// ffmpeg installed on this computer, which also scales it to what the
// page's window shows. A still screen sends nothing, after two more
// pictures that let the encoder sharpen what is there. Pointer, wheel and
// keys are injected with the XTEST extension.
//
// What it cannot do: a Wayland desktop (its X server shows only the
// programs that still speak X, never the screen), a display of another
// user, the sign-in screen.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const wshPlatformName = "linux"

// wshPlatform is what a session keeps for Linux alone.
type wshPlatform struct {
	x  *x11Conn // the picture's
	xi *x11Conn // pointer and keys; nil where the server has no XTEST
	xe *x11Conn // the clipboard and the pointer's shape; nil without XFIXES

	xtest  byte // XTEST's request number
	ffmpeg string
	codec  string

	lastConfig []byte // the encoder's readers', one at a time

	scrollX, scrollY int // wheel not yet a whole notch; the reader's alone

	keysOnce sync.Once
	keys     [0x80]byte // Mac virtual key code -> this server's key code
	spare    []byte     // key codes that stand for nothing: the typist's
	perKey   int

	clipMu   sync.Mutex
	clipText string        // what the page put on the clipboard
	clipLast string        // what the clipboard held last, from either side
	clipTake chan struct{} // the page put a text: the clipboard is to be taken
}

// runScreenHost is `subnsub-helper screen-host <socket>`: one viewer, the
// helper's session at the other end of the socket, then gone.
func runScreenHost(args []string) int {
	if len(args) < 1 {
		return 2
	}
	x, err := linuxScreenOpen()
	if err != nil {
		fmt.Fprintln(os.Stderr, "screen host:", err)
		return 1
	}
	ffmpeg, codec := linuxScreenEncoder()
	if ffmpeg == "" {
		fmt.Fprintln(os.Stderr, "screen host: no ffmpeg with an H.264 encoder")
		return 1
	}
	conn, err := net.DialTimeout("unix", args[0], 5*time.Second)
	if err != nil {
		return 1
	}
	lshServe(conn, x, ffmpeg, codec)
	return 0
}

// lshServe is one session on a connection, with the display open.
func lshServe(conn net.Conn, x *x11Conn, ffmpeg, codec string) {
	defer x.close()
	s := &wshSession{conn: conn, done: make(chan struct{}), texts: make(chan string, 8), kbps: wshKbpsDefault, started: time.Now()}
	s.x, s.ffmpeg, s.codec, s.clipTake = x, ffmpeg, codec, make(chan struct{}, 1)
	// Input and the clipboard each on a connection of its own: neither
	// waits for a picture.
	if xi, err := x11Open(x.display, false); err == nil {
		if op, _, ok := xi.extension("XTEST"); ok {
			s.xi, s.xtest = xi, op
			defer xi.close()
		} else {
			xi.close()
		}
	}
	if xe, err := x11Open(x.display, true); err == nil {
		s.xe = xe
	}
	s.run()
}

// ── Picture ──

// pipeline copies, encodes and sends until the session ends.
func (s *wshSession) pipeline() {
	defer func() {
		s.mu.Lock()
		stopped := s.stopped
		s.mu.Unlock()
		close(stopped)
	}()
	var (
		grab      *lshGrab
		enc       *lshEncoder
		prev      []byte
		pw, ph    int
		checked   time.Time
		changedAt time.Time
		awake     time.Time
		settled   = 2
		ticks     int
		wantRate  int
	)
	defer func() {
		if enc != nil {
			enc.close()
		}
		if grab != nil {
			grab.close()
		}
	}()
	tick := time.NewTicker(time.Second / wshFPS)
	defer tick.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-tick.C:
		}
		now := time.Now()
		s.mu.Lock()
		restart, key, rate := s.restart, s.wantKey, s.newRate
		s.restart, s.newRate = false, 0
		held := s.pace.held
		ww, wh, scale := s.windowW, s.windowH, s.scale
		start := s.pace.rate
		touched := s.touched
		s.mu.Unlock()
		if rate > 0 {
			wantRate = rate
		}

		// The display itself may change size under the session.
		if grab != nil && now.Sub(checked) > time.Second {
			checked = now
			if dw, dh, err := s.x.geometry(); err == nil && (dw != grab.w || dh != grab.h) {
				restart = true
			}
		}
		// The first picture of an encoder is a whole one.
		first := false
		if grab == nil || restart {
			dw, dh, err := s.x.geometry()
			if err != nil {
				s.fail("no-screen", err)
				return
			}
			nw, nh := wshPictureSize(dw, dh, ww, wh, scale)
			if grab == nil || dw != grab.w || dh != grab.h || nw != pw || nh != ph {
				if enc != nil {
					enc.close()
					enc = nil
				}
				if grab != nil {
					grab.close()
					grab = nil
				}
				if grab, err = newLshGrab(s.x, dw, dh); err != nil {
					s.fail("no-screen", err)
					return
				}
				pw, ph = nw, nh
				if enc, err = s.newEncoder(dw, dh, pw, ph, start); err != nil {
					s.fail("no-encoder", err)
					return
				}
				prev, wantRate, key, first, checked = nil, 0, false, true, now
				s.mu.Lock()
				s.displayW, s.displayH, s.wantKey = dw, dh, false
				s.mu.Unlock()
				s.frame(wshToLayout, []byte{byte(dw >> 8), byte(dw), byte(dh >> 8), byte(dh), byte(pw >> 8), byte(pw), byte(ph >> 8), byte(ph)})
				s.status(map[string]any{
					"s": "live", "w": dw, "h": dh, "cw": pw, "ch": ph, "own": false, "audio": false,
					"input": s.xi != nil, "codec": "avc", "eco": true, "platform": wshPlatformName,
				})
			}
		}
		// This encoder takes neither a new bitrate nor the wish for a whole
		// picture while it runs: it is started anew, for a whole picture
		// when asked (a second apart at the least), and for a bitrate once
		// that is far from its own.
		age := now.Sub(enc.began)
		again := key && age > time.Second
		if wantRate > 0 && age > 2*time.Second && (wantRate*10 < enc.rate*6 || wantRate*10 > enc.rate*17) {
			again = true
		}
		if again {
			at := enc.rate
			if wantRate > 0 {
				at = wantRate
			}
			enc.close()
			var err error
			if enc, err = s.newEncoder(grab.w, grab.h, pw, ph, at); err != nil {
				s.fail("no-encoder", err)
				return
			}
			// And the two pictures that sharpen a still screen, again.
			wantRate, first, changedAt, settled = 0, true, now, 0
		}
		if key && (again || age <= time.Second) {
			s.mu.Lock()
			s.wantKey = false
			s.mu.Unlock()
		}
		if enc.dead() {
			s.fail("no-encoder", errors.New("ffmpeg ended: "+enc.words.last()))
			return
		}
		// The screen is not to blank while somebody watches it.
		if now.Sub(awake) > 30*time.Second {
			awake = now
			s.x.tell(x11Req(115, 0, 4))
		}
		if held && !first {
			continue
		}
		// A display nobody touches and nothing moves on is looked at a
		// third as often; a press from the page, or a change, and it is
		// every time again.
		ticks++
		if !first && ticks%3 != 0 && now.Sub(changedAt) > wshQuietAfter && now.Sub(touched) > wshQuietAfter {
			continue
		}
		if err := grab.copy(); err != nil {
			s.fail("no-screen", err)
			return
		}
		changed := prev == nil || !bytes.Equal(grab.seen, prev)
		if changed {
			changedAt, settled = now, 0
		} else if !first {
			// Still: twice more, a tenth and half of a second on, for the
			// encoder to sharpen what stays.
			since := now.Sub(changedAt)
			if settled >= 2 || (settled == 0 && since < 100*time.Millisecond) || (settled == 1 && since < 500*time.Millisecond) {
				continue
			}
			settled++
		}
		if err := enc.feed(grab.seen, time.Since(s.started)); err != nil {
			if s.ended() {
				return
			}
			s.fail("no-encoder", errors.New("ffmpeg took no picture: "+enc.words.last()))
			return
		}
		if changed {
			if prev == nil {
				prev = make([]byte, len(grab.seen))
			}
			copy(prev, grab.seen)
		}
	}
}

func (s *wshSession) ended() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// lshGrab copies the root window as it is: into memory the server shares
// with this program where it can, over the connection where it cannot.
type lshGrab struct {
	x      *x11Conn
	w, h   int
	shmOp  byte
	seg    uint32
	mem    []byte
	seen   []byte // the display as it was last copied: four bytes a pixel
	shared bool
}

func newLshGrab(x *x11Conn, w, h int) (*lshGrab, error) {
	if w <= 0 || h <= 0 || w > 16384 || h > 16384 {
		return nil, errors.New("a display of no size")
	}
	g := &lshGrab{x: x, w: w, h: h}
	if op, _, ok := x.extension("MIT-SHM"); ok {
		g.shmOp = op
		if err := g.share(); err == nil {
			return g, nil
		}
		g.unshare()
	}
	g.seen = make([]byte, w*h*4)
	if err := g.copy(); err != nil {
		return nil, err
	}
	return g, nil
}

// share makes the memory, has the server take it too, and copies once to
// know that it works.
func (g *lshGrab) share() error {
	id, err := unix.SysvShmGet(unix.IPC_PRIVATE, g.w*g.h*4, unix.IPC_CREAT|0o600)
	if err != nil {
		return err
	}
	// Gone with the last of the two that hold it, however this ends.
	defer unix.SysvShmCtl(id, unix.IPC_RMID, nil)
	if g.mem, err = unix.SysvShmAttach(id, 0, 0); err != nil {
		return err
	}
	g.seg = g.x.newID()
	b := x11Req(g.shmOp, 1, 16)
	x11le.PutUint32(b[4:], g.seg)
	x11le.PutUint32(b[8:], uint32(id))
	if err := g.x.tell(b); err != nil {
		return err
	}
	// The server has to hold this very memory before it is told to write:
	// one that counts its shared memory apart from this program's (a
	// container with the host's display) would take the number for a
	// memory of somebody else's.
	g.x.sync()
	var desc unix.SysvShmDesc
	if _, err := unix.SysvShmCtl(id, unix.IPC_STAT, &desc); err != nil {
		return err
	}
	if desc.Nattch != 2 {
		return errors.New("the display's server does not share this program's memory")
	}
	g.shared, g.seen = true, g.mem
	if err := g.copy(); err != nil {
		g.shared, g.seen = false, nil
		return err
	}
	return nil
}

func (g *lshGrab) unshare() {
	if g.seg != 0 {
		b := x11Req(g.shmOp, 2, 8)
		x11le.PutUint32(b[4:], g.seg)
		g.x.tell(b)
		g.seg = 0
	}
	if g.mem != nil {
		unix.SysvShmDetach(g.mem)
		g.mem = nil
	}
	g.shared = false
}

// copy takes the display as it is now into seen.
func (g *lshGrab) copy() error {
	if g.shared {
		b := x11Req(g.shmOp, 4, 32)
		x11le.PutUint32(b[4:], g.x.root)
		x11le.PutUint16(b[12:], uint16(g.w))
		x11le.PutUint16(b[14:], uint16(g.h))
		x11le.PutUint32(b[16:], 0xffffffff)
		b[20] = 2 // the pixels as they are, one after another
		x11le.PutUint32(b[24:], g.seg)
		_, err := g.x.ask(b)
		return err
	}
	b := x11Req(73, 2, 20)
	x11le.PutUint32(b[4:], g.x.root)
	x11le.PutUint16(b[12:], uint16(g.w))
	x11le.PutUint16(b[14:], uint16(g.h))
	x11le.PutUint32(b[16:], 0xffffffff)
	r, err := g.x.ask(b)
	if err != nil {
		return err
	}
	if len(r) < 32+len(g.seen) {
		return errors.New("the display gave a short picture")
	}
	copy(g.seen, r[32:])
	return nil
}

func (g *lshGrab) close() {
	g.unshare()
	g.seen = nil
}

// ── Encoder ──

// lshEncoder is one run of ffmpeg: whole displays in, four bytes a pixel,
// and an FLV stream out, which says where each picture ends and gives its
// units as the page takes them.
type lshEncoder struct {
	cmd   *exec.Cmd
	in    *os.File
	rate  int
	began time.Time
	words *tailBuffer
	over  chan struct{} // its output has been read to the end

	mu      sync.Mutex
	fed     []time.Duration // when each picture not yet out was taken
	closing bool
}

// lshEncoderArgs is ffmpeg's command line for a display of dw by dh shown
// pw by ph at a bitrate. Nothing is said about how the input is to be
// read: told not to look ahead (no probing, no buffer), ffmpeg keeps each
// picture until the next one comes.
func lshEncoderArgs(codec string, dw, dh, pw, ph, rate int) []string {
	matrix := "bt601"
	if pw >= 1280 {
		matrix = "bt709"
	}
	args := []string{
		"-hide_banner", "-loglevel", "error",
		"-f", "rawvideo", "-pixel_format", "bgr0", "-video_size", strconv.Itoa(dw) + "x" + strconv.Itoa(dh),
		"-framerate", strconv.Itoa(wshFPS), "-i", "pipe:0",
		"-an", "-vf", fmt.Sprintf("scale=%d:%d:flags=area:out_color_matrix=%s:out_range=tv,format=yuv420p", pw, ph, matrix),
		"-c:v", codec, "-b:v", strconv.Itoa(rate), "-maxrate", strconv.Itoa(rate), "-g", "1000000", "-bf", "0",
	}
	if codec == "libx264" {
		args = append(args,
			"-preset", "veryfast", "-tune", "zerolatency", "-bufsize", strconv.Itoa(max(rate/2, 100_000)),
			"-keyint_min", "1000000", "-sc_threshold", "0", "-threads", strconv.Itoa(min(4, runtime.NumCPU())))
	} else {
		args = append(args, "-allow_skip_frames", "0")
	}
	return append(args, "-f", "flv", "-flvflags", "no_duration_filesize", "-flush_packets", "1", "pipe:1")
}

func (s *wshSession) newEncoder(dw, dh, pw, ph, rate int) (*lshEncoder, error) {
	rate = max(wshRateLeast, rate)
	e := &lshEncoder{rate: rate, began: time.Now(), words: &tailBuffer{max: 2048}, over: make(chan struct{})}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	// A whole display is megabytes: the pipe holds as much as the system
	// lets it.
	unix.FcntlInt(w.Fd(), unix.F_SETPIPE_SZ, 1<<20)
	e.cmd = exec.Command(s.ffmpeg, lshEncoderArgs(s.codec, dw, dh, pw, ph, rate)...)
	e.cmd.Stdin = r
	e.cmd.Stderr = e.words
	out, err := e.cmd.StdoutPipe()
	if err != nil {
		r.Close()
		w.Close()
		return nil, err
	}
	if err := e.cmd.Start(); err != nil {
		r.Close()
		w.Close()
		return nil, err
	}
	r.Close()
	e.in = w
	go s.encoded(e, out)
	return e, nil
}

// encoded sends what an encoder writes, until it ends.
func (s *wshSession) encoded(e *lshEncoder, out io.Reader) {
	defer func() {
		// Whatever ended the reading, the encoder is to end too.
		e.in.Close()
		io.Copy(io.Discard, out)
		e.cmd.Wait()
		close(e.over)
	}()
	if wshFLVStart(out) != nil {
		return
	}
	for {
		v, err := wshFLVNext(out)
		if err != nil {
			return
		}
		if v.record != nil {
			if !bytes.Equal(v.record, s.lastConfig) {
				s.lastConfig = append([]byte(nil), v.record...)
				s.frame(wshToVideoConfig, []byte{wshCodecAVC}, v.record)
			}
			continue
		}
		p := wshRepack(v.units)
		if rec := wshAvcC(p.sps, p.pps); rec != nil && !bytes.Equal(rec, s.lastConfig) {
			s.lastConfig = rec
			s.frame(wshToVideoConfig, []byte{wshCodecAVC}, rec)
		}
		if len(p.units) == 0 {
			continue
		}
		at := time.Since(s.started)
		e.mu.Lock()
		if len(e.fed) > 0 {
			at, e.fed = e.fed[0], e.fed[1:]
		}
		e.mu.Unlock()
		stamp := uint32(at.Microseconds() * 9 / 100)
		flag := byte(0)
		if p.key || v.key {
			flag = 1
		}
		s.mu.Lock()
		s.pace.sentPicture(5+len(p.units), time.Now())
		s.mu.Unlock()
		s.frame(wshToVideoFrame, []byte{flag, byte(stamp >> 24), byte(stamp >> 16), byte(stamp >> 8), byte(stamp)}, p.units)
	}
}

// feed gives the encoder a display taken at a time.
func (e *lshEncoder) feed(pix []byte, at time.Duration) error {
	e.mu.Lock()
	e.fed = append(e.fed, at)
	e.mu.Unlock()
	e.in.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := e.in.Write(pix)
	return err
}

// dead is whether the encoder ended by itself.
func (e *lshEncoder) dead() bool {
	select {
	case <-e.over:
		return true
	default:
		return false
	}
}

// close ends the encoder: what it holds comes out first, for a moment.
func (e *lshEncoder) close() {
	e.in.Close()
	select {
	case <-e.over:
	case <-time.After(1500 * time.Millisecond):
		e.cmd.Process.Kill()
		<-e.over
	}
}

// ── Input ──

// lshKey is where a key the page names sits on a keyboard as Linux counts
// its keys, and for the keys whose number differs between servers, the
// meaning to find it by.
type lshKey struct {
	code uint8  // the kernel's number; the server's is 8 more
	sym  uint32 // 0: by place
}

// lshKeys is the Mac virtual key code the page sends -> the key. Command
// acts as Control, as copy and paste expect, and as it does on a phone and
// on Windows.
var lshKeys = map[int]lshKey{
	0x00: {30, 0}, 0x01: {31, 0}, 0x02: {32, 0}, 0x03: {33, 0}, 0x04: {35, 0}, 0x05: {34, 0}, 0x06: {44, 0}, 0x07: {45, 0},
	0x08: {46, 0}, 0x09: {47, 0}, 0x0a: {86, 0}, 0x0b: {48, 0}, 0x0c: {16, 0}, 0x0d: {17, 0}, 0x0e: {18, 0}, 0x0f: {19, 0},
	0x10: {21, 0}, 0x11: {20, 0}, 0x12: {2, 0}, 0x13: {3, 0}, 0x14: {4, 0}, 0x15: {5, 0}, 0x16: {7, 0}, 0x17: {6, 0},
	0x18: {13, 0}, 0x19: {10, 0}, 0x1a: {8, 0}, 0x1b: {12, 0}, 0x1c: {9, 0}, 0x1d: {11, 0}, 0x1e: {27, 0}, 0x1f: {24, 0},
	0x20: {22, 0}, 0x21: {26, 0}, 0x22: {23, 0}, 0x23: {25, 0}, 0x24: {28, 0}, 0x25: {38, 0}, 0x26: {36, 0}, 0x27: {40, 0},
	0x28: {37, 0}, 0x29: {39, 0}, 0x2a: {43, 0}, 0x2b: {51, 0}, 0x2c: {53, 0}, 0x2d: {49, 0}, 0x2e: {50, 0}, 0x2f: {52, 0},
	0x30: {15, 0}, 0x31: {57, 0}, 0x32: {41, 0}, 0x33: {14, 0}, 0x35: {1, 0},
	0x37: {29, 0}, 0x38: {42, 0}, 0x39: {58, 0}, 0x3a: {56, 0}, 0x3b: {29, 0}, 0x3c: {54, 0},
	0x36: {97, 0xffe4}, 0x3d: {100, 0xffea}, 0x3e: {97, 0xffe4},
	0x41: {83, 0}, 0x43: {55, 0}, 0x45: {78, 0}, 0x4e: {74, 0}, 0x51: {117, 0xffbd},
	0x52: {82, 0}, 0x53: {79, 0}, 0x54: {80, 0}, 0x55: {81, 0}, 0x56: {75, 0}, 0x57: {76, 0}, 0x58: {77, 0}, 0x59: {71, 0},
	0x5b: {72, 0}, 0x5c: {73, 0}, 0x4b: {98, 0xffaf}, 0x4c: {96, 0xff8d},
	0x7a: {59, 0}, 0x78: {60, 0}, 0x63: {61, 0}, 0x76: {62, 0}, 0x60: {63, 0}, 0x61: {64, 0}, 0x62: {65, 0}, 0x64: {66, 0},
	0x65: {67, 0}, 0x6d: {68, 0}, 0x67: {87, 0}, 0x6f: {88, 0},
	0x72: {110, 0xff63}, 0x73: {102, 0xff50}, 0x74: {104, 0xff55}, 0x75: {111, 0xffff}, 0x77: {107, 0xff57}, 0x79: {109, 0xff56},
	0x7b: {105, 0xff51}, 0x7c: {106, 0xff53}, 0x7d: {108, 0xff54}, 0x7e: {103, 0xff52},
}

// lshKeyCodes is the server's key code for each Mac one, given what each of
// the server's keys means first (syms: per meanings a key, from min on):
// by place, except the keys found by their meaning where the server has
// them elsewhere. It also returns the codes that mean nothing.
func lshKeyCodes(syms []uint32, per, minKey, maxKey int) (codes [0x80]byte, spare []byte) {
	at := func(code int) uint32 {
		i := (code - minKey) * per
		if code < minKey || code > maxKey || per <= 0 || i >= len(syms) {
			return 0
		}
		return syms[i]
	}
	bySym := map[uint32]int{}
	for code := maxKey; code >= minKey; code-- {
		if sym := at(code); sym != 0 {
			bySym[sym] = code
		}
	}
	for mac, k := range lshKeys {
		code := int(k.code) + 8
		if k.sym != 0 && at(code) != k.sym {
			if c, ok := bySym[k.sym]; ok {
				code = c
			}
		}
		if code >= minKey && code <= maxKey {
			codes[mac] = byte(code)
		}
	}
	for code := maxKey; code >= minKey && len(spare) < 8 && per > 0; code-- {
		empty := true
		for i := 0; i < per; i++ {
			if j := (code-minKey)*per + i; j >= len(syms) || syms[j] != 0 {
				empty = false
			}
		}
		if empty {
			spare = append(spare, byte(code))
		}
	}
	return codes, spare
}

// keyboard reads what the server's keys mean, once.
func (s *wshSession) keyboard() {
	s.keysOnce.Do(func() {
		x := s.xi
		b := x11Req(101, 0, 8)
		b[4], b[5] = byte(x.minKey), byte(x.maxKey-x.minKey+1)
		var syms []uint32
		per := 0
		if r, err := x.ask(b); err == nil && len(r) >= 32 {
			per = int(r[1])
			for i := 32; i+4 <= len(r); i += 4 {
				syms = append(syms, x11le.Uint32(r[i:]))
			}
		}
		s.perKey = per
		s.keys, s.spare = lshKeyCodes(syms, per, x.minKey, x.maxKey)
	})
}

// fake is one event as if the user had made it: 2 and 3 a key down and up,
// 4 and 5 a button, 6 the pointer at a point of the display.
func (s *wshSession) fake(kind, detail byte, x, y int) {
	b := x11Req(s.xtest, 2, 36)
	b[4], b[5] = kind, detail
	x11le.PutUint16(b[24:], uint16(int16(x)))
	x11le.PutUint16(b[26:], uint16(int16(y)))
	s.xi.tell(b)
}

func (s *wshSession) move(x, y int) {
	s.mu.Lock()
	dw, dh := s.displayW, s.displayH
	s.mu.Unlock()
	if dw < 1 || dh < 1 {
		return
	}
	s.fake(6, 0, max(0, min(dw-1, x)), max(0, min(dh-1, y)))
}

// pointer: the page's buttons are 1 left, 2 middle, 4 right; the server's
// are 1 left, 2 middle, 3 right.
func (s *wshSession) pointer(buttons, x, y int) {
	if s.xi == nil {
		return
	}
	s.move(x, y)
	for _, b := range [3]struct {
		bit    int
		button byte
	}{{1, 1}, {2, 2}, {4, 3}} {
		was, is := s.buttons&b.bit != 0, buttons&b.bit != 0
		if is && !was {
			s.fake(4, b.button, 0, 0)
		} else if was && !is {
			s.fake(5, b.button, 0, 0)
		}
	}
	s.buttons = buttons
}

// lshNotches is how many whole notches of the wheel a move of the content
// makes, with what is left over of it: a hundred of the page's pixels a
// notch, as on Windows.
func lshNotches(left, moved int) (notches, rest int) {
	left += moved
	notches = left / 100
	return notches, left - notches*100
}

// scroll: the page counts how far the content moves, in its pixels; the
// wheel here is buttons, 4 up and 5 down, 6 left and 7 right, a press a
// notch.
func (s *wshSession) scroll(dx, dy, x, y int) {
	if s.xi == nil {
		return
	}
	s.move(x, y)
	var n int
	n, s.scrollY = lshNotches(s.scrollY, dy)
	s.wheel(n, 5, 4)
	n, s.scrollX = lshNotches(s.scrollX, dx)
	s.wheel(n, 7, 6)
}

func (s *wshSession) wheel(n int, forth, back byte) {
	button := forth
	if n < 0 {
		n, button = -n, back
	}
	for i := 0; i < min(n, 30); i++ {
		s.fake(4, button, 0, 0)
		s.fake(5, button, 0, 0)
	}
}

func (s *wshSession) key(down bool, mac int) {
	if s.xi == nil || mac < 0 || mac >= len(s.keys) {
		return
	}
	s.keyboard()
	code := s.keys[mac]
	if code == 0 || (!down && !s.held[mac]) {
		return
	}
	s.held[mac] = down
	if down {
		s.fake(2, code, 0, 0)
	} else {
		s.fake(3, code, 0, 0)
	}
}

// lshKeysym is what a key has to mean to type a character, 0 for one that
// is not typed.
func lshKeysym(r rune) uint32 {
	switch {
	case r == '\n' || r == '\r':
		return 0xff0d
	case r == '\t':
		return 0xff09
	case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
		return 0
	case r < 0x100:
		return uint32(r)
	}
	return 0x01000000 | uint32(r)
}

// typeText types what no key stands for: the server has a few keys that
// mean nothing, and they are given the text's characters, a handful at a
// time, pressed, and given back. It stops where the session ends or turns
// to watching.
func (s *wshSession) typeText(text string) {
	if s.xi == nil {
		return
	}
	s.keyboard()
	if len(s.spare) == 0 || s.perKey < 1 {
		return
	}
	means := func(code byte, sym uint32) {
		b := x11Req(100, 1, 8+4*s.perKey)
		b[4], b[5] = code, byte(s.perKey)
		for i := 0; i < min(2, s.perKey); i++ {
			x11le.PutUint32(b[8+4*i:], sym)
		}
		s.xi.tell(b)
	}
	defer func() {
		for _, code := range s.spare {
			means(code, 0)
		}
		s.xi.sync()
	}()
	var syms []uint32
	for _, r := range text {
		if sym := lshKeysym(r); sym != 0 {
			syms = append(syms, sym)
		}
	}
	for len(syms) > 0 {
		if !s.mayAct() {
			return
		}
		// As many characters as the spare keys can mean at once.
		codes := map[uint32]byte{}
		n := 0
		for n < len(syms) {
			if _, ok := codes[syms[n]]; !ok {
				if len(codes) == len(s.spare) {
					break
				}
				codes[syms[n]] = s.spare[len(codes)]
			}
			n++
		}
		for sym, code := range codes {
			means(code, sym)
		}
		// Programs learn what the keys mean now a moment after the
		// server does.
		s.xi.sync()
		time.Sleep(40 * time.Millisecond)
		for _, sym := range syms[:n] {
			s.fake(2, codes[sym], 0, 0)
			s.fake(3, codes[sym], 0, 0)
		}
		s.xi.sync()
		time.Sleep(30 * time.Millisecond)
		syms = syms[n:]
	}
}

// release lets go of whatever is held: buttons and keys.
func (s *wshSession) release() {
	if s.xi == nil {
		return
	}
	for _, b := range [3]struct {
		bit    int
		button byte
	}{{1, 1}, {2, 2}, {4, 3}} {
		if s.buttons&b.bit != 0 {
			s.fake(5, b.button, 0, 0)
		}
	}
	s.buttons = 0
	for mac := range s.held {
		if s.held[mac] {
			s.key(false, mac)
		}
	}
	s.xi.sync()
}
