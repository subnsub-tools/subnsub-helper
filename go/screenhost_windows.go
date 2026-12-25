//go:build windows && (amd64 || arm64)

package main

// A Windows computer's screen, served to the page's screen-eco viewer by
// the helper itself: `subnsub-helper screen-host <socket>`, started in the
// desktop of the user who is signed in (screen_windows.go), never typed.
//
// Picture: the primary display, copied by GDI at wshFPS while it changes,
// scaled to what the page's window shows, and encoded by the system's own
// H.264 encoder (screenhost_mf_windows.go). A still screen sends nothing,
// after two more pictures that let the encoder sharpen what is there.
// Pointer, wheel and keys are injected with SendInput.
//
// What it cannot do, being an ordinary program of that user: show the
// sign-in screen or the secure desktop (a UAC prompt, Ctrl+Alt+Del), or
// work a window that runs as administrator.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wshUser32 = windows.NewLazySystemDLL("user32.dll")
	wshGdi32  = windows.NewLazySystemDLL("gdi32.dll")

	wshGetDC                = wshUser32.NewProc("GetDC")
	wshReleaseDC            = wshUser32.NewProc("ReleaseDC")
	wshGetSystemMetrics     = wshUser32.NewProc("GetSystemMetrics")
	wshSetDpiAwarenessCtx   = wshUser32.NewProc("SetProcessDpiAwarenessContext")
	wshSetProcessDPIAware   = wshUser32.NewProc("SetProcessDPIAware")
	wshGetCursorInfo        = wshUser32.NewProc("GetCursorInfo")
	wshLoadCursorW          = wshUser32.NewProc("LoadCursorW")
	wshSendInput            = wshUser32.NewProc("SendInput")
	wshMapVirtualKeyW       = wshUser32.NewProc("MapVirtualKeyW")
	wshCreateCompatibleDC   = wshGdi32.NewProc("CreateCompatibleDC")
	wshCreateDIBSection     = wshGdi32.NewProc("CreateDIBSection")
	wshSelectObject         = wshGdi32.NewProc("SelectObject")
	wshBitBlt               = wshGdi32.NewProc("BitBlt")
	wshStretchBlt           = wshGdi32.NewProc("StretchBlt")
	wshSetStretchBltMode    = wshGdi32.NewProc("SetStretchBltMode")
	wshSetBrushOrgEx        = wshGdi32.NewProc("SetBrushOrgEx")
	wshDeleteObject         = wshGdi32.NewProc("DeleteObject")
	wshDeleteDC             = wshGdi32.NewProc("DeleteDC")
	wshFreeConsole          = windows.NewLazySystemDLL("kernel32.dll").NewProc("FreeConsole")
	wshGdiFlush             = wshGdi32.NewProc("GdiFlush")
	wshSetThreadExecutionSt = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetThreadExecutionState")
	wshErrNoDesktop         = errors.New("this program has no desktop to copy")
	wshCursorShapes         map[uintptr]byte
	wshCursorShapesOnce     sync.Once
	wshInputSize            = unsafe.Sizeof(wshMouseInput{})
)

// runScreenHost is `subnsub-helper screen-host <socket>`: one viewer, the
// helper's session at the other end of the socket, then gone.
func runScreenHost(args []string) int {
	if len(args) < 1 {
		return 2
	}
	// Started by a task, it has a console of its own that nobody is to see.
	wshFreeConsole.Call()
	conn, err := net.DialTimeout("unix", args[0], 5*time.Second)
	if err != nil {
		return 1
	}
	// The display's own pixels, whatever its scale.
	if wshSetDpiAwarenessCtx.Find() == nil {
		wshSetDpiAwarenessCtx.Call(^uintptr(3)) // per monitor, version 2
	} else {
		wshSetProcessDPIAware.Call()
	}
	s := &wshSession{conn: conn, done: make(chan struct{}), texts: make(chan string, 8), kbps: wshKbpsDefault, started: time.Now()}
	s.run()
	return 0
}

type wshSession struct {
	conn    net.Conn
	started time.Time

	wmu sync.Mutex // one frame at a time on the wire

	mu       sync.Mutex
	closed   bool
	done     chan struct{}
	opened   bool
	observe  bool
	kbps     int
	windowW  int
	windowH  int
	scale    float64
	pace     *wshPace
	restart  bool // the page's window changed: a new picture size
	wantKey  bool // a key frame is asked for
	newRate  int  // a bitrate for the encoder to take
	running  bool // the pipeline's thread is up
	stopped  chan struct{}
	displayW int
	displayH int

	texts chan string // pasted text, for the typist

	touched time.Time // the page's last press, under mu

	clipMu   sync.Mutex // the clipboard's watch and the page's own puts
	clipSeen uint32     // the clipboard's sequence number last looked at

	// The reader's alone.
	buttons int
	held    [0x80]bool
}

func (s *wshSession) run() {
	// The end, in this order and all on this goroutine, the only one that
	// holds buttons and keys: no more input, what is held let go, and the
	// picture's thread done with the encoder before the program ends.
	defer func() {
		s.close()
		s.release()
		s.mu.Lock()
		stopped := s.stopped
		s.mu.Unlock()
		if stopped != nil {
			select {
			case <-stopped:
			case <-time.After(2 * time.Second):
			}
		}
	}()
	go s.typist()
	go s.clipWatch()
	name, _ := os.Hostname()
	s.status(map[string]any{
		"s": "hello", "v": 3, "name": name, "user": "", "codecs": []string{"avc"},
		"signin": false, "own": false, "eco": true, "rtc": false, "platform": "windows",
	})
	head := make([]byte, 4)
	for {
		if _, err := io.ReadFull(s.conn, head); err != nil {
			return
		}
		n := int(head[1])<<16 | int(head[2])<<8 | int(head[3])
		if n > wshControlLimit {
			return
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(s.conn, body); err != nil {
			return
		}
		s.handle(int(head[0]), body)
	}
}

// close ends the session, from any goroutine: the connection closed wakes
// the reader, which does the rest (run).
func (s *wshSession) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.done)
	s.mu.Unlock()
	s.conn.Close()
}

func (s *wshSession) frame(kind byte, parts ...[]byte) {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	if n > 0xffffff {
		return
	}
	b := make([]byte, 4, 4+n)
	b[0], b[1], b[2], b[3] = kind, byte(n>>16), byte(n>>8), byte(n)
	for _, p := range parts {
		b = append(b, p...)
	}
	s.wmu.Lock()
	s.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := s.conn.Write(b)
	s.wmu.Unlock()
	if err != nil {
		go s.close()
	}
}

func (s *wshSession) status(v map[string]any) {
	if b, err := json.Marshal(v); err == nil {
		s.frame(wshToStatus, b)
	}
}

func (s *wshSession) handle(kind int, body []byte) {
	switch kind {
	case wshFromControl:
		var o struct {
			T       string  `json:"t"`
			Kbps    int     `json:"kbps"`
			W       int     `json:"w"`
			H       int     `json:"h"`
			Scale   float64 `json:"scale"`
			Text    string  `json:"text"`
			Observe bool    `json:"observe"`
			C       any     `json:"c"`
		}
		if json.Unmarshal(body, &o) != nil {
			return
		}
		s.control(o.T, o.Kbps, o.W, o.H, o.Scale, o.Text, o.Observe, o.C)
	case wshFromPointer:
		if len(body) == 5 && s.mayAct() {
			s.touch()
			s.pointer(int(body[0]&7), int(body[1])<<8|int(body[2]), int(body[3])<<8|int(body[4]))
		}
	case wshFromKey:
		if len(body) == 3 && s.mayAct() {
			s.touch()
			s.key(body[0] != 0, int(body[1])<<8|int(body[2]))
		}
	case wshFromScroll:
		if len(body) == 8 && s.mayAct() {
			s.touch()
			dx := int(int16(uint16(body[0])<<8 | uint16(body[1])))
			dy := int(int16(uint16(body[2])<<8 | uint16(body[3])))
			s.scroll(dx, dy, int(body[4])<<8|int(body[5]), int(body[6])<<8|int(body[7]))
		}
	case wshFromAck:
		if len(body) == 8 {
			seq := uint32(body[0])<<24 | uint32(body[1])<<16 | uint32(body[2])<<8 | uint32(body[3])
			s.mu.Lock()
			if s.pace != nil {
				if rate, _ := s.pace.ack(seq, time.Now()); rate > 0 {
					s.newRate = rate
				}
			}
			s.mu.Unlock()
		}
	}
}

// touch notes a press from the page: the display is looked at every time
// again (pipeline).
func (s *wshSession) touch() {
	s.mu.Lock()
	s.touched = time.Now()
	s.mu.Unlock()
}

func (s *wshSession) mayAct() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opened && !s.observe && !s.closed
}

func (s *wshSession) control(t string, kbps, w, h int, scale float64, text string, observe bool, c any) {
	switch t {
	case "open":
		s.mu.Lock()
		if s.opened || s.closed {
			s.mu.Unlock()
			return
		}
		s.opened = true
		s.kbps = wshKbps(kbps)
		s.pace = newWshPace(s.kbps)
		s.window(w, h, scale)
		s.running = true
		s.stopped = make(chan struct{})
		s.mu.Unlock()
		go s.pipeline()
	case "size":
		s.mu.Lock()
		if s.opened {
			s.window(w, h, scale)
			s.restart = true
		}
		s.mu.Unlock()
	case "kbps":
		s.mu.Lock()
		if s.opened {
			s.kbps = wshKbps(kbps)
			if rate := s.pace.setCeiling(s.kbps); rate > 0 {
				s.newRate = rate
			}
		}
		s.mu.Unlock()
	case "key":
		s.mu.Lock()
		s.wantKey = true
		s.mu.Unlock()
	case "text":
		// Typed apart from the reader, which goes on reading: a long text
		// stops when the page closes or turns to watching only.
		if s.mayAct() && text != "" {
			select {
			case s.texts <- text:
			default:
			}
		}
	case "clip":
		if s.mayAct() {
			s.clipPut(text)
		}
	case "mode":
		s.mu.Lock()
		s.observe = observe
		s.mu.Unlock()
		if observe {
			s.release()
		}
	case "ping":
		s.status(map[string]any{"s": "pong", "c": c, "wall": time.Now().UnixMilli(), "mono": time.Since(s.started).Microseconds()})
	}
}

// window takes the page's window; s.mu held.
func (s *wshSession) window(w, h int, scale float64) {
	if w >= 160 && h >= 120 && w <= 16384 && h <= 16384 {
		s.windowW, s.windowH = w, h
		s.scale = max(1, min(3, scale))
	} else {
		s.windowW, s.windowH = 0, 0
	}
}

// ── Picture ──

// pipeline copies, encodes and sends until the session ends. One thread
// for all of it: the encoder is a COM object and the copies are GDI's.
func (s *wshSession) pipeline() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer func() {
		s.mu.Lock()
		stopped := s.stopped
		s.mu.Unlock()
		close(stopped)
	}()
	if err := wshMediaStart(); err != nil {
		s.fail("no-encoder", err)
		return
	}
	defer wshMediaStop()
	// The display is not to sleep while somebody watches it.
	wshSetThreadExecutionSt.Call(0x80000000 | 0x00000002) // continuous, display required
	defer wshSetThreadExecutionSt.Call(0x80000000)

	var (
		grab       *wshGrab
		enc        *wshEncoder
		prev, nv12 []byte
		pw, ph     int
		lastConfig []byte
		lastShape  byte
		checked    time.Time
		changedAt  time.Time
		settled    = 2
		ticks      int
	)
	defer func() {
		if grab != nil {
			grab.close()
		}
		if enc != nil {
			enc.close()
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

		if shape := wshCursorShape(); shape != 0 && shape != lastShape {
			lastShape = shape
			s.frame(wshToCursor, []byte{shape})
		}
		// The display itself may change size under the session.
		if grab != nil && now.Sub(checked) > time.Second {
			checked = now
			if dw, dh := wshDisplaySize(); dw != grab.dw || dh != grab.dh {
				restart = true
			}
		}
		if grab == nil || restart {
			dw, dh := wshDisplaySize()
			nw, nh := wshPictureSize(dw, dh, ww, wh, scale)
			if grab == nil || dw != grab.dw || dh != grab.dh || nw != pw || nh != ph {
				if grab != nil {
					grab.close()
					grab = nil
				}
				if enc != nil {
					enc.close()
					enc = nil
				}
				var err error
				if grab, err = newWshGrab(dw, dh, nw, nh); err != nil {
					s.fail("no-screen", err)
					return
				}
				if enc, err = newWshEncoder(nw, nh, start, wshFPS); err != nil {
					s.fail("no-encoder", err)
					return
				}
				pw, ph = nw, nh
				prev, nv12, lastConfig = nil, make([]byte, pw*ph*3/2), nil
				key, checked = true, now
				s.mu.Lock()
				s.displayW, s.displayH = dw, dh
				s.mu.Unlock()
				s.frame(wshToLayout, []byte{byte(dw >> 8), byte(dw), byte(dh >> 8), byte(dh), byte(pw >> 8), byte(pw), byte(ph >> 8), byte(ph)})
				s.status(map[string]any{
					"s": "live", "w": dw, "h": dh, "cw": pw, "ch": ph, "own": false, "audio": false,
					"input": true, "codec": "avc", "eco": true, "platform": "windows",
				})
			}
		}
		if rate > 0 {
			enc.setBitrate(rate)
		}
		if held {
			continue
		}
		// A display nobody touches and nothing moves on is looked at a
		// third as often; a press from the page, or a change, and it is
		// every time again.
		ticks++
		if !key && ticks%3 != 0 && now.Sub(changedAt) > wshQuietAfter && now.Sub(touched) > wshQuietAfter {
			continue
		}
		if err := grab.copy(); err != nil {
			// The desktop is another's for now (a UAC prompt, the lock
			// screen): the last picture stays until it is back.
			continue
		}
		changed := prev == nil || !bytes.Equal(grab.seen, prev)
		if changed {
			changedAt, settled = now, 0
			grab.picture()
		} else if !key {
			// Still: twice more, a tenth and half of a second on, for the
			// encoder to sharpen what stays.
			since := now.Sub(changedAt)
			if settled >= 2 || (settled == 0 && since < 100*time.Millisecond) || (settled == 1 && since < 500*time.Millisecond) {
				continue
			}
			settled++
		}
		wshConvert(grab.pix, pw, ph, nv12)
		out, err := enc.encode(nv12, time.Since(s.started), key)
		if err != nil {
			s.fail("no-encoder", err)
			return
		}
		if key {
			s.mu.Lock()
			s.wantKey = false
			s.mu.Unlock()
		}
		if changed {
			if prev == nil {
				prev = make([]byte, len(grab.seen))
			}
			copy(prev, grab.seen)
		}
		for _, o := range out {
			p := wshPack(o.data)
			if rec := wshAvcC(p.sps, p.pps); rec != nil && !bytes.Equal(rec, lastConfig) {
				lastConfig = rec
				s.frame(wshToVideoConfig, []byte{wshCodecAVC}, rec)
			}
			if len(p.units) == 0 {
				continue
			}
			stamp := uint32(o.at.Microseconds() * 9 / 100)
			flag := byte(0)
			if p.key {
				flag = 1
			}
			s.mu.Lock()
			s.pace.sentPicture(5+len(p.units), time.Now())
			s.mu.Unlock()
			s.frame(wshToVideoFrame, []byte{flag, byte(stamp >> 24), byte(stamp >> 16), byte(stamp >> 8), byte(stamp)}, p.units)
		}
	}
}

// fail tells the page why there is no picture and ends the session.
func (s *wshSession) fail(why string, err error) {
	fmt.Fprintf(os.Stderr, "screen host: %s: %v\n", why, err)
	s.status(map[string]any{"s": "end", "why": why})
	go s.close()
}

// wshConvert is wshToNV12 over the processors there are.
func wshConvert(bgra []byte, w, h int, nv12 []byte) {
	parts := min(runtime.NumCPU(), 8, max(1, h/64))
	if parts <= 1 {
		wshToNV12(bgra, w, h, 0, h, nv12)
		return
	}
	var wg sync.WaitGroup
	step := (h/parts + 1) &^ 1
	for y := 0; y < h; y += step {
		wg.Add(1)
		go func(y0 int) {
			defer wg.Done()
			wshToNV12(bgra, w, h, y0, min(h, y0+step), nv12)
		}(y)
	}
	wg.Wait()
}

func wshDisplaySize() (int, int) {
	w, _, _ := wshGetSystemMetrics.Call(0)
	h, _, _ := wshGetSystemMetrics.Call(1)
	return int(w), int(h)
}

// wshGrab copies the primary display as it is, and makes the picture of
// it: the copy itself where the two are one size, a smaller one made from
// the copy where they are not. The copy is the cheap half and says
// whether anything changed; the smaller picture, each pixel of it a mean
// of several, is the dear half and is made only then.
type wshGrab struct {
	dw, dh, pw, ph int
	screen         uintptr
	full, small    wshSurface
	seen           []byte // the display as it was last copied: dw by dh
	pix            []byte // the picture: pw by ph
}

// wshSurface is a picture in memory that GDI draws on: top down, four
// bytes a pixel (blue, green, red, nothing).
type wshSurface struct {
	dc, bitmap, old uintptr
	bits            []byte
}

type wshBitmapInfoHeader struct {
	size          uint32
	width, height int32
	planes, bits  uint16
	compression   uint32
	sizeImage     uint32
	xPels, yPels  int32
	used, needed  uint32
}

func newWshSurface(like uintptr, w, h int) (wshSurface, bool) {
	var f wshSurface
	f.dc, _, _ = wshCreateCompatibleDC.Call(like)
	if f.dc == 0 {
		return f, false
	}
	info := wshBitmapInfoHeader{size: 40, width: int32(w), height: -int32(h), planes: 1, bits: 32}
	var bits unsafe.Pointer
	f.bitmap, _, _ = wshCreateDIBSection.Call(f.dc, uintptr(unsafe.Pointer(&info)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if f.bitmap == 0 || bits == nil {
		f.close()
		return f, false
	}
	f.bits = unsafe.Slice((*byte)(bits), w*h*4)
	f.old, _, _ = wshSelectObject.Call(f.dc, f.bitmap)
	return f, true
}

func (f *wshSurface) close() {
	if f.dc != 0 {
		if f.old != 0 {
			wshSelectObject.Call(f.dc, f.old)
		}
		wshDeleteDC.Call(f.dc)
	}
	if f.bitmap != 0 {
		wshDeleteObject.Call(f.bitmap)
	}
	*f = wshSurface{}
}

func newWshGrab(dw, dh, pw, ph int) (*wshGrab, error) {
	if dw <= 0 || dh <= 0 {
		return nil, wshErrNoDesktop
	}
	g := &wshGrab{dw: dw, dh: dh, pw: pw, ph: ph}
	g.screen, _, _ = wshGetDC.Call(0)
	if g.screen == 0 {
		return nil, wshErrNoDesktop
	}
	var ok bool
	if g.full, ok = newWshSurface(g.screen, dw, dh); !ok {
		g.close()
		return nil, errors.New("no memory picture")
	}
	g.seen = g.full.bits
	g.pix = g.full.bits
	if pw != dw || ph != dh {
		if g.small, ok = newWshSurface(g.screen, pw, ph); !ok {
			g.close()
			return nil, errors.New("no memory picture")
		}
		wshSetStretchBltMode.Call(g.small.dc, 4) // halftone: every pixel counts
		wshSetBrushOrgEx.Call(g.small.dc, 0, 0, 0)
		g.pix = g.small.bits
	}
	return g, nil
}

// copy takes the display as it is now into seen.
func (g *wshGrab) copy() error {
	const srcCopy, captureBlt = 0x00cc0020, 0x40000000
	if ok, _, _ := wshBitBlt.Call(g.full.dc, 0, 0, uintptr(g.dw), uintptr(g.dh), g.screen, 0, 0, srcCopy|captureBlt); ok == 0 {
		return wshErrNoDesktop
	}
	wshGdiFlush.Call()
	return nil
}

// picture makes pix of what copy took.
func (g *wshGrab) picture() {
	if g.small.dc == 0 {
		return
	}
	wshStretchBlt.Call(g.small.dc, 0, 0, uintptr(g.pw), uintptr(g.ph), g.full.dc, 0, 0, uintptr(g.dw), uintptr(g.dh), 0x00cc0020)
	wshGdiFlush.Call()
}

func (g *wshGrab) close() {
	g.full.close()
	g.small.close()
	if g.screen != 0 {
		wshReleaseDC.Call(0, g.screen)
		g.screen = 0
	}
	g.seen, g.pix = nil, nil
}

// wshCursorShape is the pointer's shape as one of the page's own
// (ScreenWire.CursorKind), 0 while it is hidden or cannot be read.
func wshCursorShape() byte {
	wshCursorShapesOnce.Do(func() {
		wshCursorShapes = map[uintptr]byte{}
		for id, kind := range map[uintptr]byte{
			32512: 1, 32513: 2, 32515: 7, 32644: 9, 32645: 12, 32648: 8, 32649: 4,
		} {
			if h, _, _ := wshLoadCursorW.Call(0, id); h != 0 {
				wshCursorShapes[h] = kind
			}
		}
	})
	var info struct {
		size, flags uint32
		cursor      uintptr
		x, y        int32
	}
	info.size = uint32(unsafe.Sizeof(info))
	if ok, _, _ := wshGetCursorInfo.Call(uintptr(unsafe.Pointer(&info))); ok == 0 || info.flags&1 == 0 {
		return 0
	}
	if kind, ok := wshCursorShapes[info.cursor]; ok {
		return kind
	}
	return 1
}

// ── Input ──

type wshMouseInput struct {
	kind   uint32
	_      uint32
	dx, dy int32
	data   uint32
	flags  uint32
	time   uint32
	_      uint32
	extra  uintptr
}

type wshKeyInput struct {
	kind  uint32
	_     uint32
	vk    uint16
	scan  uint16
	flags uint32
	time  uint32
	_     uint32
	extra uintptr
	_     [8]byte
}

func wshMouse(flags uint32, dx, dy int32, data uint32) {
	in := wshMouseInput{kind: 0, dx: dx, dy: dy, data: data, flags: flags}
	wshSendInput.Call(1, uintptr(unsafe.Pointer(&in)), wshInputSize)
}

func wshKeyboard(vk, scan uint16, flags uint32) {
	in := wshKeyInput{kind: 1, vk: vk, scan: scan, flags: flags}
	wshSendInput.Call(1, uintptr(unsafe.Pointer(&in)), wshInputSize)
}

// move puts the pointer at a point of the display, which absolute moves
// count in 65536ths of.
func (s *wshSession) move(x, y int) {
	s.mu.Lock()
	dw, dh := s.displayW, s.displayH
	s.mu.Unlock()
	if dw < 2 || dh < 2 {
		return
	}
	x, y = max(0, min(dw-1, x)), max(0, min(dh-1, y))
	wshMouse(0x8001, int32(x*65535/(dw-1)), int32(y*65535/(dh-1)), 0)
}

// pointer: the page's buttons are 1 left, 2 middle, 4 right.
func (s *wshSession) pointer(buttons, x, y int) {
	s.move(x, y)
	for _, b := range [3]struct {
		bit      int
		down, up uint32
	}{{1, 0x0002, 0x0004}, {2, 0x0020, 0x0040}, {4, 0x0008, 0x0010}} {
		was, is := s.buttons&b.bit != 0, buttons&b.bit != 0
		if is && !was {
			wshMouse(b.down, 0, 0, 0)
		} else if was && !is {
			wshMouse(b.up, 0, 0, 0)
		}
	}
	s.buttons = buttons
}

// scroll: the page counts how far the content moves, in its pixels; the
// wheel here counts 120 a notch, the other way up and down.
func (s *wshSession) scroll(dx, dy, x, y int) {
	s.move(x, y)
	if dy != 0 {
		wshMouse(0x0800, 0, 0, uint32(int32(-dy*120/100)))
	}
	if dx != 0 {
		wshMouse(0x1000, 0, 0, uint32(int32(dx*120/100)))
	}
}

func (s *wshSession) key(down bool, mac int) {
	if mac < 0 || mac >= len(wshKeys) {
		return
	}
	k := wshKeys[mac]
	if k.vk == 0 || (!down && !s.held[mac]) {
		return
	}
	s.held[mac] = down
	scan, _, _ := wshMapVirtualKeyW.Call(uintptr(k.vk), 0)
	flags := uint32(0)
	if k.ext {
		flags |= 1
	}
	if !down {
		flags |= 2
	}
	wshKeyboard(k.vk, uint16(scan), flags)
}

// typist types the texts the page pastes, one after another, until the
// session ends.
func (s *wshSession) typist() {
	for {
		select {
		case <-s.done:
			return
		case text := <-s.texts:
			s.typeText(text)
		}
	}
}

// typeText types what no key stands for, a UTF-16 unit at a time; a new
// line is Enter. It stops where the session ends or turns to watching.
func (s *wshSession) typeText(text string) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	for i, u := range utf16.Encode([]rune(text)) {
		if i%32 == 0 && !s.mayAct() {
			return
		}
		if u == '\n' || u == '\r' {
			wshKeyboard(0x0d, 0x1c, 0)
			wshKeyboard(0x0d, 0x1c, 2)
			continue
		}
		wshKeyboard(0, u, 4)
		wshKeyboard(0, u, 4|2)
	}
}

// release lets go of whatever is held: buttons and keys.
func (s *wshSession) release() {
	for _, b := range [3]struct {
		bit int
		up  uint32
	}{{1, 0x0004}, {2, 0x0040}, {4, 0x0010}} {
		if s.buttons&b.bit != 0 {
			wshMouse(b.up, 0, 0, 0)
		}
	}
	s.buttons = 0
	for mac := range s.held {
		if s.held[mac] {
			s.key(false, mac)
		}
	}
}
