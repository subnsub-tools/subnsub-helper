//go:build (windows && (amd64 || arm64)) || (linux && !android)

package main

// One viewer of this computer's own screen (screenhost.go): the session a
// host keeps with the page, the same on Windows (screenhost_windows.go) and
// on Linux (screenhost_linux.go). The system at hand gives the picture
// (pipeline), the pointer, wheel and keys (pointer, scroll, key, typeText,
// release) and the clipboard (clipPut, clipWatch).

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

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

	wshPlatform // what the system at hand needs beside

	// The reader's alone.
	buttons int
	held    [0x80]bool
}

func (s *wshSession) run() {
	// The end, in this order and all on this goroutine, the only one that
	// holds buttons and keys: no more input, what is held let go, and the
	// picture's thread done with the encoder before the program ends.
	typed := make(chan struct{})
	defer func() {
		s.close()
		// The typist first: it may have keys of its own to give back.
		select {
		case <-typed:
		case <-time.After(2 * time.Second):
		}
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
	go func() { s.typist(); close(typed) }()
	go s.clipWatch()
	name, _ := os.Hostname()
	s.status(map[string]any{
		"s": "hello", "v": 3, "name": name, "user": "", "codecs": []string{"avc"},
		"signin": false, "own": false, "eco": true, "rtc": false, "platform": wshPlatformName,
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

// fail tells the page why there is no picture and ends the session.
func (s *wshSession) fail(why string, err error) {
	fmt.Fprintf(os.Stderr, "screen host: %s: %v\n", why, err)
	s.status(map[string]any{"s": "end", "why": why})
	go s.close()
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
