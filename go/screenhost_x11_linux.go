//go:build linux && !android

package main

// The X protocol, as much of it as this computer's own screen host needs
// (screenhost_linux.go): the connection and its authority, requests with and
// without an answer, events. Written out here because the helper is one
// static program: no library of the system's is linked.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

var x11le = binary.LittleEndian

// x11Conn is one connection to the display's server.
type x11Conn struct {
	c       net.Conn
	display x11Display

	wmu sync.Mutex // one request at a time on the wire
	seq uint16     // the last request's number

	mu    sync.Mutex
	waits map[uint16]chan x11Answer
	dead  chan struct{}

	events chan []byte // nil: events are dropped
	queued [][]byte    // events on their way to it, under mu
	more   chan struct{}

	root            uint32
	width, height   int
	depth, bpp      int
	lsb             bool
	minKey, maxKey  int
	idBase, idMask  uint32
	ids             uint32
	vendor          string
	requestMost     int // bytes
	visual          uint32
	scanlinePadBits int
}

type x11Answer struct {
	b   []byte
	err error
}

// x11Display is where a display's server listens, and the number it goes
// by.
type x11Display struct {
	number int
	path   string // the socket; "@…" for an abstract one
}

// x11ParseDisplay reads a DISPLAY of this computer's: ":0", ":1.0",
// "unix:0". Another computer's is none of the helper's.
func x11ParseDisplay(s string) (x11Display, bool) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return x11Display{}, false
	}
	host, rest := s[:i], s[i+1:]
	if host != "" && host != "unix" {
		return x11Display{}, false
	}
	if j := strings.IndexByte(rest, '.'); j >= 0 {
		rest = rest[:j]
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 || n > 65535 {
		return x11Display{}, false
	}
	return x11Display{number: n, path: "/tmp/.X11-unix/X" + strconv.Itoa(n)}, true
}

// x11Cookie is one entry of an authority file.
type x11Cookie struct {
	family  int
	address string
	number  string
	name    string
	data    []byte
}

// x11ParseAuthority reads an authority file: entries of a family and four
// strings, each after its length in two bytes, most significant first.
func x11ParseAuthority(b []byte) []x11Cookie {
	var out []x11Cookie
	for len(b) >= 2 {
		family := int(b[0])<<8 | int(b[1])
		b = b[2:]
		var f [4][]byte
		for i := range f {
			if len(b) < 2 {
				return out
			}
			n := int(b[0])<<8 | int(b[1])
			if len(b) < 2+n {
				return out
			}
			f[i], b = b[2:2+n], b[2+n:]
		}
		out = append(out, x11Cookie{family, string(f[0]), string(f[1]), string(f[2]), append([]byte(nil), f[3]...)})
	}
	return out
}

// x11AuthorityFiles is where a desktop keeps the authority of its display,
// the environment's first.
func x11AuthorityFiles() []string {
	var files []string
	if p := os.Getenv("XAUTHORITY"); p != "" {
		files = append(files, p)
	}
	if home, err := os.UserHomeDir(); err == nil {
		files = append(files, filepath.Join(home, ".Xauthority"))
	}
	run := os.Getenv("XDG_RUNTIME_DIR")
	if run == "" {
		run = "/run/user/" + strconv.Itoa(os.Getuid())
	}
	files = append(files, filepath.Join(run, "gdm", "Xauthority"))
	for _, pat := range []string{filepath.Join(run, "xauth_*"), "/tmp/xauth-" + strconv.Itoa(os.Getuid()) + "-*"} {
		if m, err := filepath.Glob(pat); err == nil {
			files = append(files, m...)
		}
	}
	return files
}

// x11Cookies is the cookies the files hold for a display, those named for
// this computer first.
func x11Cookies(number int) [][]byte {
	host, _ := os.Hostname()
	want := strconv.Itoa(number)
	var first, later [][]byte
	for _, file := range x11AuthorityFiles() {
		b, err := os.ReadFile(file)
		if err != nil || len(b) > 1<<20 {
			continue
		}
		for _, c := range x11ParseAuthority(b) {
			if c.name != "MIT-MAGIC-COOKIE-1" || (c.number != "" && c.number != want) {
				continue
			}
			if c.family == 256 && c.address == host {
				first = append(first, c.data)
			} else if c.family == 256 || c.family == 65535 {
				later = append(later, c.data)
			}
		}
	}
	return append(first, later...)
}

// x11Open connects to a display with each cookie there is, and with none;
// its events are kept for whoever asked for them, and dropped otherwise.
func x11Open(d x11Display, events bool) (*x11Conn, error) {
	cookies := append(x11Cookies(d.number), nil)
	var last error
	for _, cookie := range cookies {
		c, err := x11Dial(d, cookie, events)
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

func x11Dial(d x11Display, cookie []byte, events bool) (*x11Conn, error) {
	nc, err := net.DialTimeout("unix", d.path, 3*time.Second)
	if err != nil {
		// A server may listen on the abstract name alone.
		if nc, err = net.DialTimeout("unix", "@"+d.path, 3*time.Second); err != nil {
			return nil, err
		}
	}
	// The cookie goes only to a server of this user's, or the system's: the
	// directory the sockets are in is anybody's to make one in.
	if !x11PeerOK(nc) {
		nc.Close()
		return nil, errors.New("the display's server is another user's")
	}
	x := &x11Conn{c: nc, display: d, waits: map[uint16]chan x11Answer{}, dead: make(chan struct{})}
	if err := x.setup(cookie); err != nil {
		nc.Close()
		return nil, err
	}
	if events {
		x.events, x.more = make(chan []byte, 64), make(chan struct{}, 1)
		go x.hand()
	}
	go x.read()
	return x, nil
}

// x11PeerOK is whether the program at the other end of a socket runs as
// this user or as root.
func x11PeerOK(c net.Conn) bool {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	good := false
	raw.Control(func(fd uintptr) {
		if cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
			good = cred.Uid == 0 || cred.Uid == uint32(os.Getuid())
		}
	})
	return good
}

func x11Pad(n int) int { return (4 - n&3) & 3 }

func (x *x11Conn) setup(cookie []byte) error {
	name := ""
	if cookie != nil {
		name = "MIT-MAGIC-COOKIE-1"
	}
	b := make([]byte, 12, 12+len(name)+3+len(cookie)+3)
	b[0] = 'l'
	x11le.PutUint16(b[2:], 11)
	x11le.PutUint16(b[6:], uint16(len(name)))
	x11le.PutUint16(b[8:], uint16(len(cookie)))
	b = append(b, name...)
	b = append(b, make([]byte, x11Pad(len(name)))...)
	b = append(b, cookie...)
	b = append(b, make([]byte, x11Pad(len(cookie)))...)
	x.c.SetDeadline(time.Now().Add(5 * time.Second))
	defer x.c.SetDeadline(time.Time{})
	if _, err := x.c.Write(b); err != nil {
		return err
	}
	head := make([]byte, 8)
	if _, err := io.ReadFull(x.c, head); err != nil {
		return err
	}
	rest := make([]byte, int(x11le.Uint16(head[6:]))*4)
	if _, err := io.ReadFull(x.c, rest); err != nil {
		return err
	}
	if head[0] != 1 {
		n := min(int(head[1]), len(rest))
		return fmt.Errorf("the display refused: %s", strings.TrimSpace(string(rest[:n])))
	}
	if len(rest) < 32 {
		return errors.New("the display's answer is short")
	}
	x.idBase, x.idMask = x11le.Uint32(rest[4:]), x11le.Uint32(rest[8:])
	vendorLen := int(x11le.Uint16(rest[16:]))
	x.requestMost = int(x11le.Uint16(rest[18:])) * 4
	screens, formats := int(rest[20]), int(rest[21])
	x.lsb = rest[22] == 0
	x.minKey, x.maxKey = int(rest[26]), int(rest[27])
	at := 32
	if len(rest) < at+vendorLen {
		return errors.New("the display's answer is short")
	}
	x.vendor = string(rest[at : at+vendorLen])
	at += vendorLen + x11Pad(vendorLen)
	type format struct{ depth, bpp, pad int }
	var fs []format
	for i := 0; i < formats; i++ {
		if len(rest) < at+8 {
			return errors.New("the display's answer is short")
		}
		fs = append(fs, format{int(rest[at]), int(rest[at+1]), int(rest[at+2])})
		at += 8
	}
	if screens < 1 || len(rest) < at+40 {
		return errors.New("the display has no screen")
	}
	x.root = x11le.Uint32(rest[at:])
	x.width, x.height = int(x11le.Uint16(rest[at+20:])), int(x11le.Uint16(rest[at+22:]))
	x.visual = x11le.Uint32(rest[at+32:])
	x.depth = int(rest[at+38])
	for _, f := range fs {
		if f.depth == x.depth {
			x.bpp, x.scanlinePadBits = f.bpp, f.pad
		}
	}
	return nil
}

// read sorts what the server sends: answers and errors to the request that
// waits for them, events to whoever takes them.
func (x *x11Conn) read() {
	defer func() {
		x.mu.Lock()
		close(x.dead)
		for seq, w := range x.waits {
			w <- x11Answer{err: errors.New("the display is gone")}
			delete(x.waits, seq)
		}
		x.mu.Unlock()
		x.c.Close()
	}()
	for {
		b := make([]byte, 32)
		if _, err := io.ReadFull(x.c, b); err != nil {
			return
		}
		switch b[0] {
		case 0:
			x.answer(x11le.Uint16(b[2:]), x11Answer{err: fmt.Errorf("the display's error %d on request %d.%d", b[1], b[10], x11le.Uint16(b[8:]))})
		case 1:
			if words := x11le.Uint32(b[4:]); words > 0 {
				if words > 64<<20 {
					return
				}
				n := int(words) * 4
				more := make([]byte, 32+n)
				copy(more, b)
				if _, err := io.ReadFull(x.c, more[32:]); err != nil {
					return
				}
				b = more
			}
			x.answer(x11le.Uint16(b[2:]), x11Answer{b: b})
		default:
			if b[0]&0x7f == 35 {
				// A generic event says how much more of it there is.
				if words := x11le.Uint32(b[4:]); words > 0 {
					if words > 4<<20 {
						return
					}
					if _, err := io.CopyN(io.Discard, x.c, int64(words)*4); err != nil {
						return
					}
				}
				continue
			}
			// Never waited for here: an answer may be behind it, and whoever
			// takes the events may be waiting for that answer.
			if x.events != nil {
				x.mu.Lock()
				if len(x.queued) < 4096 {
					x.queued = append(x.queued, b)
				}
				x.mu.Unlock()
				select {
				case x.more <- struct{}{}:
				default:
				}
			}
		}
	}
}

// hand gives the events to whoever takes them, in order, until the
// connection ends.
func (x *x11Conn) hand() {
	for {
		select {
		case <-x.dead:
			return
		case <-x.more:
		}
		for {
			x.mu.Lock()
			if len(x.queued) == 0 {
				x.mu.Unlock()
				break
			}
			ev := x.queued[0]
			x.queued = x.queued[1:]
			x.mu.Unlock()
			select {
			case x.events <- ev:
			case <-x.dead:
				return
			}
		}
	}
}

func (x *x11Conn) answer(seq uint16, a x11Answer) {
	x.mu.Lock()
	w := x.waits[seq]
	delete(x.waits, seq)
	x.mu.Unlock()
	if w != nil {
		w <- a
	}
}

func (x *x11Conn) close() { x.c.Close() }

// send puts a request on the wire, its length filled in, and returns where
// its answer comes if one is wanted.
func (x *x11Conn) send(b []byte, wanted bool) (chan x11Answer, error) {
	if len(b)&3 != 0 || len(b) > 0xffff*4 || (x.requestMost > 0 && len(b) > x.requestMost) {
		return nil, errors.New("a request of no whole length")
	}
	x11le.PutUint16(b[2:], uint16(len(b)/4))
	var w chan x11Answer
	x.wmu.Lock()
	defer x.wmu.Unlock()
	x.seq++
	if wanted {
		w = make(chan x11Answer, 1)
		x.mu.Lock()
		select {
		case <-x.dead:
			x.mu.Unlock()
			return nil, errors.New("the display is gone")
		default:
		}
		x.waits[x.seq] = w
		x.mu.Unlock()
	}
	x.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := x.c.Write(b); err != nil {
		x.c.Close()
		return nil, err
	}
	return w, nil
}

// tell is a request nothing answers.
func (x *x11Conn) tell(b []byte) error {
	_, err := x.send(b, false)
	return err
}

// ask is a request and its answer.
func (x *x11Conn) ask(b []byte) ([]byte, error) {
	w, err := x.send(b, true)
	if err != nil {
		return nil, err
	}
	select {
	case a := <-w:
		return a.b, a.err
	case <-time.After(10 * time.Second):
		x.c.Close()
		return nil, errors.New("the display did not answer")
	}
}

func (x *x11Conn) newID() uint32 {
	x.wmu.Lock()
	defer x.wmu.Unlock()
	// The mask's lowest bit is the step from one to the next.
	x.ids += x.idMask & -x.idMask
	return x.idBase | (x.ids & x.idMask)
}

// x11Req starts a request: its number, the byte beside it, and room.
func x11Req(op, detail byte, size int) []byte {
	b := make([]byte, size)
	b[0], b[1] = op, detail
	return b
}

// extension asks for one of the server's extensions: the number its
// requests go by and the one its events start at, or false.
func (x *x11Conn) extension(name string) (op, event byte, ok bool) {
	b := x11Req(98, 0, 8+len(name)+x11Pad(len(name)))
	x11le.PutUint16(b[4:], uint16(len(name)))
	copy(b[8:], name)
	r, err := x.ask(b)
	if err != nil || len(r) < 12 || r[8] == 0 {
		return 0, 0, false
	}
	return r[9], r[10], true
}

// atom is the number the server gives a name.
func (x *x11Conn) atom(name string) uint32 {
	b := x11Req(16, 0, 8+len(name)+x11Pad(len(name)))
	x11le.PutUint16(b[4:], uint16(len(name)))
	copy(b[8:], name)
	r, err := x.ask(b)
	if err != nil || len(r) < 12 {
		return 0
	}
	return x11le.Uint32(r[8:])
}

// atomName is the name of one of the server's numbers.
func (x *x11Conn) atomName(atom uint32) string {
	if atom == 0 {
		return ""
	}
	b := x11Req(17, 0, 8)
	x11le.PutUint32(b[4:], atom)
	r, err := x.ask(b)
	if err != nil || len(r) < 32 {
		return ""
	}
	n := int(x11le.Uint16(r[8:]))
	if len(r) < 32+n {
		return ""
	}
	return string(r[32 : 32+n])
}

// geometry is the size of the root window now.
func (x *x11Conn) geometry() (int, int, error) {
	b := x11Req(14, 0, 8)
	x11le.PutUint32(b[4:], x.root)
	r, err := x.ask(b)
	if err != nil || len(r) < 24 {
		return 0, 0, errors.New("the display did not say its size")
	}
	return int(x11le.Uint16(r[16:])), int(x11le.Uint16(r[18:])), nil
}

// sync waits until the server has taken every request before it.
func (x *x11Conn) sync() {
	x.ask(x11Req(43, 0, 4))
}
