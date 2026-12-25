//go:build linux && !android

package main

// The clipboard of a Linux computer's own picture, both ways, as plain
// text, and the pointer's shape: what the page sends is offered to the
// display's programs (control "clip"), what the computer copies meanwhile
// is sent to a page that may act (frame 7), and the shape the pointer
// takes is named to the page (frame 9), which draws it. All three are the
// events of one connection.

import (
	"strings"
	"unicode/utf8"
)

const (
	wshToClip   = 7
	wshClipMost = 256 << 10 // UTF-8 bytes, the page's own bound
)

// lshCursorKind is the pointer's shape by the name its picture goes by, as
// one of the page's own (ScreenWire.CursorKind); the plain arrow for a name
// not known.
func lshCursorKind(name string) byte {
	switch strings.ToLower(name) {
	case "xterm", "text", "ibeam":
		return 2
	case "vertical-text":
		return 3
	case "hand", "hand1", "hand2", "pointer", "pointing_hand":
		return 4
	case "grab", "openhand", "fleur":
		return 5
	case "grabbing", "closedhand", "dnd-move", "move":
		return 6
	case "crosshair", "cross", "tcross":
		return 7
	case "not-allowed", "forbidden", "crossed_circle", "no-drop", "dnd-no-drop", "circle":
		return 8
	case "ew-resize", "col-resize", "sb_h_double_arrow", "h_double_arrow", "size_hor", "split_h":
		return 9
	case "w-resize", "left_side":
		return 10
	case "e-resize", "right_side":
		return 11
	case "ns-resize", "row-resize", "sb_v_double_arrow", "v_double_arrow", "size_ver", "split_v":
		return 12
	case "n-resize", "top_side":
		return 13
	case "s-resize", "bottom_side":
		return 14
	}
	return 1
}

// clipPut is the page's text, offered as the display's clipboard; the
// watch below serves it to the programs that ask, and does not send it
// back.
func (s *wshSession) clipPut(text string) {
	if s.xe == nil || text == "" || len(text) > wshClipMost {
		return
	}
	s.clipMu.Lock()
	s.clipText, s.clipLast = text, text
	s.clipMu.Unlock()
	// The watch takes the clipboard for its window.
	select {
	case s.clipTake <- struct{}{}:
	default:
	}
}

// clipWatch serves the clipboard and names the pointer's shape until the
// session ends. What was on the clipboard before the page came stays here.
func (s *wshSession) clipWatch() {
	x := s.xe
	if x == nil {
		return
	}
	defer x.close()
	fixes, fixesEvent, ok := x.extension("XFIXES")
	if !ok {
		return
	}
	// The extension answers nothing before it is told which version of it
	// is spoken.
	b := x11Req(fixes, 0, 12)
	x11le.PutUint32(b[4:], 4)
	if _, err := x.ask(b); err != nil {
		return
	}
	clipboard, utf8String, targets, incr := x.atom("CLIPBOARD"), x.atom("UTF8_STRING"), x.atom("TARGETS"), x.atom("INCR")
	plain, into := x.atom("text/plain;charset=utf-8"), x.atom("SUBNSUB_CLIP")
	if clipboard == 0 || utf8String == 0 || targets == 0 || into == 0 {
		return
	}
	// A window nobody sees, to own the clipboard and to be answered at.
	win := x.newID()
	b = x11Req(1, 0, 32)
	x11le.PutUint32(b[4:], win)
	x11le.PutUint32(b[8:], x.root)
	x11le.PutUint16(b[12:], 0xfff6) // -10
	x11le.PutUint16(b[14:], 0xfff6)
	x11le.PutUint16(b[16:], 1)
	x11le.PutUint16(b[18:], 1)
	x11le.PutUint16(b[22:], 2) // takes input only: nothing is drawn
	x.tell(b)
	// Told when the clipboard changes hands, and when the pointer changes
	// shape.
	b = x11Req(fixes, 2, 16)
	x11le.PutUint32(b[4:], win)
	x11le.PutUint32(b[8:], clipboard)
	x11le.PutUint32(b[12:], 1)
	x.tell(b)
	b = x11Req(fixes, 3, 12)
	x11le.PutUint32(b[4:], x.root)
	x11le.PutUint32(b[8:], 1)
	x.tell(b)

	names := map[uint32]byte{}
	last := byte(0)
	shape := func(atom uint32) {
		kind, ok := names[atom]
		if !ok {
			kind = lshCursorKind(x.atomName(atom))
			names[atom] = kind
		}
		if kind != last {
			last = kind
			s.frame(wshToCursor, []byte{kind})
		}
	}
	// The shape it has now.
	if r, err := x.ask(x11Req(fixes, 25, 4)); err == nil && len(r) >= 32 {
		shape(x11le.Uint32(r[24:]))
	}

	for {
		var ev []byte
		select {
		case <-s.done:
			return
		case <-x.dead:
			return
		case <-s.clipTake:
			b := x11Req(22, 0, 16)
			x11le.PutUint32(b[4:], win)
			x11le.PutUint32(b[8:], clipboard)
			x.tell(b)
			continue
		case ev = <-x.events:
		}
		switch code := ev[0] & 0x7f; {
		case code == fixesEvent+1:
			shape(x11le.Uint32(ev[16:]))
		case code == fixesEvent:
			// Another program's copy: asked for as text, into a property of
			// the window.
			if owner := x11le.Uint32(ev[8:]); owner != 0 && owner != win && x11le.Uint32(ev[12:]) == clipboard && s.mayAct() {
				b := x11Req(24, 0, 24)
				x11le.PutUint32(b[4:], win)
				x11le.PutUint32(b[8:], clipboard)
				x11le.PutUint32(b[12:], utf8String)
				x11le.PutUint32(b[16:], into)
				x.tell(b)
			}
		case code == 31:
			// The text has come, or there is none.
			if x11le.Uint32(ev[8:]) != win || x11le.Uint32(ev[20:]) != into {
				break
			}
			b := x11Req(20, 1, 24)
			x11le.PutUint32(b[4:], win)
			x11le.PutUint32(b[8:], into)
			x11le.PutUint32(b[20:], wshClipMost/4+1)
			r, err := x.ask(b)
			if err != nil || len(r) < 32 {
				break
			}
			kind, after, size := x11le.Uint32(r[8:]), x11le.Uint32(r[12:]), x11le.Uint32(r[16:])
			// One that comes in pieces, or is longer than the page takes,
			// is left.
			if r[1] != 8 || kind == incr || after != 0 || size == 0 || size > wshClipMost || len(r) < 32+int(size) {
				break
			}
			text := string(r[32 : 32+int(size)])
			// Not what the clipboard held last, whichever side put it
			// there: a clipboard manager takes over what the page put and
			// offers it again.
			s.clipMu.Lock()
			known := text == s.clipLast
			s.clipLast = text
			s.clipMu.Unlock()
			if !known && utf8.ValidString(text) && s.mayAct() {
				s.frame(wshToClip, []byte(text))
			}
		case code == 30:
			// A program pastes: the page's text, or the list of the forms
			// it comes in.
			requestor, target, property := x11le.Uint32(ev[12:]), x11le.Uint32(ev[20:]), x11le.Uint32(ev[24:])
			if property == 0 {
				property = target
			}
			s.clipMu.Lock()
			text := s.clipText
			s.clipMu.Unlock()
			given := uint32(0)
			switch {
			case x11le.Uint32(ev[16:]) != clipboard || text == "":
			case target == targets:
				list := make([]byte, 0, 12)
				for _, a := range []uint32{targets, utf8String, plain} {
					if a != 0 {
						list = x11le.AppendUint32(list, a)
					}
				}
				lshProperty(x, requestor, property, 4, 32, list)
				given = property
			case target == utf8String || (plain != 0 && target == plain):
				lshProperty(x, requestor, property, target, 8, []byte(text))
				given = property
			}
			b := x11Req(25, 0, 44)
			x11le.PutUint32(b[4:], requestor)
			e := b[12:]
			e[0] = 31
			copy(e[4:8], ev[4:8])
			x11le.PutUint32(e[8:], requestor)
			copy(e[12:20], ev[16:24])
			x11le.PutUint32(e[20:], given)
			x.tell(b)
		}
	}
}

// lshProperty leaves data with a window under a name: bytes, or numbers of
// four bytes each. A long one goes in pieces, each added to the last.
func lshProperty(x *x11Conn, window, property, kind uint32, format byte, data []byte) {
	// No request longer than the server takes; the least any server takes
	// is sixteen thousand bytes.
	piece := 32 << 10
	if x.requestMost > 0 {
		piece = min(piece, max(1024, (x.requestMost-24)&^3))
	}
	mode := byte(0)
	for {
		n := min(len(data), piece)
		b := x11Req(18, mode, 24+n+x11Pad(n))
		x11le.PutUint32(b[4:], window)
		x11le.PutUint32(b[8:], property)
		x11le.PutUint32(b[12:], kind)
		b[16] = format
		x11le.PutUint32(b[20:], uint32(n/int(format/8)))
		copy(b[24:], data[:n])
		x.tell(b)
		data = data[n:]
		if len(data) == 0 {
			return
		}
		mode = 2
	}
}
