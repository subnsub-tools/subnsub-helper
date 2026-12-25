//go:build windows && (amd64 || arm64)

package main

/* The clipboard of a Windows computer's own picture, both ways, as plain
   text: what the page sends is put on it (control "clip"), and what the
   computer copies meanwhile is sent to a page that may act (frame 7). */

import (
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wshToClip     = 7
	wshClipMost   = 256 << 10 // UTF-8 bytes, the page's own bound
	wshClipFormat = 13        // CF_UNICODETEXT
)

var (
	wshKernel32          = windows.NewLazySystemDLL("kernel32.dll")
	wshOpenClipboard     = wshUser32.NewProc("OpenClipboard")
	wshCloseClipboard    = wshUser32.NewProc("CloseClipboard")
	wshEmptyClipboard    = wshUser32.NewProc("EmptyClipboard")
	wshSetClipboardData  = wshUser32.NewProc("SetClipboardData")
	wshGetClipboardData  = wshUser32.NewProc("GetClipboardData")
	wshClipboardSequence = wshUser32.NewProc("GetClipboardSequenceNumber")
	wshClipboardHas      = wshUser32.NewProc("IsClipboardFormatAvailable")
	wshGlobalAlloc       = wshKernel32.NewProc("GlobalAlloc")
	wshGlobalFree        = wshKernel32.NewProc("GlobalFree")
	wshGlobalLock        = wshKernel32.NewProc("GlobalLock")
	wshGlobalUnlock      = wshKernel32.NewProc("GlobalUnlock")
	wshGlobalSize        = wshKernel32.NewProc("GlobalSize")
	wshMoveMemory        = wshKernel32.NewProc("RtlMoveMemory")
)

// wshClipOpen opens the clipboard, which another program may hold for a
// moment.
func wshClipOpen() bool {
	for i := 0; i < 10; i++ {
		if r, _, _ := wshOpenClipboard.Call(0); r != 0 {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// wshClipSet puts a text on the clipboard.
func wshClipSet(text string) bool {
	u := append(utf16.Encode([]rune(text)), 0)
	size := uintptr(len(u) * 2)
	h, _, _ := wshGlobalAlloc.Call(2 /* GMEM_MOVEABLE */, size)
	if h == 0 {
		return false
	}
	p, _, _ := wshGlobalLock.Call(h)
	if p == 0 {
		wshGlobalFree.Call(h)
		return false
	}
	wshMoveMemory.Call(p, uintptr(unsafe.Pointer(&u[0])), size)
	wshGlobalUnlock.Call(h)
	if !wshClipOpen() {
		wshGlobalFree.Call(h)
		return false
	}
	defer wshCloseClipboard.Call()
	wshEmptyClipboard.Call()
	// The clipboard owns the memory once it has taken it.
	if r, _, _ := wshSetClipboardData.Call(wshClipFormat, h); r == 0 {
		wshGlobalFree.Call(h)
		return false
	}
	return true
}

// wshClipGet reads the clipboard's text, where it holds one of a size the
// page takes.
func wshClipGet() (string, bool) {
	if r, _, _ := wshClipboardHas.Call(wshClipFormat); r == 0 {
		return "", false
	}
	if !wshClipOpen() {
		return "", false
	}
	defer wshCloseClipboard.Call()
	h, _, _ := wshGetClipboardData.Call(wshClipFormat)
	if h == 0 {
		return "", false
	}
	size, _, _ := wshGlobalSize.Call(h)
	if size < 2 || size > 2*wshClipMost+2 {
		return "", false
	}
	p, _, _ := wshGlobalLock.Call(h)
	if p == 0 {
		return "", false
	}
	u := make([]uint16, size/2)
	wshMoveMemory.Call(uintptr(unsafe.Pointer(&u[0])), p, uintptr(len(u)*2))
	wshGlobalUnlock.Call(h)
	for i, c := range u {
		if c == 0 {
			u = u[:i]
			break
		}
	}
	text := string(utf16.Decode(u))
	if text == "" || len(text) > wshClipMost || !utf8.ValidString(text) {
		return "", false
	}
	return text, true
}

func wshClipSeq() uint32 {
	r, _, _ := wshClipboardSequence.Call()
	return uint32(r)
}

// clipPut is the page's text, put on the clipboard; the watch below does
// not send it back.
func (s *wshSession) clipPut(text string) {
	if text == "" || len(text) > wshClipMost {
		return
	}
	s.clipMu.Lock()
	defer s.clipMu.Unlock()
	if wshClipSet(text) {
		s.clipSeen = wshClipSeq()
	}
}

// clipWatch sends what the computer copies to a page that may act, until
// the session ends. What was on the clipboard before the page came stays
// here.
func (s *wshSession) clipWatch() {
	s.clipMu.Lock()
	s.clipSeen = wshClipSeq()
	s.clipMu.Unlock()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-tick.C:
		}
		s.clipMu.Lock()
		seq := wshClipSeq()
		changed := seq != s.clipSeen
		s.clipSeen = seq
		s.clipMu.Unlock()
		if !changed || !s.mayAct() {
			continue
		}
		if text, ok := wshClipGet(); ok {
			s.frame(wshToClip, []byte(text))
		}
	}
}
