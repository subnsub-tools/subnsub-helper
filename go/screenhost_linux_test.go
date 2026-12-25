//go:build linux && !android

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

func TestLshDisplayAndAuthority(t *testing.T) {
	for in, want := range map[string]int{":0": 0, ":1.0": 1, "unix:12": 12, ":99.1": 99} {
		d, ok := x11ParseDisplay(in)
		if !ok || d.number != want || d.path != "/tmp/.X11-unix/X"+strconv.Itoa(want) {
			t.Errorf("%q: %+v %v", in, d, ok)
		}
	}
	for _, in := range []string{"", "0", "host:0", ":x", ":-1", "10.0.0.1:0.0"} {
		if _, ok := x11ParseDisplay(in); ok {
			t.Errorf("%q is taken for a display of this computer", in)
		}
	}
	entry := func(family int, f ...string) []byte {
		b := []byte{byte(family >> 8), byte(family)}
		for _, s := range f {
			b = append(b, byte(len(s)>>8), byte(len(s)))
			b = append(b, s...)
		}
		return b
	}
	file := append(entry(256, "box", "0", "MIT-MAGIC-COOKIE-1", "0123456789abcdef"), entry(65535, "", "", "MIT-MAGIC-COOKIE-1", "wild")...)
	got := x11ParseAuthority(append(file, 0, 1, 0, 9, 'c', 'u', 't'))
	if len(got) != 2 || got[0].family != 256 || got[0].address != "box" || got[0].number != "0" || string(got[0].data) != "0123456789abcdef" || got[1].family != 65535 || string(got[1].data) != "wild" {
		t.Fatalf("authority: %+v", got)
	}
}

func TestLshKeys(t *testing.T) {
	// A server that counts its keys as the kernel does, eight more: every
	// key by place, and four keys at the top that mean nothing.
	const minKey, maxKey, per = 8, 255, 2
	syms := make([]uint32, (maxKey-minKey+1)*per)
	set := func(code int, sym uint32) { syms[(code-minKey)*per] = sym }
	for code := minKey; code <= 251; code++ {
		set(code, 0x61)
	}
	set(111, 0xff52) // Up where the kernel has it
	codes, spare := lshKeyCodes(syms, per, minKey, maxKey)
	if codes[0x00] != 38 || codes[0x24] != 36 || codes[0x7e] != 111 || codes[0x37] != 37 || codes[0x31] != 65 {
		t.Fatalf("by place: a %d return %d up %d command %d space %d", codes[0x00], codes[0x24], codes[0x7e], codes[0x37], codes[0x31])
	}
	if len(spare) != 4 || spare[0] != 255 || spare[3] != 252 {
		t.Fatalf("spare keys: %v", spare)
	}
	// A server that has the arrows elsewhere: found by what they mean.
	set(111, 0x61)
	set(98, 0xff52)
	if codes, _ = lshKeyCodes(syms, per, minKey, maxKey); codes[0x7e] != 98 {
		t.Fatalf("up by its meaning: %d", codes[0x7e])
	}
	// Every key the page can name has a place.
	for mac := range lshKeys {
		if mac < 0 || mac >= 0x80 {
			t.Fatalf("key %#x is outside the table", mac)
		}
	}
	for r, want := range map[rune]uint32{'a': 0x61, '\u00e9': 0xe9, '\u4e2d': 0x01004e2d, '\n': 0xff0d, '\t': 0xff09, 0x07: 0, '\U0001f600': 0x0101f600} {
		if got := lshKeysym(r); got != want {
			t.Errorf("keysym of %q: %#x, not %#x", r, got, want)
		}
	}
}

func TestLshNotchesAndNames(t *testing.T) {
	left := 0
	total := 0
	for _, moved := range []int{30, 30, 30, 30, -250, 40} {
		var n int
		n, left = lshNotches(left, moved)
		total += n
	}
	if total != -1 || left != 10 {
		t.Fatalf("notches %d, left %d", total, left)
	}
	for name, want := range map[string]byte{"left_ptr": 1, "xterm": 2, "text": 2, "hand2": 4, "pointer": 4, "sb_h_double_arrow": 9, "ns-resize": 12, "": 1, "Crosshair": 7} {
		if got := lshCursorKind(name); got != want {
			t.Errorf("pointer %q: %d, not %d", name, got, want)
		}
	}
	list := "Encoders:\n V..... = Video\n ------\n V....D libx265              libx265 H.265\n V....D libopenh264          OpenH264\n A....D aac                  AAC\n"
	if got := linuxScreenPickCodec(list); got != "libopenh264" {
		t.Fatalf("picked %q", got)
	}
	if got := linuxScreenPickCodec(list + " V....D libx264              libx264 H.264\n"); got != "libx264" {
		t.Fatalf("picked %q", got)
	}
	if got := linuxScreenPickCodec(" A....D libx264 is not a video encoder here\n"); got != "" {
		t.Fatalf("picked %q", got)
	}
}

// A whole session on a display of the test's own: needs Xvfb and an ffmpeg
// that encodes H.264, and is skipped where either is missing.
func TestLshSession(t *testing.T) {
	xvfb, err := exec.LookPath("Xvfb")
	if err != nil {
		t.Skip("no Xvfb here")
	}
	ffmpeg, codec := linuxScreenEncoder()
	if ffmpeg == "" {
		t.Skip("no ffmpeg with an H.264 encoder here")
	}
	number := 0
	for n := 70 + os.Getpid()%20; n < 120; n++ {
		if _, err := os.Stat("/tmp/.X11-unix/X" + strconv.Itoa(n)); err != nil {
			number = n
			break
		}
	}
	server := exec.Command(xvfb, ":"+strconv.Itoa(number), "-screen", "0", "640x480x24", "-nolisten", "tcp")
	if err := server.Start(); err != nil {
		t.Skip("Xvfb did not start:", err)
	}
	defer func() { server.Process.Kill(); server.Wait() }()
	t.Setenv("MON_SCREEN_DISPLAY", ":"+strconv.Itoa(number))
	var x *x11Conn
	for i := 0; i < 50; i++ {
		if x, err = linuxScreenOpen(); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Skip("the display did not open:", err)
	}
	if x.width != 640 || x.height != 480 {
		t.Fatalf("the display is %d by %d", x.width, x.height)
	}
	// The test's own connection: a window to draw, the pointer to ask
	// after, the clipboard from the other side.
	own, err := x11Open(x.display, true)
	if err != nil {
		t.Fatal(err)
	}
	defer own.close()

	here, there := net.Pipe()
	ended := make(chan struct{})
	go func() { lshServe(there, x, ffmpeg, codec); close(ended) }()
	defer here.Close()

	type frame struct {
		kind byte
		body []byte
	}
	frames := make(chan frame, 256)
	go func() {
		defer close(frames)
		head := make([]byte, 4)
		for {
			if _, err := io.ReadFull(here, head); err != nil {
				return
			}
			body := make([]byte, int(head[1])<<16|int(head[2])<<8|int(head[3]))
			if _, err := io.ReadFull(here, body); err != nil {
				return
			}
			frames <- frame{head[0], body}
		}
	}()
	send := func(kind byte, body []byte) {
		b := append([]byte{kind, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
		here.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := here.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	control := func(v map[string]any) {
		b, _ := json.Marshal(v)
		send(wshFromControl, b)
	}
	// until takes frames until one is what is waited for; every picture is
	// acknowledged, as the page does.
	// LSH_DUMP names a file to keep the stream in, for a decoder to look at.
	var dump *os.File
	if name := os.Getenv("LSH_DUMP"); name != "" {
		if dump, err = os.Create(name); err != nil {
			t.Fatal(err)
		}
		defer dump.Close()
	}
	seq := uint32(0)
	until := func(what string, ok func(frame) bool) frame {
		t.Helper()
		limit := time.After(20 * time.Second)
		for {
			select {
			case f, open := <-frames:
				if !open {
					t.Fatalf("the session ended before %s", what)
				}
				if dump != nil {
					switch f.kind {
					case wshToVideoConfig:
						// The record's two parameter sets, each after a
						// start code.
						r := f.body[1:]
						n := int(r[6])<<8 | int(r[7])
						dump.Write([]byte{0, 0, 0, 1})
						dump.Write(r[8 : 8+n])
						m := int(r[9+n])<<8 | int(r[10+n])
						dump.Write([]byte{0, 0, 0, 1})
						dump.Write(r[11+n : 11+n+m])
					case wshToVideoFrame:
						for u := f.body[5:]; len(u) >= 4; {
							n := int(u[0])<<24 | int(u[1])<<16 | int(u[2])<<8 | int(u[3])
							dump.Write([]byte{0, 0, 0, 1})
							dump.Write(u[4 : 4+n])
							u = u[4+n:]
						}
					}
				}
				if f.kind == wshToVideoFrame {
					seq++
					send(wshFromAck, []byte{byte(seq >> 24), byte(seq >> 16), byte(seq >> 8), byte(seq), 0, 0, 0, 0})
				}
				if f.kind == wshToStatus {
					var o struct{ S, Why string }
					json.Unmarshal(f.body, &o)
					if o.S == "end" {
						t.Fatalf("the host gave up before %s: %s", what, o.Why)
					}
				}
				if ok(f) {
					return f
				}
			case <-limit:
				t.Fatalf("no %s", what)
			}
		}
	}
	status := func(want string) func(frame) bool {
		return func(f frame) bool {
			var o struct{ S string }
			return f.kind == wshToStatus && json.Unmarshal(f.body, &o) == nil && o.S == want
		}
	}

	until("hello", status("hello"))
	control(map[string]any{"t": "open", "w": 640, "h": 480, "scale": 1, "kbps": 2000})
	layout := until("layout", func(f frame) bool { return f.kind == wshToLayout })
	if !bytes.Equal(layout.body, []byte{2, 128, 1, 224, 2, 128, 1, 224}) {
		t.Fatalf("layout %v", layout.body)
	}
	live := until("live", status("live"))
	var liveIs struct {
		Input    bool
		Platform string
	}
	json.Unmarshal(live.body, &liveIs)
	if !liveIs.Input || liveIs.Platform != "linux" {
		t.Fatalf("live: %s", live.body)
	}
	record := until("the decoder's record", func(f frame) bool { return f.kind == wshToVideoConfig })
	if len(record.body) < 8 || record.body[0] != wshCodecAVC || record.body[1] != 1 {
		t.Fatalf("record %x", record.body)
	}
	first := until("a first picture", func(f frame) bool { return f.kind == wshToVideoFrame })
	if first.body[0]&1 == 0 || len(first.body) < 10 {
		t.Fatalf("the first picture is no whole one: %d bytes, flags %d", len(first.body), first.body[0])
	}

	// The pointer goes where the page puts it.
	send(wshFromPointer, []byte{0, 0, 100, 0, 120})
	at := func() (int, int) {
		b := x11Req(38, 0, 8)
		x11le.PutUint32(b[4:], own.root)
		r, err := own.ask(b)
		if err != nil {
			t.Fatal(err)
		}
		return int(int16(x11le.Uint16(r[16:]))), int(int16(x11le.Uint16(r[18:])))
	}
	for i := 0; ; i++ {
		if px, py := at(); px == 100 && py == 120 {
			break
		} else if i > 40 {
			t.Fatalf("the pointer is at %d, %d", px, py)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// A window appears: a picture that is no whole one follows.
	win := own.newID()
	b := x11Req(1, 0, 36)
	x11le.PutUint32(b[4:], win)
	x11le.PutUint32(b[8:], own.root)
	x11le.PutUint16(b[12:], 40)
	x11le.PutUint16(b[14:], 40)
	x11le.PutUint16(b[16:], 200)
	x11le.PutUint16(b[18:], 150)
	x11le.PutUint16(b[22:], 1)
	x11le.PutUint32(b[28:], 2) // the colour it is filled with
	x11le.PutUint32(b[32:], 0xffffff)
	own.tell(b)
	b = x11Req(8, 0, 8)
	x11le.PutUint32(b[4:], win)
	own.tell(b)
	own.sync()
	mapped := time.Now()
	change := until("a picture of the change", func(f frame) bool { return f.kind == wshToVideoFrame })
	t.Logf("a change was on the wire %v after it was drawn: picture %d, %d bytes", time.Since(mapped).Round(time.Millisecond), seq, len(change.body))
	if change.body[0]&1 != 0 {
		t.Fatal("the change came as a whole picture")
	}

	// The page's text is what a program pastes.
	clipboard, utf8String, into := own.atom("CLIPBOARD"), own.atom("UTF8_STRING"), own.atom("TEST_INTO")
	text := "from the page: \u4e2d\u6587 \U0001f600"
	control(map[string]any{"t": "clip", "text": text})
	event := func(code byte) []byte {
		t.Helper()
		limit := time.After(10 * time.Second)
		for {
			select {
			case ev := <-own.events:
				if ev[0]&0x7f == code {
					return ev
				}
			case <-limit:
				t.Fatalf("no event %d", code)
			}
		}
	}
	for i := 0; ; i++ {
		b := x11Req(23, 0, 8)
		x11le.PutUint32(b[4:], clipboard)
		if r, err := own.ask(b); err == nil && x11le.Uint32(r[8:]) != 0 {
			break
		} else if i > 40 {
			t.Fatal("nobody owns the clipboard after the page's text")
		}
		time.Sleep(50 * time.Millisecond)
	}
	b = x11Req(24, 0, 24)
	x11le.PutUint32(b[4:], win)
	x11le.PutUint32(b[8:], clipboard)
	x11le.PutUint32(b[12:], utf8String)
	x11le.PutUint32(b[16:], into)
	own.tell(b)
	if ev := event(31); x11le.Uint32(ev[20:]) != into {
		t.Fatal("the clipboard's owner gave no text")
	}
	b = x11Req(20, 1, 24)
	x11le.PutUint32(b[4:], win)
	x11le.PutUint32(b[8:], into)
	x11le.PutUint32(b[20:], 1<<16)
	r, err := own.ask(b)
	if err != nil || len(r) < 32 {
		t.Fatal(err)
	}
	if got := string(r[32 : 32+int(x11le.Uint32(r[16:]))]); got != text {
		t.Fatalf("pasted %q", got)
	}

	// What a program copies comes to the page.
	b = x11Req(22, 0, 16)
	x11le.PutUint32(b[4:], win)
	x11le.PutUint32(b[8:], clipboard)
	own.tell(b)
	ask := event(30)
	copied := "copied on the computer"
	lshProperty(own, x11le.Uint32(ask[12:]), x11le.Uint32(ask[24:]), utf8String, 8, []byte(copied))
	b = x11Req(25, 0, 44)
	x11le.PutUint32(b[4:], x11le.Uint32(ask[12:]))
	b[12] = 31
	copy(b[16:20], ask[4:8])
	copy(b[20:32], ask[12:24])
	copy(b[32:36], ask[24:28])
	own.tell(b)
	clip := until("the copied text", func(f frame) bool { return f.kind == wshToClip })
	if string(clip.body) != copied {
		t.Fatalf("the page got %q", clip.body)
	}

	// Keys go to the window that has them: one by its place, then a text
	// no key stands for.
	b = x11Req(2, 0, 16)
	x11le.PutUint32(b[4:], win)
	x11le.PutUint32(b[8:], 0x800)
	x11le.PutUint32(b[12:], 1) // told of keys pressed
	own.tell(b)
	b = x11Req(42, 1, 12)
	x11le.PutUint32(b[4:], win)
	own.tell(b)
	own.sync()
	send(wshFromKey, []byte{1, 0, 0})
	send(wshFromKey, []byte{0, 0, 0})
	if ev := event(2); ev[1] != 38 {
		t.Fatalf("the key pressed is %d, not A's", ev[1])
	}
	means := func(code byte) uint32 {
		b := x11Req(101, 0, 8)
		b[4], b[5] = code, 1
		r, err := own.ask(b)
		if err != nil || len(r) < 36 {
			t.Fatal("the keyboard did not say what a key means")
		}
		return x11le.Uint32(r[32:])
	}
	control(map[string]any{"t": "text", "text": "\u00e9\u4e2d"})
	for _, want := range []uint32{0xe9, 0x01004e2d} {
		ev := event(2)
		if got := means(ev[1]); got != want {
			t.Fatalf("typed a key that means %#x, not %#x", got, want)
		}
	}

	// A whole picture when the page asks for one.
	time.Sleep(1100 * time.Millisecond)
	control(map[string]any{"t": "key"})
	until("the whole picture asked for", func(f frame) bool { return f.kind == wshToVideoFrame && f.body[0]&1 != 0 })

	// The page closes: the host ends.
	here.Close()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the session did not end")
	}
}
