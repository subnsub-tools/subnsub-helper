//go:build windows && (amd64 || arm64)

package main

import (
	"bytes"
	"runtime"
	"testing"
	"time"
)

// The system's encoder, where this Windows has it: pictures in, a stream
// the page can take out.
func TestWshEncoder(t *testing.T) {
	if !wshEncoderFiles() {
		t.Skip("this Windows has no Media Foundation")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := wshMediaStart(); err != nil {
		t.Fatal(err)
	}
	defer wshMediaStop()
	const w, h = 640, 360
	enc, err := newWshEncoder(w, h, 1_000_000, wshFPS)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.close()
	bgra := make([]byte, w*h*4)
	nv12 := make([]byte, w*h*3/2)
	var record []byte
	keys, pictures := 0, 0
	for i := 0; i < 20; i++ {
		// A bar that moves, so that every picture differs.
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				v := byte(40)
				if (x+i*16)%128 < 32 {
					v = 220
				}
				o := (y*w + x) * 4
				bgra[o], bgra[o+1], bgra[o+2] = v, byte(y), v
			}
		}
		wshConvert(bgra, w, h, nv12)
		if i == 10 {
			enc.setBitrate(500_000)
		}
		out, err := enc.encode(nv12, time.Duration(i)*time.Second/wshFPS, i == 0 || i == 12)
		if err != nil {
			t.Fatalf("picture %d: %v", i, err)
		}
		if len(out) != 1 {
			t.Fatalf("picture %d: %d pictures out, want 1: the encoder holds some back", i, len(out))
		}
		p := wshPack(out[0].data)
		if len(p.units) == 0 {
			t.Fatalf("picture %d: nothing in it", i)
		}
		pictures++
		if rec := wshAvcC(p.sps, p.pps); rec != nil {
			if record != nil && !bytes.Equal(rec, record) {
				t.Errorf("picture %d: the record changed", i)
			}
			record = rec
		}
		if p.key {
			keys++
			if p.sps == nil && record == nil {
				t.Errorf("picture %d: a key frame and no parameter sets yet", i)
			}
		}
		if (i == 0 || i == 12) && !p.key {
			t.Errorf("picture %d: asked for a key frame, got none", i)
		}
		if want := time.Duration(i) * time.Second / wshFPS; out[0].at/time.Millisecond != want/time.Millisecond {
			t.Errorf("picture %d: time %v, want %v", i, out[0].at, want)
		}
	}
	if record == nil {
		t.Fatal("no parameter sets in 20 pictures")
	}
	if keys != 2 {
		t.Errorf("%d key frames, want the 2 asked for", keys)
	}
	// Baseline, Main or High, and the size asked for is the caller's to
	// check on the page; here, that the record says H.264 at all.
	if record[0] != 1 || (record[1] != 66 && record[1] != 77 && record[1] != 100) {
		t.Errorf("record %x", record[:4])
	}
}

// The display, where this program has one: a picture of the size asked for
// that is not all one colour is not required (a runner's desktop may be),
// only that copying works or says it has no desktop.
func TestWshGrab(t *testing.T) {
	dw, dh := wshDisplaySize()
	if dw <= 0 || dh <= 0 {
		t.Skip("no display")
	}
	pw, ph := wshPictureSize(dw, dh, 800, 600, 1)
	g, err := newWshGrab(dw, dh, pw, ph)
	if err != nil {
		t.Skipf("no desktop to copy: %v", err)
	}
	defer g.close()
	if len(g.pix) != pw*ph*4 {
		t.Fatalf("%d bytes for %d x %d", len(g.pix), pw, ph)
	}
	if err := g.copy(); err != nil {
		t.Skipf("no desktop to copy: %v", err)
	}
	if len(g.seen) != dw*dh*4 {
		t.Fatalf("%d bytes for the display, %d x %d", len(g.seen), dw, dh)
	}
	g.picture()
	if shape := wshCursorShape(); shape > 14 {
		t.Errorf("pointer shape %d", shape)
	}
}
