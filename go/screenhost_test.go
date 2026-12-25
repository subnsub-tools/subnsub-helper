package main

import (
	"bytes"
	"testing"
	"time"
)

func TestWshPictureSize(t *testing.T) {
	for _, c := range []struct {
		dw, dh, ww, wh int
		scale          float64
		w, h           int
	}{
		{1920, 1080, 0, 0, 1, 1920, 1080},       // no window given: the display
		{1920, 1080, 960, 540, 1, 960, 540},     // what the window shows
		{1920, 1080, 960, 540, 2, 1920, 1080},   // at its density
		{1920, 1080, 4000, 3000, 1, 1920, 1080}, // never larger than the display
		{3840, 2160, 4000, 3000, 2, 1920, 1080}, // nor than the encoder's most
		{1920, 1080, 200, 150, 1, 640, 360},     // not below 640 across
		{1024, 768, 1023, 767, 1, 1022, 766},    // even sides
		{0, 0, 800, 600, 1, 16, 16},
	} {
		w, h := wshPictureSize(c.dw, c.dh, c.ww, c.wh, c.scale)
		if w != c.w || h != c.h {
			t.Errorf("wshPictureSize(%d, %d, %d, %d, %v) = %d x %d, want %d x %d", c.dw, c.dh, c.ww, c.wh, c.scale, w, h, c.w, c.h)
		}
		if w%2 != 0 || h%2 != 0 {
			t.Errorf("odd side: %d x %d", w, h)
		}
	}
}

func TestWshPack(t *testing.T) {
	sps := []byte{0x67, 0x4d, 0x40, 0x1f, 0xaa}
	pps := []byte{0x68, 0xee, 0x3c, 0x80}
	idr := []byte{0x65, 0x88, 0x00, 0x00, 0x03, 0x01} // an escaped run inside, and a 1 at the end
	var b []byte
	b = append(b, 0, 0, 0, 1, 0x09, 0x10) // a delimiter, dropped
	b = append(b, 0, 0, 0, 1)
	b = append(b, sps...)
	b = append(b, 0, 0, 1)
	b = append(b, pps...)
	b = append(b, 0, 0, 0, 1)
	b = append(b, idr...)
	p := wshPack(b)
	if !bytes.Equal(p.sps, sps) || !bytes.Equal(p.pps, pps) || !p.key {
		t.Fatalf("sps %x pps %x key %v", p.sps, p.pps, p.key)
	}
	want := append([]byte{0, 0, 0, byte(len(idr))}, idr...)
	if !bytes.Equal(p.units, want) {
		t.Fatalf("units %x, want %x", p.units, want)
	}
	rec := wshAvcC(p.sps, p.pps)
	wantRec := []byte{1, 0x4d, 0x40, 0x1f, 0xff, 0xe1, 0, 5, 0x67, 0x4d, 0x40, 0x1f, 0xaa, 1, 0, 4, 0x68, 0xee, 0x3c, 0x80}
	if !bytes.Equal(rec, wantRec) {
		t.Fatalf("avcC %x, want %x", rec, wantRec)
	}
	// A picture between key frames: one unit, no sets, no record.
	p = wshPack([]byte{0, 0, 0, 1, 0x41, 0x9a, 0x01})
	if p.key || p.sps != nil || len(p.units) != 4+3 {
		t.Fatalf("delta: %+v", p)
	}
	if wshAvcC(p.sps, p.pps) != nil {
		t.Fatal("a record without sets")
	}
	// Zeros after the last unit are not part of it; zeros alone are nothing.
	p = wshPack([]byte{0, 0, 0, 1, 0x41, 0x9a, 0x01, 0, 0, 0})
	if !bytes.Equal(p.units, []byte{0, 0, 0, 3, 0x41, 0x9a, 0x01}) {
		t.Fatalf("trailing zeros: %x", p.units)
	}
	if got := wshPack([]byte{0, 0, 1, 0, 0}); len(got.units) != 0 {
		t.Fatalf("zeros packed to %x", got.units)
	}
	if got := wshPack(nil); len(got.units) != 0 {
		t.Fatalf("nothing packed to %x", got.units)
	}
}

func TestWshPaceHoldsAndResumes(t *testing.T) {
	p := newWshPace(12000)
	if p.rate != wshRateStart {
		t.Fatalf("start rate %d", p.rate)
	}
	now := time.Unix(1000, 0)
	for i := 0; i < wshFlightMost; i++ {
		if p.held {
			t.Fatalf("held after %d pictures", i)
		}
		p.sentPicture(1000, now)
		now = now.Add(10 * time.Millisecond)
	}
	if !p.held {
		t.Fatal("not held with the most pictures on the way")
	}
	// An old acknowledgement changes nothing.
	if _, resumed := p.ack(0, now); resumed || !p.held {
		t.Fatal("an acknowledgement of nothing resumed it")
	}
	if _, resumed := p.ack(3, now); resumed {
		t.Fatal("resumed with three on the way")
	}
	if _, resumed := p.ack(4, now); !resumed || p.held {
		t.Fatal("not resumed with two on the way")
	}
	if p.flightBytes != 2000 || len(p.flight) != 2 {
		t.Fatalf("on the way: %d bytes, %d pictures", p.flightBytes, len(p.flight))
	}
	// A large picture alone fills the road.
	p = newWshPace(12000)
	p.sentPicture(int(p.room())+1, now)
	if !p.held {
		t.Fatal("not held with a round trip of bytes on the way")
	}
}

func TestWshPaceFollowsTheRoad(t *testing.T) {
	// A road with no queue, under load: up to the page's most, not past.
	p := newWshPace(4000)
	now := time.Unix(1000, 0)
	var seq uint32
	for i := 0; i < 600; i++ {
		p.sentPicture(p.rate/8/30, now)
		seq++
		now = now.Add(5 * time.Millisecond)
		p.ack(seq, now)
		now = now.Add(28 * time.Millisecond)
	}
	// (A step under a twentieth is not taken, so it may rest just below.)
	if p.rate <= 3_800_000 || p.rate > 4_000_000 {
		t.Fatalf("clear road: %d, want the ceiling or just below", p.rate)
	}
	// The round trip grows: down, and never under the least.
	for i := 0; i < 600; i++ {
		p.sentPicture(p.rate/8/30, now)
		seq++
		p.ack(seq, now.Add(900*time.Millisecond))
		now = now.Add(33 * time.Millisecond)
	}
	if p.rate >= 4_000_000 || p.rate < wshRateLeast {
		t.Fatalf("queue: %d", p.rate)
	}
	// The page lowers its most.
	p = newWshPace(4000)
	if got := p.setCeiling(1000); got != 1_000_000 || p.rate != 1_000_000 {
		t.Fatalf("ceiling: %d, rate %d", got, p.rate)
	}
	if got := p.setCeiling(8000); got != 0 || p.rate != 1_000_000 {
		t.Fatalf("raised ceiling: %d, rate %d", got, p.rate)
	}
}

func TestWshKbps(t *testing.T) {
	for asked, want := range map[int]int{0: wshKbpsDefault, -5: wshKbpsDefault, 100: wshKbpsLeast, 2400: 2400, 1 << 20: wshKbpsMost} {
		if got := wshKbps(asked); got != want {
			t.Errorf("wshKbps(%d) = %d, want %d", asked, got, want)
		}
	}
}

func TestWshKeys(t *testing.T) {
	for mac, want := range map[int]wshKey{
		0x00: {vk: 'A'}, 0x24: {vk: 0x0d}, 0x31: {vk: 0x20}, 0x33: {vk: 0x08}, 0x35: {vk: 0x1b},
		0x37: {vk: 0xa2},            // Command acts as Control
		0x38: {vk: 0xa0},            // Shift
		0x7b: {vk: 0x25, ext: true}, // left arrow
		0x75: {vk: 0x2e, ext: true}, // forward delete
		0x7a: {vk: 0x70},            // F1
	} {
		if got := wshKeys[mac]; got != want {
			t.Errorf("key 0x%02x = %+v, want %+v", mac, got, want)
		}
	}
	// No two keys of a keyboard land on one Windows key, but for the ones
	// meant to: Command with Control, the pad's Enter and equals.
	seen := map[wshKey]int{}
	for mac, k := range wshKeys {
		if k.vk == 0 {
			continue
		}
		if other, ok := seen[k]; ok {
			pair := [2]int{other, mac}
			switch pair {
			case [2]int{0x37, 0x3b}, [2]int{0x36, 0x3e}, [2]int{0x18, 0x51}:
			default:
				t.Errorf("keys 0x%02x and 0x%02x are both %+v", other, mac, k)
			}
		}
		seen[k] = mac
	}
}

func TestWshToNV12(t *testing.T) {
	// Odd height: the last row stands alone.
	const w, h = 4, 3
	px := func(b, g, r byte) []byte { return []byte{b, g, r, 0} }
	var bgra []byte
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			switch {
			case x < 2 && y < 2:
				bgra = append(bgra, px(255, 255, 255)...) // white
			case x >= 2 && y < 2:
				bgra = append(bgra, px(0, 0, 0)...) // black
			default:
				bgra = append(bgra, px(0, 0, 255)...) // red
			}
		}
	}
	nv12 := make([]byte, w*h+w*((h+1)/2))
	wshToNV12(bgra, w, h, 0, h, nv12)
	if nv12[0] != 235 || nv12[1] != 235 || nv12[w] != 235 {
		t.Errorf("white luma %d %d %d, want 235", nv12[0], nv12[1], nv12[w])
	}
	if nv12[2] != 16 || nv12[w+3] != 16 {
		t.Errorf("black luma %d %d, want 16", nv12[2], nv12[w+3])
	}
	if got := nv12[2*w]; got < 78 || got > 84 {
		t.Errorf("red luma %d, want about 81", got)
	}
	uv := nv12[w*h:]
	for i, v := range uv[:4] {
		if v != 128 {
			t.Errorf("grey chroma[%d] = %d, want 128", i, v)
		}
	}
	if u, v := uv[w], uv[w+1]; u < 86 || u > 94 || v < 236 || v > 244 {
		t.Errorf("red chroma %d %d, want about 90 240", u, v)
	}
	// In two parts, as the host does it: the same picture.
	const W, H = 64, 48
	big := make([]byte, W*H*4)
	for i := range big {
		big[i] = byte(i*7 + i/W)
	}
	whole := make([]byte, W*H*3/2)
	parts := make([]byte, W*H*3/2)
	wshToNV12(big, W, H, 0, H, whole)
	wshToNV12(big, W, H, 0, 20, parts)
	wshToNV12(big, W, H, 20, H, parts)
	if !bytes.Equal(whole, parts) {
		t.Error("converted in parts, the picture differs")
	}
}

func TestWshFLV(t *testing.T) {
	tag := func(kind byte, body []byte) []byte {
		n := len(body)
		b := []byte{kind, byte(n >> 16), byte(n >> 8), byte(n), 0, 0, 0, 0, 0, 0, 0}
		b = append(b, body...)
		n += 11
		return append(b, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	record := []byte{1, 0x64, 0, 0x1f, 0xff, 0xe1, 0, 2, 0x67, 0x64, 1, 0, 1, 0x68}
	units := []byte{0, 0, 0, 2, 0x09, 0xf0, 0, 0, 0, 3, 0x65, 1, 2}
	later := []byte{0, 0, 0, 2, 0x41, 9}
	var stream []byte
	stream = append(stream, 'F', 'L', 'V', 1, 1, 0, 0, 0, 9, 0, 0, 0, 0)
	stream = append(stream, tag(18, []byte("onMetaData"))...)
	stream = append(stream, tag(9, append([]byte{0x17, 0, 0, 0, 0}, record...))...)
	stream = append(stream, tag(8, []byte{0xaf, 1})...)
	stream = append(stream, tag(9, append([]byte{0x17, 1, 0, 0, 0}, units...))...)
	stream = append(stream, tag(9, append([]byte{0x27, 1, 0, 0, 0}, later...))...)
	r := bytes.NewReader(stream)
	if err := wshFLVStart(r); err != nil {
		t.Fatal(err)
	}
	v, err := wshFLVNext(r)
	if err != nil || !bytes.Equal(v.record, record) {
		t.Fatalf("the record: %v %x", err, v.record)
	}
	v, err = wshFLVNext(r)
	if err != nil || !v.key || !bytes.Equal(v.units, units) {
		t.Fatalf("the key picture: %v %v %x", err, v.key, v.units)
	}
	// The delimiter is dropped, the picture's own unit kept after its length.
	p := wshRepack(v.units)
	if !p.key || !bytes.Equal(p.units, []byte{0, 0, 0, 3, 0x65, 1, 2}) {
		t.Fatalf("repacked: %v %x", p.key, p.units)
	}
	v, err = wshFLVNext(r)
	if err != nil || v.key || !bytes.Equal(v.units, later) {
		t.Fatalf("the next picture: %v %v %x", err, v.key, v.units)
	}
	if _, err = wshFLVNext(r); err == nil {
		t.Fatal("a tag after the stream's end")
	}
	if wshFLVStart(bytes.NewReader([]byte("not a stream"))) == nil {
		t.Fatal("anything is taken for an FLV stream")
	}
	// Parameter sets among the units make the record, and a length past the
	// end stops the reading.
	p = wshRepack([]byte{0, 0, 0, 4, 0x67, 0x64, 0, 0x1f, 0, 0, 0, 1, 0x68, 0, 0, 0, 1, 0x65, 0, 0, 0, 9, 1})
	if len(p.sps) != 4 || len(p.pps) != 1 || !bytes.Equal(p.units, []byte{0, 0, 0, 1, 0x65}) {
		t.Fatalf("parameter sets: %x %x %x", p.sps, p.pps, p.units)
	}
}
