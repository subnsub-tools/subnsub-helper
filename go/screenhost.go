package main

// A Windows computer's screen (screen.go, eco mode): what the host
// (screenhost_windows.go) shares with its tests, which run anywhere.
//
// The host speaks Out!'s ScreenWire as a phone's does
// (androidscreen/src/com/subnsub/screen/Main.java), so the page's
// screen-eco.js viewer takes a Windows computer as it takes a Mac or a phone:
//
//	to the page    1 status (JSON) hello / live      2 video configuration: codec, avcC
//	               3 video frame: flags (1 = key), 90 kHz stamp, [length: 4][NAL unit]...
//	               8 layout: display w h, picture w h   9 pointer shape: one of the page's own
//	from the page  1 control (JSON) open / size / kbps / key / text / mode
//	               2 pointer: buttons, x y      3 key: down, Mac virtual key code
//	               4 scroll: dx dy x y          5 ack: seq, stamp
//
// A frame is its kind in one byte, its length in three, and its body.

import (
	"errors"
	"io"
	"time"
)

const (
	wshToStatus      = 1
	wshToVideoConfig = 2
	wshToVideoFrame  = 3
	wshToLayout      = 8
	wshToCursor      = 9

	wshFromControl = 1
	wshFromPointer = 2
	wshFromKey     = 3
	wshFromScroll  = 4
	wshFromAck     = 5

	wshCodecAVC = 1

	// The longest frame the page may send: a control with a text for the
	// clipboard, 256 KiB at most, which JSON can double.
	wshControlLimit = 1 << 20

	// Pictures on the way at which capturing waits, and at which it goes on.
	wshFlightMost   = 6
	wshFlightResume = 3

	wshRateLeast   = 250_000
	wshRateStart   = 2_000_000
	wshKbpsDefault = 12_000
	wshKbpsLeast   = 500
	wshKbpsMost    = 40_000

	// The picture is never larger than this: the system's software encoder
	// keeps up with it on an ordinary processor.
	wshPictureMostW = 1920
	wshPictureMostH = 1200

	// Pictures a second while the screen changes.
	wshFPS = 30

	// How long nothing has to move, and nobody to press, before the display
	// is looked at a third as often.
	wshQuietAfter = 2 * time.Second
)

// wshPictureSize is ScreenWire.pictureSize: what fits the page's window at
// its density, never larger than the display nor than the encoder's most,
// not smaller than a quarter of the display or 640 across; even sides.
func wshPictureSize(dw, dh, ww, wh int, scale float64) (int, int) {
	if dw <= 0 || dh <= 0 {
		return 16, 16
	}
	factor := 1.0
	if ww > 0 && wh > 0 {
		factor = min(float64(ww)*scale/float64(dw), float64(wh)*scale/float64(dh), 1)
		least := max(0.25, min(1, 640.0/float64(dw)))
		factor = max(factor, least)
	}
	factor = min(factor, float64(wshPictureMostW)/float64(dw), float64(wshPictureMostH)/float64(dh))
	w := max(16, int(float64(dw)*factor+0.5)&^1)
	h := max(16, int(float64(dh)*factor+0.5)&^1)
	return w, h
}

// wshKbps is the page's ceiling, kept within the host's.
func wshKbps(asked int) int {
	if asked <= 0 {
		return wshKbpsDefault
	}
	return max(wshKbpsLeast, min(wshKbpsMost, asked))
}

// wshSplitAnnexB is the NAL units of an Annex B stream (start codes 00 00 01
// and 00 00 00 01), each a slice of b.
func wshSplitAnnexB(b []byte) [][]byte {
	var out [][]byte
	start := -1
	i := 0
	for i+2 < len(b) {
		if b[i] == 0 && b[i+1] == 0 && b[i+2] == 1 {
			if start >= 0 {
				end := i
				for end > start && b[end-1] == 0 {
					end--
				}
				out = append(out, b[start:end])
			}
			i += 3
			start = i
		} else {
			i++
		}
	}
	if start >= 0 {
		// The zeros an encoder may end a picture with are no part of
		// its last unit either.
		end := len(b)
		for end > start && b[end-1] == 0 {
			end--
		}
		if end > start {
			out = append(out, b[start:end])
		}
	}
	return out
}

// wshAvcC is the decoder's record for a stream's parameter sets, or nil
// where one is missing.
func wshAvcC(sps, pps []byte) []byte {
	if len(sps) < 4 || len(pps) == 0 || len(sps) > 0xffff || len(pps) > 0xffff {
		return nil
	}
	o := make([]byte, 0, 11+len(sps)+len(pps))
	o = append(o, 1, sps[1], sps[2], sps[3], 0xff, 0xe1, byte(len(sps)>>8), byte(len(sps)))
	o = append(o, sps...)
	o = append(o, 1, byte(len(pps)>>8), byte(len(pps)))
	o = append(o, pps...)
	return o
}

// wshPicture is one encoded picture as the page takes it: the parameter sets
// it came with, if any, and its other units, each after its length.
type wshPicture struct {
	sps, pps []byte
	units    []byte
	key      bool
}

// wshPack sorts an encoder's Annex B output into a picture. Parameter sets
// go to the record and access unit delimiters nowhere: the page's decoder
// has the record.
func wshPack(annexB []byte) wshPicture {
	var p wshPicture
	for _, u := range wshSplitAnnexB(annexB) {
		if len(u) == 0 {
			continue
		}
		switch u[0] & 0x1f {
		case 7:
			if p.sps == nil {
				p.sps = u
			}
			continue
		case 8:
			if p.pps == nil {
				p.pps = u
			}
			continue
		case 9:
			continue
		case 5:
			p.key = true
		}
		n := len(u)
		p.units = append(p.units, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
		p.units = append(p.units, u...)
	}
	return p
}

// wshRepack is wshPack for units that come each after its length already
// (a container's way of keeping them).
func wshRepack(b []byte) wshPicture {
	var p wshPicture
	for len(b) >= 4 {
		n := int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3])
		if n <= 0 || n > len(b)-4 {
			break
		}
		u := b[4 : 4+n]
		b = b[4+n:]
		switch u[0] & 0x1f {
		case 7:
			if p.sps == nil {
				p.sps = u
			}
			continue
		case 8:
			if p.pps == nil {
				p.pps = u
			}
			continue
		case 9:
			continue
		case 5:
			p.key = true
		}
		p.units = append(p.units, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
		p.units = append(p.units, u...)
	}
	return p
}

// wshFLVVideo is one video tag of an FLV stream, the container a Linux
// computer's encoder writes (screenhost_linux.go) because it says where a
// picture ends: either the decoder's record, or a picture's units each
// after its length.
type wshFLVVideo struct {
	record []byte
	units  []byte
	key    bool
}

// wshFLVMost is the largest tag taken, which is the largest frame the page
// takes: a key frame of the largest picture at the highest bitrate is far
// below it.
const wshFLVMost = 8 << 20

// wshFLVStart reads the stream's own nine bytes and the four that follow.
func wshFLVStart(r io.Reader) error {
	var head [13]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	if head[0] != 'F' || head[1] != 'L' || head[2] != 'V' {
		return errors.New("not an FLV stream")
	}
	if more := int(head[5])<<24 | int(head[6])<<16 | int(head[7])<<8 | int(head[8]); more > 9 {
		if _, err := io.CopyN(io.Discard, r, int64(more-9)); err != nil {
			return err
		}
	}
	return nil
}

// wshFLVNext reads on to the next tag that holds H.264 video; what else
// the stream carries is passed over.
func wshFLVNext(r io.Reader) (wshFLVVideo, error) {
	var head [11]byte
	for {
		if _, err := io.ReadFull(r, head[:]); err != nil {
			return wshFLVVideo{}, err
		}
		n := int(head[1])<<16 | int(head[2])<<8 | int(head[3])
		if n > wshFLVMost {
			return wshFLVVideo{}, errors.New("an FLV tag too long")
		}
		body := make([]byte, n+4)
		if _, err := io.ReadFull(r, body); err != nil {
			return wshFLVVideo{}, err
		}
		body = body[:n]
		if head[0]&0x1f != 9 || n < 5 || body[0]&0x0f != 7 {
			continue
		}
		switch body[1] {
		case 0:
			return wshFLVVideo{record: body[5:]}, nil
		case 1:
			return wshFLVVideo{units: body[5:], key: body[0]>>4 == 1}, nil
		}
	}
}

// wshPace is Out!'s ScreenEcoPace in short, as the phone's host has it: the
// page acknowledges every picture; with wshFlightMost pictures or a round
// trip's worth of bytes unacknowledged the host stops capturing (nothing is
// dropped, so no key frame is needed after), and goes on once they land; the
// bitrate follows what the road delivers, up to the page's.
type wshPace struct {
	flight      []wshFlown
	sent, acked uint32
	flightBytes int64
	held        bool
	busy        bool
	rate        int // bits a second
	ceiling     int // bits a second, the page's
	minRTT      time.Duration
	minRTTAt    time.Time
	srtt        time.Duration
	windowAt    time.Time
	windowAcked int64
	windowSent  int64
	cutAt       time.Time
}

type wshFlown struct {
	seq   uint32
	bytes int64
	at    time.Time
}

func newWshPace(kbps int) *wshPace {
	p := &wshPace{ceiling: kbps * 1000, minRTT: -1}
	p.rate = min(p.ceiling, wshRateStart)
	return p
}

// room is the bytes the road holds for one round trip and a little more, at
// the bitrate now.
func (p *wshPace) room() int64 {
	rtt := p.minRTT
	if rtt < 0 {
		rtt = 250 * time.Millisecond
	}
	return max(32_000, int64(p.rate)/8*int64(rtt+150*time.Millisecond)/int64(time.Second))
}

// sentPicture notes a picture of n bytes put on the wire.
func (p *wshPace) sentPicture(n int, now time.Time) {
	p.sent++
	p.flight = append(p.flight, wshFlown{p.sent, int64(n), now})
	p.flightBytes += int64(n)
	p.windowSent += int64(n)
	if !p.held && (len(p.flight) >= wshFlightMost || p.flightBytes >= p.room()) {
		p.held = true
		p.busy = true
	}
}

// ack notes that the page has every picture up to seq. It returns the new
// bitrate where it changed (else 0), and whether capturing goes on again.
func (p *wshPace) ack(seq uint32, now time.Time) (rate int, resumed bool) {
	if int32(seq-p.acked) <= 0 {
		return 0, false
	}
	p.acked = seq
	sample := time.Duration(-1)
	var bytes int64
	n := 0
	for n < len(p.flight) && int32(p.flight[n].seq-seq) <= 0 {
		f := p.flight[n]
		p.flightBytes -= f.bytes
		p.windowAcked += f.bytes
		if f.seq == seq {
			sample, bytes = now.Sub(f.at), f.bytes
		}
		n++
	}
	p.flight = p.flight[n:]
	if sample >= 0 {
		// Less the time the picture itself takes on the wire (at most
		// half), so a key frame is not taken for a queue.
		wire := time.Duration(bytes * 8 * int64(time.Second) / int64(max(p.rate, wshRateStart)))
		q := sample - min(sample/2, wire)
		if p.srtt == 0 {
			p.srtt = q
		} else {
			p.srtt = (7*p.srtt + q) / 8
		}
		if p.minRTT < 0 || q < p.minRTT || now.Sub(p.minRTTAt) > 10*time.Second {
			p.minRTT, p.minRTTAt = q, now
		}
	}
	rate = p.adapt(now)
	if p.held && len(p.flight) < wshFlightResume && p.flightBytes < p.room()/2 {
		p.held = false
		resumed = true
	}
	return rate, resumed
}

// adapt, every half second: a queue building up cuts the bitrate (no lower
// than what arrived, when the road was full); a clear road under load raises
// it.
func (p *wshPace) adapt(now time.Time) int {
	if p.windowAt.IsZero() {
		p.windowAt = now
		return 0
	}
	span := now.Sub(p.windowAt)
	if span < 500*time.Millisecond {
		return 0
	}
	delivered := p.windowAcked * 8 * int64(time.Second) / int64(span)
	offered := p.windowSent * 8 * int64(time.Second) / int64(span)
	full := p.busy || offered > int64(p.rate)*4/10
	p.windowAt, p.windowAcked, p.windowSent, p.busy = now, 0, 0, p.held
	queue := p.srtt - max(0, p.minRTT)
	next := int64(p.rate)
	if queue > max(100*time.Millisecond, p.minRTT/2) && now.Sub(p.cutAt) > max(2*p.srtt, 500*time.Millisecond) {
		next = int64(p.rate) * 3 / 4
		if full && delivered > next {
			next = min(int64(p.rate), delivered)
		}
		next = max(wshRateLeast, next)
		p.cutAt = now
	} else if queue < 50*time.Millisecond && full {
		// Up by a quarter on a road with no queue at all (a LAN), a tenth
		// otherwise.
		step := int64(110)
		if queue < 20*time.Millisecond {
			step = 125
		}
		next = int64(p.rate)*step/100 + 1
	}
	next = min(next, int64(p.ceiling))
	diff := next - int64(p.rate)
	if diff < 0 {
		diff = -diff
	}
	if diff*20 < int64(p.rate) {
		return 0
	}
	p.rate = int(next)
	return p.rate
}

// setCeiling takes the page's new most. It returns the new bitrate where
// that lowered it (else 0).
func (p *wshPace) setCeiling(kbps int) int {
	p.ceiling = kbps * 1000
	if p.rate > p.ceiling {
		p.rate = p.ceiling
		return p.rate
	}
	return 0
}

// wshKey is a Windows virtual key and whether it is one of the extended
// keys (the arrows and their block, the right-hand modifiers, the numeric
// pad's Enter and slash).
type wshKey struct {
	vk  uint16
	ext bool
}

// wshKeys is the Mac virtual key code the page sends -> the Windows key.
// Command acts as Control, as copy and paste expect, and as it does on a
// phone.
var wshKeys = func() [0x80]wshKey {
	var t [0x80]wshKey
	plain := map[int]uint16{
		0x00: 'A', 0x01: 'S', 0x02: 'D', 0x03: 'F', 0x04: 'H', 0x05: 'G', 0x06: 'Z', 0x07: 'X',
		0x08: 'C', 0x09: 'V', 0x0a: 0xe2, 0x0b: 'B', 0x0c: 'Q', 0x0d: 'W', 0x0e: 'E', 0x0f: 'R', 0x10: 'Y',
		0x11: 'T', 0x12: '1', 0x13: '2', 0x14: '3', 0x15: '4', 0x16: '6', 0x17: '5', 0x18: 0xbb,
		0x19: '9', 0x1a: '7', 0x1b: 0xbd, 0x1c: '8', 0x1d: '0', 0x1e: 0xdd, 0x1f: 'O', 0x20: 'U',
		0x21: 0xdb, 0x22: 'I', 0x23: 'P', 0x24: 0x0d, 0x25: 'L', 0x26: 'J', 0x27: 0xde, 0x28: 'K',
		0x29: 0xba, 0x2a: 0xdc, 0x2b: 0xbc, 0x2c: 0xbf, 0x2d: 'N', 0x2e: 'M', 0x2f: 0xbe, 0x30: 0x09,
		0x31: 0x20, 0x32: 0xc0, 0x33: 0x08, 0x35: 0x1b,
		0x37: 0xa2, 0x38: 0xa0, 0x39: 0x14, 0x3a: 0xa4, 0x3b: 0xa2, 0x3c: 0xa1,
		0x41: 0x6e, 0x43: 0x6a, 0x45: 0x6b, 0x4e: 0x6d, 0x51: 0xbb,
		0x52: 0x60, 0x53: 0x61, 0x54: 0x62, 0x55: 0x63, 0x56: 0x64, 0x57: 0x65, 0x58: 0x66, 0x59: 0x67,
		0x5b: 0x68, 0x5c: 0x69,
		0x7a: 0x70, 0x78: 0x71, 0x63: 0x72, 0x76: 0x73, 0x60: 0x74, 0x61: 0x75, 0x62: 0x76, 0x64: 0x77,
		0x65: 0x78, 0x6d: 0x79, 0x67: 0x7a, 0x6f: 0x7b,
	}
	extended := map[int]uint16{
		0x36: 0xa3, 0x3d: 0xa5, 0x3e: 0xa3,
		0x4b: 0x6f, 0x4c: 0x0d,
		0x72: 0x2d, 0x73: 0x24, 0x74: 0x21, 0x75: 0x2e, 0x77: 0x23, 0x79: 0x22,
		0x7b: 0x25, 0x7c: 0x27, 0x7d: 0x28, 0x7e: 0x26,
	}
	for mac, vk := range plain {
		t[mac] = wshKey{vk: vk}
	}
	for mac, vk := range extended {
		t[mac] = wshKey{vk: vk, ext: true}
	}
	return t
}()

// wshToNV12 turns rows y0..y1 (y0 even) of a top-down BGRA picture into
// NV12: full-size luma, then one U and V pair for every two by two. Video
// range; BT.709 for a picture 1280 across or more, BT.601 below, which is
// what a decoder takes a stream that does not say to be.
func wshToNV12(bgra []byte, w, h, y0, y1 int, nv12 []byte) {
	hd := w >= 1280
	uv := nv12[w*h:]
	for y := y0; y < y1; y += 2 {
		r0 := bgra[y*w*4:]
		r1 := r0
		if y+1 < h {
			r1 = bgra[(y+1)*w*4:]
		}
		l0 := nv12[y*w:]
		l1 := l0
		if y+1 < h {
			l1 = nv12[(y+1)*w:]
		}
		c := uv[(y/2)*w:]
		for x := 0; x < w; x += 2 {
			x1 := x + 1
			if x1 >= w {
				x1 = x
			}
			var sb, sg, sr int
			for k, px := range [4][]byte{r0[x*4:], r0[x1*4:], r1[x*4:], r1[x1*4:]} {
				b, g, r := int(px[0]), int(px[1]), int(px[2])
				sb, sg, sr = sb+b, sg+g, sr+r
				var l int
				if hd {
					l = (47*r+157*g+16*b+128)>>8 + 16
				} else {
					l = (66*r+129*g+25*b+128)>>8 + 16
				}
				switch k {
				case 0:
					l0[x] = byte(l)
				case 1:
					l0[x1] = byte(l)
				case 2:
					l1[x] = byte(l)
				case 3:
					l1[x1] = byte(l)
				}
			}
			b, g, r := sb>>2, sg>>2, sr>>2
			if hd {
				c[x] = byte((-26*r-87*g+112*b+128)>>8 + 128)
				c[x1] = byte((112*r-102*g-10*b+128)>>8 + 128)
			} else {
				c[x] = byte((-38*r-74*g+112*b+128)>>8 + 128)
				c[x1] = byte((112*r-94*g-18*b+128)>>8 + 128)
			}
		}
	}
}
