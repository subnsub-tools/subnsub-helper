package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"os"
)

var errNotOpus = errors.New("not Ogg Opus")

// oggToCAF puts a voice message's Opus packets, which Telegram sends in Ogg,
// in a Core Audio file: the same sound, in a box every macOS Out! runs on
// opens. Nothing is decoded.
func oggToCAF(from, to string) error {
	ogg, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	caf, err := remux(ogg)
	if err != nil {
		return err
	}
	tmp := to + ".part"
	if err := os.WriteFile(tmp, caf, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, to)
}

// opusPackets takes the packets out of the pages of one stream, and how many
// samples the whole is, by its last page.
func opusPackets(ogg []byte) (packets [][]byte, samples int64, err error) {
	var open []byte
	for len(ogg) > 0 {
		if len(ogg) < 27 || string(ogg[:4]) != "OggS" {
			return nil, 0, errNotOpus
		}
		granule := int64(binary.LittleEndian.Uint64(ogg[6:14]))
		n := int(ogg[26])
		if len(ogg) < 27+n {
			return nil, 0, errNotOpus
		}
		lacing, body := ogg[27:27+n], ogg[27+n:]
		for _, l := range lacing {
			if len(body) < int(l) {
				return nil, 0, errNotOpus
			}
			open = append(open, body[:l]...)
			body = body[l:]
			if l < 255 {
				packets = append(packets, open)
				open = nil
			}
		}
		if granule >= 0 {
			samples = granule
		}
		ogg = body
	}
	return packets, samples, nil
}

// opusFrames is how many samples at 48 kHz a packet holds, by its first bytes
// (RFC 6716, section 3.1).
func opusFrames(p []byte) int {
	if len(p) == 0 {
		return 0
	}
	config := p[0] >> 3
	var size int
	switch {
	case config < 12:
		size = []int{480, 960, 1920, 2880}[config&3]
	case config < 16:
		size = []int{480, 960}[config&1]
	default:
		size = []int{120, 240, 480, 960}[config&3]
	}
	switch p[0] & 3 {
	case 0:
		return size
	case 1, 2:
		return 2 * size
	}
	if len(p) < 2 {
		return 0
	}
	return int(p[1]&63) * size
}

func remux(ogg []byte) ([]byte, error) {
	packets, samples, err := opusPackets(ogg)
	if err != nil {
		return nil, err
	}
	if len(packets) < 3 || len(packets[0]) < 19 || string(packets[0][:8]) != "OpusHead" {
		return nil, errNotOpus
	}
	channels := packets[0][9]
	skip := int64(binary.LittleEndian.Uint16(packets[0][10:12]))
	packets = packets[2:] // After the head, the tags.
	frames := opusFrames(packets[0])
	same := true
	var total int64
	for _, p := range packets {
		n := opusFrames(p)
		if n == 0 {
			return nil, errNotOpus
		}
		same = same && n == frames
		total += int64(n)
	}
	if !same {
		frames = 0
	}
	if channels < 1 || channels > 2 || total <= skip {
		return nil, errNotOpus
	}
	valid := total - skip
	if samples > skip && samples < total {
		valid = samples - skip
	}

	var table, data bytes.Buffer
	number := func(n int) {
		// The packet table's numbers: seven bits a byte, the highest first.
		var b []byte
		for b = []byte{byte(n & 127)}; n > 127; {
			n >>= 7
			b = append([]byte{byte(n&127) | 128}, b...)
		}
		table.Write(b)
	}
	put := func(w *bytes.Buffer, list ...any) {
		for _, v := range list {
			binary.Write(w, binary.BigEndian, v)
		}
	}
	put(&table, int64(len(packets)), valid, int32(skip), int32(total-skip-valid))
	put(&data, uint32(0)) // The edit count before the sound.
	for _, p := range packets {
		number(len(p))
		if !same {
			number(opusFrames(p))
		}
		data.Write(p)
	}
	var caf bytes.Buffer
	chunk := func(kind string, body []byte) {
		caf.WriteString(kind)
		put(&caf, int64(len(body)))
		caf.Write(body)
	}
	caf.WriteString("caff")
	put(&caf, uint16(1), uint16(0))
	var desc bytes.Buffer
	put(&desc, math.Float64bits(48000))
	desc.WriteString("opus")
	put(&desc, uint32(0), uint32(0), uint32(frames), uint32(channels), uint32(0))
	chunk("desc", desc.Bytes())
	chunk("pakt", table.Bytes())
	chunk("data", data.Bytes())
	return caf.Bytes(), nil
}
