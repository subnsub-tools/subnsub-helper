package main

// history_backup_file.go — the file a day of History is kept in
// (history_backup.go): a zip of what the day held, inside a second zip that is
// encrypted when a backup is.
//
// The outer one is WinZip's AES (AE-2, AES-256), which 7-Zip, Keka, WinZip and
// the like open with the password; the inner one keeps the files' names and
// sizes out of sight, which that format alone would leave readable. Both kinds
// of encryption are this one format: with "Managed by Out!" the password is 32
// random bytes in hex, so the format's own 1000 rounds of PBKDF2 do not matter
// there; with a password of the owner's they do, which is why a short one is
// not taken (hbackPasswordMin).
//
// A copy's formats are a binary property list out writes ([[String: Data]]).
// The two functions at the end read that one shape and write it, so that a
// day's text can be read in its file, and a picture is a picture there and is
// not kept twice.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	sealSaltLen = 16
	sealCheck   = 2
	sealAuth    = 10
	sealRounds  = 1000
	// The zip here is the plain kind: no part of it reaches 4 GiB.
	sealMost = 4<<30 - 1<<20
)

var errSealPassword = errors.New("the password does not open it")

// sealKeys derives the two keys and the two bytes a wrong password is told by.
func sealKeys(password string, salt []byte) (block cipher.Block, mac hash.Hash, check []byte, err error) {
	k, err := pbkdf2.Key(sha1.New, password, salt, sealRounds, 2*32+sealCheck)
	if err != nil {
		return nil, nil, nil, err
	}
	block, err = aes.NewCipher(k[:32])
	if err != nil {
		return nil, nil, nil, err
	}
	return block, hmac.New(sha1.New, k[32:64]), k[64:], nil
}

// sealXOR runs AES in WinZip's counter mode over p, which starts at off in the
// file: the counter is the block's number from 1, its lowest byte first.
func sealXOR(block cipher.Block, p []byte, off int64) {
	var ctr, pad [aes.BlockSize]byte
	for len(p) > 0 {
		binary.LittleEndian.PutUint64(ctr[:8], uint64(off/aes.BlockSize)+1)
		block.Encrypt(pad[:], ctr[:])
		from := int(off % aes.BlockSize)
		n := subtle.XORBytes(p, p, pad[from:])
		p = p[n:]
		off += int64(n)
	}
}

// sealWriter writes one file, name, into an encrypted zip at f, as it comes.
type sealWriter struct {
	f     io.WriteSeeker
	name  string
	at    time.Time
	block cipher.Block
	mac   hash.Hash
	size  int64
	buf   []byte
}

func newSealWriter(f io.WriteSeeker, name, password string, at time.Time) (*sealWriter, error) {
	salt := make([]byte, sealSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	block, mac, check, err := sealKeys(password, salt)
	if err != nil {
		return nil, err
	}
	w := &sealWriter{f: f, name: name, at: at, block: block, mac: mac, buf: make([]byte, 0, 64<<10)}
	if _, err := f.Write(w.header(false)); err != nil {
		return nil, err
	}
	_, err = f.Write(append(salt, check...))
	return w, err
}

// header is the file's local header, or its entry in the directory at the end.
func (w *sealWriter) header(directory bool) []byte {
	le := binary.LittleEndian
	var b []byte
	if directory {
		b = le.AppendUint32(b, 0x02014b50)
		b = le.AppendUint16(b, 3<<8|51) // Made on Unix, by the version it needs.
	} else {
		b = le.AppendUint32(b, 0x04034b50)
	}
	b = le.AppendUint16(b, 51)
	b = le.AppendUint16(b, 1|1<<11) // Encrypted; the name is UTF-8.
	b = le.AppendUint16(b, 99)
	b = le.AppendUint16(b, uint16(w.at.Hour()<<11|w.at.Minute()<<5|w.at.Second()/2))
	b = le.AppendUint16(b, uint16(max(w.at.Year()-1980, 0)<<9|int(w.at.Month())<<5|w.at.Day()))
	b = le.AppendUint32(b, 0) // AE-2 keeps no CRC: it would say something of what is inside.
	b = le.AppendUint32(b, uint32(sealSaltLen+sealCheck+w.size+sealAuth))
	b = le.AppendUint32(b, uint32(w.size))
	b = le.AppendUint16(b, uint16(len(w.name)))
	b = le.AppendUint16(b, 11)
	if directory {
		b = le.AppendUint16(b, 0) // No comment, the first disk, a binary file.
		b = le.AppendUint16(b, 0)
		b = le.AppendUint16(b, 0)
		b = le.AppendUint32(b, 0o100600<<16)
		b = le.AppendUint32(b, 0)
	}
	b = append(b, w.name...)
	b = le.AppendUint16(b, 0x9901)
	b = le.AppendUint16(b, 7)
	b = le.AppendUint16(b, 2)
	b = append(b, 'A', 'E', 3)
	return le.AppendUint16(b, 0) // Stored: what is inside is a zip already.
}

func (w *sealWriter) Write(p []byte) (int, error) {
	if w.size+int64(len(p)) > sealMost {
		return 0, errors.New("too large for a plain zip")
	}
	done := 0
	for len(p) > 0 {
		b := append(w.buf[:0], p[:min(len(p), cap(w.buf))]...)
		sealXOR(w.block, b, w.size)
		w.mac.Write(b)
		n, err := w.f.Write(b)
		w.size += int64(n)
		done += n
		if err != nil {
			return done, err
		}
		p = p[n:]
	}
	return done, nil
}

// Close writes the check over all of it, the directory, and the sizes the
// header could not know when it was written.
func (w *sealWriter) Close() error {
	if _, err := w.f.Write(w.mac.Sum(nil)[:sealAuth]); err != nil {
		return err
	}
	start, err := w.f.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	le := binary.LittleEndian
	entry := w.header(true)
	end := le.AppendUint32(nil, 0x06054b50)
	end = le.AppendUint32(end, 0)
	end = le.AppendUint16(end, 1)
	end = le.AppendUint16(end, 1)
	end = le.AppendUint32(end, uint32(len(entry)))
	end = le.AppendUint32(end, uint32(start))
	end = le.AppendUint16(end, 0)
	if _, err := w.f.Write(append(entry, end...)); err != nil {
		return err
	}
	if _, err := w.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := w.f.Write(w.header(false)); err != nil {
		return err
	}
	_, err = w.f.Seek(0, io.SeekEnd)
	return err
}

// sealReader is the file inside one of those zips, readable at any place.
type sealReader struct {
	f     io.ReaderAt
	start int64
	size  int64
	block cipher.Block
}

func (r *sealReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("bad offset")
	}
	if off >= r.size {
		return 0, io.EOF
	}
	short := false
	if int64(len(p)) > r.size-off {
		p, short = p[:r.size-off], true
	}
	n, err := r.f.ReadAt(p, r.start+off)
	sealXOR(r.block, p[:n], off)
	if err == nil && short {
		err = io.EOF
	}
	return n, err
}

// openSeal opens what newSealWriter wrote, once all of it has been checked
// against its own code: a file changed on its way is not read.
func openSeal(f *os.File, password string) (*sealReader, error) {
	bad := errors.New("not a backup this can read")
	le := binary.LittleEndian
	h := make([]byte, 30)
	if _, err := f.ReadAt(h, 0); err != nil || le.Uint32(h) != 0x04034b50 || le.Uint16(h[6:])&1 == 0 || le.Uint16(h[8:]) != 99 {
		return nil, bad
	}
	packed, size := int64(le.Uint32(h[18:])), int64(le.Uint32(h[22:]))
	start := 30 + int64(le.Uint16(h[26:])) + int64(le.Uint16(h[28:]))
	if size <= 0 || packed != size+sealSaltLen+sealCheck+sealAuth {
		return nil, bad
	}
	head := make([]byte, sealSaltLen+sealCheck)
	if _, err := f.ReadAt(head, start); err != nil {
		return nil, bad
	}
	block, mac, check, err := sealKeys(password, head[:sealSaltLen])
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(check, head[sealSaltLen:]) != 1 {
		return nil, errSealPassword
	}
	start += sealSaltLen + sealCheck
	if _, err := io.Copy(mac, io.NewSectionReader(f, start, size)); err != nil {
		return nil, err
	}
	code := make([]byte, sealAuth)
	if _, err := f.ReadAt(code, start+size); err != nil {
		return nil, bad
	}
	if subtle.ConstantTimeCompare(code, mac.Sum(nil)[:sealAuth]) != 1 {
		// Two bytes are all a password is told by: one in 65536 wrong ones passes them.
		return nil, errSealPassword
	}
	return &sealReader{f: f, start: start, size: size, block: block}, nil
}

// ── a copy's formats ─────────────────────────────────────────────────────

// clipFormats reads a copy's formats: for each thing copied, its types and
// their bytes. Nil for anything that is not that.
func clipFormats(b []byte) []map[string][]byte {
	if len(b) < 8+32 || string(b[:8]) != "bplist00" {
		return nil
	}
	tail := b[len(b)-32:]
	offSize, refSize := int(tail[6]), int(tail[7])
	count, top := binary.BigEndian.Uint64(tail[8:]), binary.BigEndian.Uint64(tail[16:])
	table := binary.BigEndian.Uint64(tail[24:])
	body := uint64(len(b) - 32)
	if offSize < 1 || offSize > 8 || refSize < 1 || refSize > 8 || count == 0 || count > 1<<20 || top >= count ||
		table < 8 || table > body || count*uint64(offSize) > body-table {
		return nil
	}
	number := func(p []byte) uint64 {
		var n uint64
		for _, c := range p {
			n = n<<8 | uint64(c)
		}
		return n
	}
	// object is what is at an index: its kind, how many it has, and where they begin.
	object := func(i uint64) (kind byte, n, at uint64, ok bool) {
		if i >= count {
			return 0, 0, 0, false
		}
		p := table + i*uint64(offSize)
		at = number(b[p : p+uint64(offSize)])
		if at < 8 || at >= table {
			return 0, 0, 0, false
		}
		kind, n = b[at]>>4, uint64(b[at]&15)
		at++
		if n == 15 && (kind == 4 || kind == 5 || kind == 6 || kind == 10 || kind == 13) {
			if at >= table || b[at]>>4 != 1 || b[at]&15 > 3 {
				return 0, 0, 0, false
			}
			w := uint64(1) << (b[at] & 15)
			if w > table-at-1 {
				return 0, 0, 0, false
			}
			n = number(b[at+1 : at+1+w])
			at += 1 + w
		}
		// Never past the objects, whatever the count says.
		width := map[byte]uint64{4: 1, 5: 1, 6: 2, 10: uint64(refSize), 13: 2 * uint64(refSize)}[kind]
		return kind, n, at, width > 0 && n <= (table-at)/width
	}
	ref := func(at, i uint64) uint64 {
		p := at + i*uint64(refSize)
		return number(b[p : p+uint64(refSize)])
	}
	kind, n, at, ok := object(top)
	if !ok || kind != 10 || n > 1<<16 {
		return nil
	}
	var out []map[string][]byte
	for i := uint64(0); i < n; i++ {
		kind, m, dict, ok := object(ref(at, i))
		if !ok || kind != 13 || m > 1<<12 {
			return nil
		}
		values := map[string][]byte{}
		for j := uint64(0); j < m; j++ {
			kk, kn, ka, ok1 := object(ref(dict, j))
			vk, vn, va, ok2 := object(ref(dict, m+j))
			if !ok1 || !ok2 || vk != 4 {
				return nil
			}
			switch kk {
			case 5:
				values[string(b[ka:ka+kn])] = b[va : va+vn]
			case 6:
				u := make([]uint16, kn)
				for x := range u {
					u[x] = binary.BigEndian.Uint16(b[ka+2*uint64(x):])
				}
				values[string(utf16.Decode(u))] = b[va : va+vn]
			default:
				return nil
			}
		}
		out = append(out, values)
	}
	return out
}

// clipFormatsWrite is a copy's formats in the same shape, as clipFormats reads
// them and out does.
func clipFormatsWrite(things []map[string][]byte) []byte {
	be := binary.BigEndian
	sized := func(marker byte, n int) []byte {
		if n < 15 {
			return []byte{marker<<4 | byte(n)}
		}
		return be.AppendUint32([]byte{marker<<4 | 15, 0x12}, uint32(n))
	}
	b := []byte("bplist00")
	var at []int
	add := func(p ...[]byte) {
		at = append(at, len(b))
		for _, x := range p {
			b = append(b, x...)
		}
	}
	// The array, then the things, each dictionary followed by its types and
	// their bytes. A reference is four bytes.
	next := 1
	var refs []byte
	for _, values := range things {
		refs = be.AppendUint32(refs, uint32(next))
		next += 1 + 2*len(values)
	}
	add(sized(10, len(things)), refs)
	next = 1
	for _, values := range things {
		types := slices.Sorted(maps.Keys(values))
		n := len(types)
		refs = nil
		for i := range 2 * n {
			refs = be.AppendUint32(refs, uint32(next+1+i))
		}
		next += 1 + 2*n
		add(sized(13, n), refs)
		for _, t := range types {
			if strings.IndexFunc(t, func(r rune) bool { return r > '~' }) < 0 {
				add(sized(5, len(t)), []byte(t))
				continue
			}
			u := utf16.Encode([]rune(t))
			var wide []byte
			for _, c := range u {
				wide = be.AppendUint16(wide, c)
			}
			add(sized(6, len(u)), wide)
		}
		for _, t := range types {
			add(sized(4, len(values[t])), values[t])
		}
	}
	table := len(b)
	for _, o := range at {
		b = be.AppendUint32(b, uint32(o))
	}
	b = append(b, 0, 0, 0, 0, 0, 0, 4, 4)
	b = be.AppendUint64(b, uint64(len(at)))
	b = be.AppendUint64(b, 0)
	return be.AppendUint64(b, uint64(table))
}
