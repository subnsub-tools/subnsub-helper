// winres: the icon and the version of a Windows program, as an object file
// the Go linker takes into the .exe.
//
//	winres <amd64|arm64> <YYYY.MM.DD.N> <file name> <out.syso> <png>...
//
// Windows takes a program's icon and the name Task Manager lists it under
// from resources inside the .exe. Go has no way to write them, and links any
// *_windows_<arch>.syso beside the sources instead: build.sh has this make
// one for each Windows build and removes it after. (The Mac's half of the
// same need is tools/infoplist and macapp.)
//
// One section, .rsrc, as the PE format lays it out: a directory by type (the
// pictures, the icon that lists them, the version), by number, by language,
// then the data. The only addresses in it are the data's, four bytes each,
// which the linker fills in.
//
// The result depends on nothing but what is given, so builds stay
// reproducible.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/png"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	company = "SUB&SUB LLC"
	// What Task Manager lists, for the helper and for the parts of it that
	// run as programs of their own.
	product = "SUB&SUB Helper"

	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16
	langEnglish = 0x0409
	codeUnicode = 0x04b0

	symbolStatic = 3
	// .rsrc: initialized data, readable.
	rsrcFlags = 0x40000040
)

// The machine, and its relocation for an address counted from the image's
// start.
var machines = map[string]struct{ machine, reloc uint16 }{
	"amd64": {0x8664, 3}, // IMAGE_REL_AMD64_ADDR32NB
	"arm64": {0xaa64, 2}, // IMAGE_REL_ARM64_ADDR32NB
}

func main() {
	if len(os.Args) < 6 {
		fmt.Fprintln(os.Stderr, "usage: winres <amd64|arm64> <YYYY.MM.DD.N> <file name> <out.syso> <png>...")
		os.Exit(2)
	}
	var pics [][]byte
	for _, p := range os.Args[5:] {
		b, err := os.ReadFile(p)
		if err != nil {
			die(err)
		}
		pics = append(pics, b)
	}
	obj, err := object(os.Args[1], os.Args[2], os.Args[3], pics)
	if err != nil {
		die(err)
	}
	if err := os.WriteFile(os.Args[4], obj, 0o644); err != nil {
		die(err)
	}
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "winres:", err)
	os.Exit(1)
}

// resource is one leaf: its type, its number, its bytes.
type resource struct {
	kind, id uint32
	data     []byte
}

func object(arch, version, file string, pics [][]byte) ([]byte, error) {
	m, ok := machines[arch]
	if !ok {
		return nil, fmt.Errorf("no Windows build for %q", arch)
	}
	ver, err := versionInfo(version, file)
	if err != nil {
		return nil, err
	}
	res, err := icon(pics)
	if err != nil {
		return nil, err
	}
	sect, relocs := section(append(res, resource{rtVersion, 1, ver}))

	const header, sectionHeader, relocSize = 20, 40, 10
	if len(relocs) > 0xffff {
		return nil, errors.New("too many resources")
	}
	dataAt := header + sectionHeader
	relocAt := dataAt + len(sect)
	symbolAt := relocAt + relocSize*len(relocs)

	var b bytes.Buffer
	put := func(v ...any) {
		for _, x := range v {
			binary.Write(&b, binary.LittleEndian, x)
		}
	}
	name := [8]byte{'.', 'r', 's', 'r', 'c'}
	// The file: one section, no time, one symbol.
	put(m.machine, uint16(1), uint32(0), uint32(symbolAt), uint32(1), uint16(0), uint16(0))
	put(name, uint32(0), uint32(0), uint32(len(sect)), uint32(dataAt), uint32(relocAt), uint32(0),
		uint16(len(relocs)), uint16(0), uint32(rsrcFlags))
	b.Write(sect)
	for _, at := range relocs {
		put(at, uint32(0), m.reloc)
	}
	// The section's own symbol, which the addresses are counted from; then
	// the table of long names, empty.
	put(name, uint32(0), int16(1), uint16(0), uint8(symbolStatic), uint8(0))
	put(uint32(4))
	return b.Bytes(), nil
}

// section lays the resources out, which come in order of type and number,
// and says where in it an address goes.
func section(res []resource) (sect []byte, relocs []uint32) {
	const dir, entry, leaf = 16, 8, 16
	var kinds []uint32
	byKind := map[uint32][]resource{}
	for _, r := range res {
		if byKind[r.kind] == nil {
			kinds = append(kinds, r.kind)
		}
		byKind[r.kind] = append(byKind[r.kind], r)
	}
	// The root; a directory for each type; one for each resource, with its
	// one language; the leaves; the data.
	idsAt := dir + entry*len(kinds)
	langsAt := idsAt
	for _, k := range kinds {
		langsAt += dir + entry*len(byKind[k])
	}
	leavesAt := langsAt + (dir+entry)*len(res)
	dataAt := align(leavesAt+leaf*len(res), 8)

	var b bytes.Buffer
	put := func(v ...uint32) {
		for _, x := range v {
			binary.Write(&b, binary.LittleEndian, x)
		}
	}
	directory := func(n int) {
		put(0, 0, 0)                                     // nothing about it, no time, no version
		binary.Write(&b, binary.LittleEndian, uint16(0)) // none by name
		binary.Write(&b, binary.LittleEndian, uint16(n)) // so many by number
	}
	const isDir = 1 << 31
	directory(len(kinds))
	at := idsAt
	for _, k := range kinds {
		put(k, isDir|uint32(at))
		at += dir + entry*len(byKind[k])
	}
	at = langsAt
	for _, k := range kinds {
		directory(len(byKind[k]))
		for _, r := range byKind[k] {
			put(r.id, isDir|uint32(at))
			at += dir + entry
		}
	}
	at = leavesAt
	for range res {
		directory(1)
		put(langEnglish, uint32(at))
		at += leaf
	}
	at = dataAt
	for _, k := range kinds {
		for _, r := range byKind[k] {
			relocs = append(relocs, uint32(b.Len()))
			put(uint32(at), uint32(len(r.data)), 0, 0)
			at = align(at+len(r.data), 8)
		}
	}
	for _, k := range kinds {
		for _, r := range byKind[k] {
			pad(&b, 8)
			b.Write(r.data)
		}
	}
	pad(&b, 8)
	return b.Bytes(), relocs
}

// icon is the pictures, each a resource, and the one that lists them. A
// picture of 256 pixels goes in as the PNG it is; the smaller ones as the
// bitmaps every part of Windows reads.
func icon(pics [][]byte) ([]resource, error) {
	if len(pics) == 0 {
		return nil, errors.New("no picture")
	}
	var out []resource
	var list bytes.Buffer
	put := func(v ...any) {
		for _, x := range v {
			binary.Write(&list, binary.LittleEndian, x)
		}
	}
	put(uint16(0), uint16(1), uint16(len(pics)))
	for i, p := range pics {
		img, err := png.Decode(bytes.NewReader(p))
		if err != nil {
			return nil, err
		}
		n := img.Bounds().Dx()
		if n != img.Bounds().Dy() || n < 1 || n > 256 {
			return nil, fmt.Errorf("a picture of %v: an icon's is square, 256 pixels at most", img.Bounds().Size())
		}
		data := p
		if n < 256 {
			data = bitmap(img)
		}
		put(uint8(n), uint8(n), uint8(0), uint8(0), uint16(1), uint16(32), uint32(len(data)), uint16(i+1)) // 256 is written 0
		out = append(out, resource{rtIcon, uint32(i + 1), data})
	}
	return append(out, resource{rtGroupIcon, 1, list.Bytes()}), nil
}

// bitmap is a picture as an icon holds it: a BITMAPINFOHEADER of twice its
// height, the rows from the bottom up as BGRA, and a mask of one bit a pixel
// that the alpha has made superfluous.
func bitmap(img image.Image) []byte {
	n := img.Bounds().Dx()
	maskRow := align((n+7)/8, 4)
	var b bytes.Buffer
	for _, v := range []any{uint32(40), int32(n), int32(2 * n), uint16(1), uint16(32), uint32(0),
		uint32(n*n*4 + n*maskRow), int32(0), int32(0), uint32(0), uint32(0)} {
		binary.Write(&b, binary.LittleEndian, v)
	}
	mask := make([]byte, n*maskRow)
	for row := 0; row < n; row++ {
		y := n - 1 - row
		for x := 0; x < n; x++ {
			r, g, bl, a := img.At(img.Bounds().Min.X+x, img.Bounds().Min.Y+y).RGBA()
			if a == 0 {
				b.Write([]byte{0, 0, 0, 0})
				mask[row*maskRow+x/8] |= 0x80 >> (x % 8)
				continue
			}
			// RGBA gives the colours times the alpha; a bitmap has them plain.
			plain := func(v uint32) byte { return byte((v*0xffff/a + 0x80) / 0x101) }
			b.Write([]byte{plain(bl), plain(g), plain(r), byte(a >> 8)})
		}
	}
	b.Write(mask)
	return b.Bytes()
}

var versionShape = regexp.MustCompile(`^\d{4}\.\d{2}\.\d{2}\.\d{1,3}$`)

// versionInfo is VS_VERSIONINFO: the version as numbers, then as words.
func versionInfo(version, file string) ([]byte, error) {
	if !versionShape.MatchString(version) {
		return nil, fmt.Errorf("%q is not YYYY.MM.DD.N", version)
	}
	var n [4]uint32
	for i, s := range strings.Split(version, ".") {
		v, err := strconv.ParseUint(s, 10, 16)
		if err != nil {
			return nil, err
		}
		n[i] = uint32(v)
	}
	high, low := n[0]<<16|n[1], n[2]<<16|n[3]
	var fixed bytes.Buffer
	for _, v := range []uint32{0xfeef04bd, 0x10000, high, low, high, low,
		0x3f, 0, 0x40004, 1, 0, 0, 0} { // no flags; for Windows NT; an application
		binary.Write(&fixed, binary.LittleEndian, v)
	}
	var words [][]byte
	for _, s := range [][2]string{
		{"CompanyName", company},
		{"FileDescription", product},
		{"FileVersion", version},
		{"InternalName", strings.TrimSuffix(file, ".exe")},
		{"OriginalFilename", file},
		{"ProductName", product},
		{"ProductVersion", version},
	} {
		v := utf16z(s[1])
		words = append(words, block(s[0], 1, len(v)/2, v))
	}
	table := block(fmt.Sprintf("%04x%04x", langEnglish, codeUnicode), 1, 0, nil, words...)
	lang := binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(nil, langEnglish), codeUnicode)
	return block("VS_VERSION_INFO", 0, fixed.Len(), fixed.Bytes(),
		block("StringFileInfo", 1, 0, nil, table),
		block("VarFileInfo", 1, 0, nil, block("Translation", 0, len(lang), lang))), nil
}

// block is the shape everything in a version has: its length, its value's,
// whether that is text, its name, the value, and the blocks inside it, each
// on a boundary of four bytes.
func block(key string, text uint16, valueLen int, value []byte, inside ...[]byte) []byte {
	var b bytes.Buffer
	b.Write([]byte{0, 0})
	binary.Write(&b, binary.LittleEndian, uint16(valueLen))
	binary.Write(&b, binary.LittleEndian, text)
	b.Write(utf16z(key))
	pad(&b, 4)
	b.Write(value)
	for _, in := range inside {
		pad(&b, 4)
		b.Write(in)
	}
	out := b.Bytes()
	binary.LittleEndian.PutUint16(out, uint16(len(out)))
	return out
}

func utf16z(s string) []byte {
	var b []byte
	for _, u := range append(utf16.Encode([]rune(s)), 0) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

func align(n, to int) int { return (n + to - 1) / to * to }

func pad(b *bytes.Buffer, to int) {
	for b.Len()%to != 0 {
		b.WriteByte(0)
	}
}
