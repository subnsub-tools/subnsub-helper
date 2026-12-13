// infoplist: put an Info.plist into a macOS executable the Go linker built,
// as its section __TEXT,__info_plist.
//
//	infoplist <plist> <binary>...
//
// A program that is not inside an app bundle has an Info.plist only if it
// carries one in that section, and macOS reads some things from nowhere
// else. The helper runs as a LaunchAgent, which macOS does not exempt from
// local network privacy: the first time it connects to a device on the
// local network, macOS asks the person at the Mac whether it may, and gives
// the reason the program's NSLocalNetworkUsageDescription states (Apple's
// TN3179). Apple's linker embeds one with -sectcreate __TEXT __info_plist.
// The Go linker has no such flag, and the releases are cross-compiled on
// Linux with cgo off, so this does it after the link instead.
//
// The Go linker leaves room for the Mach-O header and load commands before
// the first section of __TEXT, most of it zeros. The new section's header
// goes in among the load commands, first among __TEXT's sections (its
// address is below theirs), and its bytes at the end of that room, just
// before the first section. Nothing else moves, so no address in the
// program changes. An arm64 binary carries the linker's ad-hoc signature,
// whose hash of the first page no longer matches: its page hashes are
// computed again, as the linker computed them. A release then signs the
// binary with its certificate (sign-darwin.sh), which replaces that
// signature.
//
// The result depends on nothing but the binary and the plist, so builds
// stay reproducible. A binary that already carries exactly this plist is
// left as it is; one that carries another is refused.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	mhMagic64       = 0xfeedfacf
	lcSegment64     = 0x19
	lcSymtab        = 0x2
	lcDysymtab      = 0xb
	lcCodeSignature = 0x1d
	nlistSize       = 16 // nlist_64
	nTypeMask       = 0x0e
	nSect           = 0x0e
	nStab           = 0xe0
	headerSize      = 32 // mach_header_64
	segmentSize     = 72 // segment_command_64
	sectionSize     = 80 // section_64

	csMagicEmbedded = 0xfade0cc0
	csMagicCodeDir  = 0xfade0c02
	csSlotCodeDir   = 0
	csSlotCMS       = 0x10000
	csAdhoc         = 0x2
	csHashSHA256    = 2

	// roomLeft is what stays free between the load commands and the plist,
	// for a signer that adds a load command: rcodesign gives the amd64
	// binary, which the linker does not sign, an LC_CODE_SIGNATURE.
	roomLeft = 256
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: infoplist <plist> <binary>...")
		os.Exit(2)
	}
	plist, err := os.ReadFile(os.Args[1])
	if err != nil {
		die(err.Error())
	}
	if !bytes.HasPrefix(plist, []byte("<?xml")) || !bytes.Contains(plist, []byte("<plist")) {
		die(os.Args[1] + ": not an XML property list")
	}
	for _, path := range os.Args[2:] {
		b, err := os.ReadFile(path)
		if err != nil {
			die(err.Error())
		}
		out, changed, err := embed(b, plist)
		if err != nil {
			die(path + ": " + err.Error())
		}
		if !changed {
			fmt.Printf("%s: already carries this Info.plist\n", path)
			continue
		}
		if err := replace(path, out); err != nil {
			die(err.Error())
		}
		fmt.Printf("%s: Info.plist embedded (%d bytes)\n", path, len(plist))
	}
}

func die(msg string) {
	fmt.Fprintln(os.Stderr, "infoplist: "+msg)
	os.Exit(1)
}

// replace writes b over path through a file beside it, keeping its mode.
func replace(path string, b []byte) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".infoplist-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(st.Mode().Perm()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func zerofill(flags uint32) bool {
	switch flags & 0xff {
	case 0x1, 0xc, 0x12: // S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL
		return true
	}
	return false
}

// embed returns b with plist as its __TEXT,__info_plist, and whether that
// changed anything.
func embed(b, plist []byte) ([]byte, bool, error) {
	le := binary.LittleEndian
	if len(b) < headerSize || le.Uint32(b) != mhMagic64 {
		return nil, false, errors.New("not a 64-bit Mach-O file")
	}
	ncmds := int(le.Uint32(b[16:]))
	sizeofcmds := int(le.Uint32(b[20:]))
	end := headerSize + sizeofcmds
	if end > len(b) {
		return nil, false, errors.New("load commands run past the end of the file")
	}
	text := -1
	var textAddr, textOff uint64
	first := uint64(len(b))
	sigOff, sigSize := -1, 0
	symOff, nsyms := 0, 0
	off := headerSize
	for i := 0; i < ncmds; i++ {
		if off+8 > end {
			return nil, false, errors.New("load commands run past sizeofcmds")
		}
		cmd, size := le.Uint32(b[off:]), int(le.Uint32(b[off+4:]))
		if size < 8 || off+size > end {
			return nil, false, fmt.Errorf("load command %d has a bad size", i)
		}
		switch cmd {
		case lcSegment64:
			if size < segmentSize {
				return nil, false, fmt.Errorf("load command %d is too short for a segment", i)
			}
			seg := cstr(b[off+8 : off+24])
			nsects := int(le.Uint32(b[off+64:]))
			if segmentSize+sectionSize*nsects != size {
				return nil, false, fmt.Errorf("segment %s: %d sections do not fill %d bytes", seg, nsects, size)
			}
			for s := 0; s < nsects; s++ {
				so := off + segmentSize + sectionSize*s
				name := cstr(b[so : so+16])
				sz := le.Uint64(b[so+40:])
				fo, flags := uint64(le.Uint32(b[so+48:])), le.Uint32(b[so+64:])
				if seg == "__TEXT" && name == "__info_plist" {
					if sz <= uint64(len(b)) && fo <= uint64(len(b))-sz && bytes.Equal(b[fo:fo+sz], plist) {
						return b, false, nil
					}
					return nil, false, errors.New("already carries another Info.plist")
				}
				if !zerofill(flags) && sz > 0 && fo > 0 && fo < first {
					first = fo
				}
			}
			if seg == "__TEXT" {
				text = off
				textAddr = le.Uint64(b[off+24:])
				textOff = le.Uint64(b[off+40:])
			}
		case lcCodeSignature:
			if size < 16 {
				return nil, false, errors.New("LC_CODE_SIGNATURE is too short")
			}
			sigOff, sigSize = int(le.Uint32(b[off+8:])), int(le.Uint32(b[off+12:]))
		case lcSymtab:
			if size < 24 {
				return nil, false, errors.New("LC_SYMTAB is too short")
			}
			symOff, nsyms = int(le.Uint32(b[off+8:])), int(le.Uint32(b[off+12:]))
			if symOff < 0 || nsyms < 0 || symOff > len(b) || nsyms > (len(b)-symOff)/nlistSize {
				return nil, false, errors.New("the symbol table lies outside the file")
			}
		case lcDysymtab:
			// Local relocations name sections by number, which the new
			// section would shift. The Go linker writes none.
			if size < 80 {
				return nil, false, errors.New("LC_DYSYMTAB is too short")
			}
			if le.Uint32(b[off+76:]) != 0 {
				return nil, false, errors.New("has local relocations, which number the sections")
			}
		}
		off += size
	}
	if off != end {
		return nil, false, errors.New("load commands do not add up to sizeofcmds")
	}
	if text < 0 {
		return nil, false, errors.New("no __TEXT segment")
	}
	if textOff != 0 {
		return nil, false, errors.New("__TEXT does not begin the file")
	}
	if first == uint64(len(b)) || uint64(len(plist)) > first {
		return nil, false, errors.New("no section to put the Info.plist before")
	}
	data := int((first - uint64(len(plist))) &^ 15)
	newEnd := end + sectionSize
	if newEnd+roomLeft > data {
		return nil, false, fmt.Errorf("%d bytes free before the first section, %d needed", int(first)-end, sectionSize+roomLeft+len(plist))
	}
	for _, c := range b[end:first] {
		if c != 0 {
			return nil, false, errors.New("the room before the first section is not empty")
		}
	}

	out := bytes.Clone(b)
	at := text + segmentSize
	copy(out[at+sectionSize:newEnd], b[at:end])
	sect := out[at : at+sectionSize]
	clear(sect)
	copy(sect[0:16], "__info_plist")
	copy(sect[16:32], "__TEXT")
	le.PutUint64(sect[32:], textAddr+uint64(data))
	le.PutUint64(sect[40:], uint64(len(plist)))
	le.PutUint32(sect[48:], uint32(data))
	le.PutUint32(out[text+4:], le.Uint32(b[text+4:])+sectionSize)
	le.PutUint32(out[text+64:], le.Uint32(b[text+64:])+1)
	le.PutUint32(out[20:], uint32(sizeofcmds+sectionSize))
	copy(out[data:], plist)

	// Sections are numbered from 1 across all segments, in load command
	// order, and a symbol defined in a section names it by that number: the
	// new first section moves every other one up by one.
	for i := 0; i < nsyms; i++ {
		e := out[symOff+nlistSize*i:]
		typ, sect := e[4], e[5]
		if sect == 0 || (typ&nStab == 0 && typ&nTypeMask != nSect) {
			continue
		}
		if sect == 255 {
			return nil, false, errors.New("too many sections to add one")
		}
		e[5] = sect + 1
	}

	if sigOff >= 0 {
		if err := rehash(out, sigOff, sigSize); err != nil {
			return nil, false, err
		}
	}
	return out, true, nil
}

// rehash computes again the page hashes of the ad-hoc signature at
// b[off:off+size], the one the Go linker writes for arm64. A signature made
// with a certificate is refused: its hashes are signed, and the binary is
// to be signed again after the Info.plist goes in.
func rehash(b []byte, off, size int) error {
	be := binary.BigEndian
	if off < 0 || size < 12 || off+size > len(b) {
		return errors.New("code signature lies outside the file")
	}
	sb := b[off : off+size]
	if be.Uint32(sb) != csMagicEmbedded {
		return errors.New("code signature is not an embedded signature")
	}
	count := int(be.Uint32(sb[8:]))
	if 12+8*count > len(sb) {
		return errors.New("code signature index runs past its end")
	}
	found := false
	for i := 0; i < count; i++ {
		typ, bo := be.Uint32(sb[12+8*i:]), int(be.Uint32(sb[16+8*i:]))
		if bo+8 > len(sb) {
			return errors.New("code signature blob lies outside it")
		}
		if typ == csSlotCMS && be.Uint32(sb[bo+4:]) > 8 {
			return errors.New("signed with a certificate: embed the Info.plist before signing")
		}
		if typ != csSlotCodeDir {
			continue
		}
		if bo+8 > len(sb) || be.Uint32(sb[bo:]) != csMagicCodeDir {
			return errors.New("code directory is malformed")
		}
		cdLen := int(be.Uint32(sb[bo+4:]))
		if cdLen < 44 || cdLen > len(sb)-bo {
			return errors.New("code directory length is out of bounds")
		}
		cd := sb[bo : bo+cdLen]
		flags := be.Uint32(cd[12:])
		hashOff := int(be.Uint32(cd[16:]))
		nCode := int(be.Uint32(cd[28:]))
		limit := int(be.Uint32(cd[32:]))
		hashSize, hashType, pageLog := int(cd[36]), cd[37], cd[39]
		if flags&csAdhoc == 0 {
			return errors.New("code signature is not ad-hoc: embed the Info.plist before signing")
		}
		if hashType != csHashSHA256 || hashSize != sha256.Size || pageLog == 0 || pageLog > 16 {
			return errors.New("code directory does not hash SHA-256 pages")
		}
		page := 1 << pageLog
		// The linker hashes every page up to the signature, and puts the
		// hashes after the directory's header.
		if limit != off || nCode < 1 || nCode != (limit+page-1)/page || hashOff < 44 || hashOff > len(cd) || hashSize*nCode > len(cd)-hashOff {
			return errors.New("code directory does not cover the file as expected")
		}
		for p := 0; p < nCode; p++ {
			lo, hi := p*page, min((p+1)*page, limit)
			h := sha256.Sum256(b[lo:hi])
			copy(cd[hashOff+hashSize*p:], h[:])
		}
		found = true
	}
	if !found {
		return errors.New("code signature has no code directory")
	}
	return nil
}
