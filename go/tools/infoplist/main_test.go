package main

import (
	"bytes"
	"crypto/sha256"
	"debug/macho"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

const testPlist = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.test</string></dict></plist>
`

// buildDarwin links a small program for macOS the way build.sh links the
// helper, with this test's own toolchain.
func buildDarwin(t *testing.T, arch string, ldflags ...string) []byte {
	t.Helper()
	dir := t.TempDir()
	src := "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"hello\") }\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module hello\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "hello")
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		goBin += ".exe"
	}
	ld := "-s -w"
	if len(ldflags) > 0 {
		ld = ldflags[0]
	}
	cmd := exec.Command(goBin, "build", "-trimpath", "-buildvcs=false", "-ldflags="+ld, "-o", bin, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=darwin", "GOARCH="+arch, "CGO_ENABLED=0", "GOFLAGS=", "GOTOOLCHAIN=local")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pagesHashed says whether the binary's code directory holds the SHA-256
// of every page below its code limit; false where it has no signature.
func pagesHashed(t *testing.T, b []byte) bool {
	t.Helper()
	f, err := macho.NewFile(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range f.Loads {
		raw := l.Raw()
		if binary.LittleEndian.Uint32(raw) != lcCodeSignature {
			continue
		}
		off := int(binary.LittleEndian.Uint32(raw[8:]))
		be := binary.BigEndian
		sb := b[off:]
		for i := 0; i < int(be.Uint32(sb[8:])); i++ {
			if be.Uint32(sb[12+8*i:]) != csSlotCodeDir {
				continue
			}
			cd := sb[be.Uint32(sb[16+8*i:]):]
			hashOff, n, limit, page := int(be.Uint32(cd[16:])), int(be.Uint32(cd[28:])), int(be.Uint32(cd[32:])), 1<<cd[39]
			for p := 0; p < n; p++ {
				h := sha256.Sum256(b[p*page : min((p+1)*page, limit)])
				if !bytes.Equal(cd[hashOff+32*p:hashOff+32*p+32], h[:]) {
					return false
				}
			}
			return true
		}
	}
	return false
}

func TestEmbed(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			in := buildDarwin(t, arch)
			signed := arch == "arm64" // the linker signs arm64 ad hoc, not amd64
			if pagesHashed(t, in) != signed {
				t.Fatalf("as linked: page hashes match = %v, want %v", !signed, signed)
			}
			out, changed, err := embed(in, []byte(testPlist))
			if err != nil || !changed {
				t.Fatalf("embed: changed=%v err=%v", changed, err)
			}
			if len(out) != len(in) {
				t.Fatalf("size changed: %d -> %d", len(in), len(out))
			}
			fi, _ := macho.NewFile(bytes.NewReader(in))
			fo, err := macho.NewFile(bytes.NewReader(out))
			if err != nil {
				t.Fatal(err)
			}
			s := fo.Section("__info_plist")
			if s == nil || s.Seg != "__TEXT" {
				t.Fatalf("no __TEXT,__info_plist: %+v", s)
			}
			got, err := s.Data()
			if err != nil || string(got) != testPlist {
				t.Fatalf("section holds %q (%v)", got, err)
			}
			text := fo.Segment("__TEXT")
			if s.Addr < text.Addr || s.Addr+s.Size > text.Addr+text.Memsz || s.Addr-text.Addr != uint64(s.Offset) {
				t.Fatalf("section at %#x (+%d), file %#x, outside __TEXT %#x+%d", s.Addr, s.Size, s.Offset, text.Addr, text.Memsz)
			}
			if fo.Sections[0] != s {
				t.Fatalf("the first section is %q, not the Info.plist", fo.Sections[0].Name)
			}
			if len(fo.Sections) != len(fi.Sections)+1 || len(fo.Loads) != len(fi.Loads) {
				t.Fatalf("sections %d -> %d, loads %d -> %d", len(fi.Sections), len(fo.Sections), len(fi.Loads), len(fo.Loads))
			}
			for i, a := range fi.Sections {
				b := fo.Sections[i+1]
				if a.Name != b.Name || a.Seg != b.Seg || a.Addr != b.Addr || a.Size != b.Size || a.Offset != b.Offset || a.Flags != b.Flags {
					t.Fatalf("section %s,%s moved: %+v -> %+v", a.Seg, a.Name, a.SectionHeader, b.SectionHeader)
				}
				if s.Offset+uint32(s.Size) > a.Offset && a.Offset != 0 && a.Size > 0 && a.Flags&0xff != 1 {
					t.Fatalf("the Info.plist overlaps %s", a.Name)
				}
			}
			for _, seg := range fi.Loads {
				if sg, ok := seg.(*macho.Segment); ok {
					o := fo.Segment(sg.Name)
					if o == nil || o.Addr != sg.Addr || o.Memsz != sg.Memsz || o.Offset != sg.Offset || o.Filesz != sg.Filesz {
						t.Fatalf("segment %s changed", sg.Name)
					}
				}
			}
			// A symbol defined in a section names the same section after.
			if fi.Symtab != nil {
				for i, a := range fi.Symtab.Syms {
					b := fo.Symtab.Syms[i]
					want := a.Sect
					if a.Sect != 0 {
						want = a.Sect + 1
					}
					if a.Name != b.Name || a.Value != b.Value || b.Sect != want {
						t.Fatalf("symbol %s: section %d -> %d, value %#x -> %#x", a.Name, a.Sect, b.Sect, a.Value, b.Value)
					}
					if b.Sect != 0 && fo.Sections[b.Sect-1].Name != fi.Sections[a.Sect-1].Name {
						t.Fatalf("symbol %s now in %s, was in %s", a.Name, fo.Sections[b.Sect-1].Name, fi.Sections[a.Sect-1].Name)
					}
				}
			}
			// Between the load commands and the signature, only the
			// Info.plist's bytes differ.
			hdr := headerSize + int(binary.LittleEndian.Uint32(out[20:]))
			sigAt := len(in)
			for _, l := range fo.Loads {
				if raw := l.Raw(); binary.LittleEndian.Uint32(raw) == lcCodeSignature {
					sigAt = int(binary.LittleEndian.Uint32(raw[8:]))
				}
			}
			symLo, symHi := 0, 0 // the symbol table's section numbers move up
			if fi.Symtab != nil {
				symLo = int(fi.Symtab.Symoff)
				symHi = symLo + nlistSize*int(fi.Symtab.Nsyms)
			}
			for i := hdr; i < sigAt; i++ {
				inPlist := i >= int(s.Offset) && i < int(s.Offset)+int(s.Size)
				inSyms := i >= symLo && i < symHi && (i-symLo)%nlistSize == 5
				if in[i] != out[i] && !inPlist && !inSyms {
					t.Fatalf("byte %#x changed outside the Info.plist", i)
				}
			}
			if pagesHashed(t, out) != signed {
				t.Fatalf("embedded: page hashes match = %v, want %v", !signed, signed)
			}
			if signed {
				broken := bytes.Clone(out)
				broken[int(s.Offset)] ^= 1
				if pagesHashed(t, broken) {
					t.Fatal("the hash check does not see a changed first page")
				}
			}

			again, changed, err := embed(out, []byte(testPlist))
			if err != nil || changed || !bytes.Equal(again, out) {
				t.Fatalf("embedding twice: changed=%v err=%v", changed, err)
			}
			if _, _, err := embed(out, []byte(testPlist+" ")); err == nil {
				t.Fatal("another Info.plist over the first was not refused")
			}
		})
	}
}

// An unstripped binary has symbols in its sections, and they keep pointing
// at the same ones.
func TestEmbedUnstripped(t *testing.T) {
	in := buildDarwin(t, "arm64", "-w")
	out, changed, err := embed(in, []byte(testPlist))
	if err != nil || !changed {
		t.Fatalf("embed: changed=%v err=%v", changed, err)
	}
	fi, _ := macho.NewFile(bytes.NewReader(in))
	fo, err := macho.NewFile(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Symtab == nil || len(fi.Symtab.Syms) < 100 {
		t.Fatal("the unstripped build has no symbol table to check")
	}
	inSect := 0
	for i, a := range fi.Symtab.Syms {
		b := fo.Symtab.Syms[i]
		if a.Sect == 0 {
			continue
		}
		inSect++
		if b.Sect != a.Sect+1 || fo.Sections[b.Sect-1].Name != fi.Sections[a.Sect-1].Name {
			t.Fatalf("symbol %s: section %d (%s) -> %d", a.Name, a.Sect, fi.Sections[a.Sect-1].Name, b.Sect)
		}
	}
	if inSect == 0 {
		t.Fatal("no symbol defined in a section")
	}
	if !pagesHashed(t, out) {
		t.Fatal("page hashes do not match after the symbol table changed")
	}
}

func TestEmbedRefuses(t *testing.T) {
	if _, _, err := embed([]byte("#!/bin/sh\necho hi\n"), []byte(testPlist)); err == nil {
		t.Fatal("a shell script was taken for a Mach-O file")
	}
	in := buildDarwin(t, "amd64")
	if _, _, err := embed(in, bytes.Repeat([]byte("x"), 8192)); err == nil {
		t.Fatal("a plist bigger than the room was not refused")
	}
}

func TestRepoPlist(t *testing.T) {
	b, err := os.ReadFile("../../macos-info.plist")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<key>CFBundleIdentifier</key>", "<string>com.subnsub.helper</string>", "<key>NSLocalNetworkUsageDescription</key>"} {
		if !bytes.Contains(b, []byte(want)) {
			t.Errorf("macos-info.plist lacks %s", want)
		}
	}
	if _, changed, err := embed(buildDarwin(t, "arm64"), b); err != nil || !changed {
		t.Fatalf("embedding macos-info.plist: changed=%v err=%v", changed, err)
	}
}
