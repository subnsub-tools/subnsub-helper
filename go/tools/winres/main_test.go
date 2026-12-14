package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var sizes = []string{"16", "20", "24", "32", "40", "48", "64", "256"}

func pictures(t *testing.T) [][]byte {
	t.Helper()
	var out [][]byte
	for _, n := range sizes {
		b, err := os.ReadFile(filepath.Join("..", "..", "icon", n+".png"))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

// A Windows program linked with the object carries the icon and the version,
// at the addresses its directory gives: read back the way Windows does.
func TestALinkedProgramCarriesThem(t *testing.T) {
	if testing.Short() {
		t.Skip("links two programs")
	}
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			obj, err := object(arch, "2026.12.14.8", "subnsub-helper.exe", pictures(t))
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			write := func(name, text string) {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			write("go.mod", "module x\n\ngo 1.21\n")
			write("main.go", "package main\n\nfunc main() { println(1) }\n")
			write("rsrc_windows_"+arch+".syso", string(obj))
			cmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", "x.exe", ".")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH="+arch, "CGO_ENABLED=0", "GOFLAGS=", "GOWORK=off")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			f, err := pe.Open(filepath.Join(dir, "x.exe"))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			s := f.Section(".rsrc")
			if s == nil {
				t.Fatal("no .rsrc")
			}
			data, err := s.Data()
			if err != nil {
				t.Fatal(err)
			}
			dd := f.OptionalHeader.(*pe.OptionalHeader64).DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE]
			if dd.VirtualAddress != s.VirtualAddress {
				t.Fatalf("the program's resources are said to be at %#x, and are at %#x", dd.VirtualAddress, s.VirtualAddress)
			}
			got := leaves(t, data, s.VirtualAddress)
			if len(got[rtIcon]) != len(sizes) || len(got[rtGroupIcon]) != 1 || len(got[rtVersion]) != 1 {
				t.Fatalf("pictures %d, icons %d, versions %d", len(got[rtIcon]), len(got[rtGroupIcon]), len(got[rtVersion]))
			}
			list := got[rtGroupIcon][0]
			if n := int(binary.LittleEndian.Uint16(list[4:])); n != len(sizes) || len(list) != 6+14*n {
				t.Fatalf("an icon of %d pictures in %d bytes", n, len(list))
			}
			for i, p := range got[rtIcon] {
				e := list[6+14*i:]
				if int(binary.LittleEndian.Uint32(e[8:])) != len(p) || int(binary.LittleEndian.Uint16(e[12:])) != i+1 {
					t.Errorf("picture %d is not the one the icon lists", i+1)
				}
				if isPNG := bytes.HasPrefix(p, []byte("\x89PNG")); isPNG != (e[0] == 0) {
					t.Errorf("picture %d of %d pixels: png %v", i+1, e[0], isPNG)
				}
			}
			ver := got[rtVersion][0]
			if int(binary.LittleEndian.Uint16(ver)) != len(ver) {
				t.Errorf("the version says %d bytes and has %d", binary.LittleEndian.Uint16(ver), len(ver))
			}
			for _, want := range []string{company, product, "2026.12.14.8", "subnsub-helper.exe"} {
				if !bytes.Contains(ver, utf16z(want)) {
					t.Errorf("the version does not say %q", want)
				}
			}
		})
	}
}

// leaves walks the directory and returns each type's data.
func leaves(t *testing.T, sect []byte, base uint32) map[uint32][][]byte {
	t.Helper()
	le := binary.LittleEndian
	out := map[uint32][][]byte{}
	var walk func(at, kind uint32, depth int)
	walk = func(at, kind uint32, depth int) {
		n := int(le.Uint16(sect[at+12:])) + int(le.Uint16(sect[at+14:]))
		last := int64(-1)
		for i := 0; i < n; i++ {
			e := sect[int(at)+16+8*i:]
			id, to := le.Uint32(e), le.Uint32(e[4:])
			if int64(id) <= last {
				t.Fatalf("the numbers of a directory are not in order: %d after %d", id, last)
			}
			last = int64(id)
			k := kind
			if depth == 0 {
				k = id
			}
			if to&(1<<31) != 0 {
				walk(to&^(1<<31), k, depth+1)
				continue
			}
			addr, size := le.Uint32(sect[to:]), le.Uint32(sect[to+4:])
			off := addr - base
			if uint64(off)+uint64(size) > uint64(len(sect)) {
				t.Fatalf("type %d: %d bytes at %#x are not in the section", k, size, addr)
			}
			out[k] = append(out[k], sect[off:off+size])
		}
	}
	walk(0, 0, 0)
	return out
}

func TestWhatIsRefused(t *testing.T) {
	pics := pictures(t)
	for name, c := range map[string]struct {
		arch, version string
		pics          [][]byte
		say           string
	}{
		"a machine Windows is not built for": {"386", "2026.12.14.8", pics, "no Windows build"},
		"a version of another shape":         {"amd64", "1.2", pics, "YYYY.MM.DD.N"},
		"no picture":                         {"amd64", "2026.12.14.8", nil, "no picture"},
		"not a picture":                      {"amd64", "2026.12.14.8", [][]byte{[]byte("not a picture")}, "png"},
	} {
		if _, err := object(c.arch, c.version, "x.exe", c.pics); err == nil || !strings.Contains(err.Error(), c.say) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
