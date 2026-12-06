//go:build linux || darwin

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A library is named in the listing of the folder around it, and nothing
// goes inside it: not a listing, an open, a search, a copy's walk, nor a
// link that leads there.
func TestPrivateLibrariesAreNotOpened(t *testing.T) {
	f := newFilesFixture(t)
	lib := filepath.Join(f.home, "Pictures", "Photos Library.photoslibrary")
	inside := filepath.Join(lib, "originals", "report-secret.jpg")
	writeFile(t, inside, []byte("a photo"))
	writeFile(t, filepath.Join(f.home, "Pictures", "Photo Booth Library", "report-booth.jpg"), []byte("a photo"))
	writeFile(t, filepath.Join(f.home, "Music", "Music", "Music Library.musiclibrary", "Library.musicdb"), []byte("db"))
	if err := os.MkdirAll(filepath.Join(f.home, "Desktop"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(f.home, "Desktop", "pics")
	if err := os.Symlink(lib, link); err != nil {
		t.Fatal(err)
	}

	r := f.command(t, f.peer, "list", map[string]string{"path": filepath.Join(f.home, "Pictures")})
	var b filesListBody
	json.Unmarshal([]byte(r.Out), &b)
	var dirs []string
	for _, d := range b.Dirs {
		dirs = append(dirs, d.N)
	}
	if r.Code != 0 || strings.Join(dirs, ",") != "Photo Booth Library,Photos Library.photoslibrary" {
		t.Fatalf("Pictures: %+v %v", r, dirs)
	}
	for _, p := range []string{lib, filepath.Join(lib, "originals"), link, filepath.Join(link, "originals")} {
		if r := f.command(t, f.peer, "list", map[string]string{"path": p}); r.Error != "private" {
			t.Fatalf("list %s: %+v", p, r)
		}
	}
	for _, p := range []string{inside, filepath.Join(link, "originals", "report-secret.jpg")} {
		if r := f.command(t, f.peer, "open", map[string]string{"path": p}); r.Error != "private" {
			t.Fatalf("open %s: %+v", p, r)
		}
	}
	if r := f.command(t, f.peer, "search", map[string]string{"q": "report", "in": lib}); r.Error != "private" {
		t.Fatalf("search in the library: %+v", r)
	}
	got, _ := f.search(t, "report", f.home)
	for _, g := range got {
		if strings.Contains(g, "secret") || strings.Contains(g, "booth") {
			t.Fatalf("a search went into a library: %v", got)
		}
	}
	names, _, p := f.walk(t, filepath.Join(f.home, "Pictures"))
	for _, n := range names {
		if strings.Contains(n, "Library") {
			t.Fatalf("a copy's walk took in a library: %v", names)
		}
	}
	if p.Odd < 2 {
		t.Fatalf("the walk did not say what it left: %+v", p)
	}
	if r := f.command(t, f.peer, "walk", map[string]string{"in": lib}); r.Error != "private" {
		t.Fatalf("walk of the library: %+v", r)
	}
}

// Storage names a library and does not count what it holds, a scan does not
// start in one, and emptying the Trash leaves one there.
func TestPrivateStorage(t *testing.T) {
	home := t.TempDir()
	setHome(t, home)
	root := filepath.Join(home, "vol")
	stWrite(t, filepath.Join(root, "open/f"), 1<<20)
	stWrite(t, filepath.Join(root, "Photos Library.photoslibrary/originals/a.heic"), 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &stScan{root: root, start: time.Now(), state: "running", cancel: cancel}
	fi, _ := os.Lstat(root)
	s.links, s.devs, s.exact, s.watch, s.guard, s.thin = map[[2]uint64]struct{}{}, map[uint64]bool{}, map[string]uint8{}, map[string]int{}, map[string]bool{}, 1
	if d, ok := storageDevOf(root); ok {
		s.devs[d] = true
	}
	n := s.walk(ctx, root, "vol", fi, stOther, 0)
	var lib *stNode
	for _, k := range n.Kids {
		if strings.HasSuffix(k.Name, ".photoslibrary") {
			lib = k
		}
	}
	if lib == nil || !lib.Private || lib.Denied || lib.Items != 0 || len(lib.Kids) != 0 || s.denied.Load() != 0 {
		t.Fatalf("the library: %+v", lib)
	}
	if n.Size >= 2<<20 {
		t.Fatalf("what the library holds was counted: %d", n.Size)
	}

	trash := filepath.Join(home, "trash")
	stWrite(t, filepath.Join(trash, "old.txt"), 4096)
	stWrite(t, filepath.Join(trash, "box/Old.photoslibrary/a.heic"), 4096)
	r, err := os.OpenRoot(trash)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, foreign := storageDuIn(r, "box", 0, false); !foreign {
		t.Fatal("a folder holding a library would be removed")
	}
	if _, foreign := storageDuIn(r, "old.txt", 0, false); foreign {
		t.Fatal("a plain file was held back")
	}
	// Removed entry by entry: the library and the folder holding it stay.
	stWrite(t, filepath.Join(trash, "box/a.txt"), 4096)
	if err := storageRemoveIn(r, "box"); err == nil {
		t.Fatal("said to be gone")
	}
	if _, err := os.Stat(filepath.Join(trash, "box/Old.photoslibrary/a.heic")); err != nil {
		t.Fatal("the library was removed")
	}
	if _, err := os.Stat(filepath.Join(trash, "box/a.txt")); !os.IsNotExist(err) {
		t.Fatal("what was beside it stayed")
	}
	if err := storageRemoveIn(r, "old.txt"); err != nil {
		t.Fatal(err)
	}
	// A whole iTunes database file is neither counted nor listed.
	stWrite(t, filepath.Join(root, "iTunes Library.itl"), 1<<20)
	s2 := &stScan{root: root, start: time.Now(), state: "running", cancel: cancel}
	s2.links, s2.devs, s2.exact, s2.watch, s2.guard, s2.thin = map[[2]uint64]struct{}{}, map[uint64]bool{}, map[string]uint8{}, map[string]int{}, map[string]bool{}, 1
	if d, ok := storageDevOf(root); ok {
		s2.devs[d] = true
	}
	n2 := s2.walk(ctx, root, "vol", fi, stOther, 0)
	for _, k := range n2.Kids {
		if strings.HasSuffix(k.Name, ".itl") {
			t.Fatal("the iTunes library file was listed")
		}
	}
	if _, code := storageStartAs(filepath.Join(root, "Photos Library.photoslibrary"), true); code != "private" {
		t.Fatalf("a scan of the library: %q", code)
	}
}

// A link outside the folders macOS guards that leads to a library is not
// what Full Disk Access is offered for.
func TestPrivateLinkIsNotWhyAccessIsOffered(t *testing.T) {
	dir := t.TempDir()
	lib := filepath.Join(dir, "Pictures", "Photos Library.photoslibrary")
	if err := os.MkdirAll(lib, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "code"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "code", "pics")
	if err := os.Symlink(lib, link); err != nil {
		t.Fatal(err)
	}
	full := false
	accessStub(t, &full, func(p string) bool {
		return musicLinksInto(p, func(x string) bool { return strings.Contains(x, string(filepath.Separator)+"Pictures") })
	})
	if !accessGate(filepath.Join(dir, "Pictures"), true) {
		t.Fatal("the stub does not gate")
	}
	if accessGate(link, true) || accessGate(filepath.Join(link, "x"), true) {
		t.Fatal("a link into a library made the offer")
	}
	if !privateIn(link) || privateIn(filepath.Join(dir, "code")) {
		t.Fatal("privateIn")
	}
}
