//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func stWrite(t *testing.T, p string, n int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, make([]byte, n), 0o644); err != nil {
		t.Fatal(err)
	}
}

func stWait(t *testing.T, root string) storageStatus {
	t.Helper()
	for i := 0; i < 400; i++ {
		b, code := storageRead(root, "")
		if code != "" {
			t.Fatalf("status: %s", code)
		}
		if st := b.(storageStatus); st.State != "running" {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the scan did not end")
	return storageStatus{}
}

func TestStorageScan(t *testing.T) {
	// The folders here are a few megabytes. On a volume holding more than
	// about 240 GB a folder of 12 MB keeps no list of its own (storageThinDiv),
	// and "inside big" came back empty: the test failed by the disk of the
	// machine it ran on.
	wasSpace := storageSpaceOf
	storageSpaceOf = func(string) (uint64, uint64, bool) { return 0, 0, false }
	t.Cleanup(func() { storageSpaceOf = wasSpace })
	home := t.TempDir()
	setHome(t, home)
	root := filepath.Join(home, "vol")
	stWrite(t, filepath.Join(root, "big/a.mkv"), 9<<20)
	stWrite(t, filepath.Join(root, "big/b.bin"), 3<<20)
	stWrite(t, filepath.Join(root, "small/x.txt"), 4096)
	stWrite(t, filepath.Join(root, "proj/node_modules/m/index.js"), 2<<20)
	stWrite(t, filepath.Join(root, "one.pdf"), 1<<20)
	if err := os.Link(filepath.Join(root, "big/b.bin"), filepath.Join(root, "big/b-again.bin")); err != nil {
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			t.Skip("this user may not make a hard link here (Android's shell user), and the sizes below count one")
		}
		t.Fatal(err)
	}
	if err := os.Symlink("/", filepath.Join(root, "out")); err != nil {
		t.Fatal(err)
	}
	if _, code := storageStart("relative"); code != "bad-path" {
		t.Fatalf("a relative path: %q", code)
	}
	if _, code := storageStart(filepath.Join(root, "none")); code != "not-found" {
		t.Fatalf("a missing folder: %q", code)
	}
	if _, code := storageStart(root); code != "" {
		t.Fatalf("start: %s", code)
	}
	st := stWait(t, root)
	if st.State != "done" {
		t.Fatalf("state %q", st.State)
	}
	if len(st.Rows) < 4 || st.Rows[0].Name != "big" || !st.Rows[0].Dir {
		t.Fatalf("rows: %+v", st.Rows)
	}
	// The second name of b.bin adds nothing, and the link out of the tree is not followed.
	if got := st.Rows[0].Size; got < 12<<20 || got > 13<<20 {
		t.Fatalf("big is %d", got)
	}
	if st.Size > 20<<20 {
		t.Fatalf("the whole is %d: the link was followed", st.Size)
	}
	if st.Cats["movies"] < 9<<20 || st.Cats["dev"] < 2<<20 || st.Cats["docs"] < 1<<20 {
		t.Fatalf("kinds: %+v", st.Cats)
	}
	if len(st.Top) == 0 || filepath.Base(st.Top[0].Path) != "a.mkv" {
		t.Fatalf("largest files: %+v", st.Top)
	}
	b, code := storageRead(root, filepath.Join(root, "big"))
	if code != "" {
		t.Fatal(code)
	}
	if in := b.(storageStatus); len(in.Rows) != 3 || in.Rows[0].Name != "a.mkv" {
		t.Fatalf("inside big: %+v", in.Rows)
	}
	// Too small to matter: listed, with no list of its own.
	for _, r := range st.Rows {
		if r.Name == "small" && r.Open {
			t.Fatal("small keeps a list")
		}
	}
	if _, code := storageRead(root, filepath.Dir(root)); code != "bad-path" {
		t.Fatalf("a folder outside the scan: %q", code)
	}
	if b, _ := storageRead(root, filepath.Join(root, "nope")); !b.(storageStatus).Missing {
		t.Fatal("a folder not there is not said to be missing")
	}
}

func TestStorageStop(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 300; i++ {
		stWrite(t, filepath.Join(root, "d", string(rune('a'+i%26)), "f"+string(rune('a'+i/26))), 10)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &stScan{root: root, start: time.Now(), state: "running", cancel: cancel}
	storageScans.Lock()
	storageScans.m[root] = s
	storageScans.Unlock()
	s.run(ctx)
	if st := stWait(t, root); st.State != "stopped" {
		t.Fatalf("state %q", st.State)
	}
}

func TestStorageClean(t *testing.T) {
	home := t.TempDir()
	setHome(t, home)
	cache := filepath.Join(home, ".npm/_cacache")
	stWrite(t, filepath.Join(cache, "content/a"), 1<<20)
	stWrite(t, filepath.Join(cache, "index/b"), 1<<20)
	keep := filepath.Join(home, "keep/file")
	stWrite(t, keep, 10)
	if _, code := storageClean("../../etc"); code != "unknown-item" {
		t.Fatalf("an id that is none of them: %q", code)
	}
	b, code := storageClean("npm")
	if code != "" {
		t.Fatalf("clean: %s", code)
	}
	if c := b.(storageCleaned); c.Freed < 2<<20 || c.Left != 0 {
		t.Fatalf("cleaned: %+v", c)
	}
	if ents, _ := os.ReadDir(cache); len(ents) != 0 {
		t.Fatalf("left in the cache: %d", len(ents))
	}
	if _, err := os.Stat(cache); err != nil {
		t.Fatal("the folder itself went")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("a file outside went")
	}
	// A place that is a link is left alone, and so is what it points at.
	if err := os.Remove(cache); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "keep"), cache); err != nil {
		t.Fatal(err)
	}
	if _, code := storageClean("npm"); code != "not-found" {
		t.Fatalf("a linked place: %q", code)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("the link's target was emptied")
	}
	// One whose real place is outside the home is left alone too.
	out := t.TempDir()
	stWrite(t, filepath.Join(out, "_cacache/x"), 10)
	os.RemoveAll(filepath.Join(home, ".npm"))
	if err := os.Symlink(out, filepath.Join(home, ".npm")); err != nil {
		t.Fatal(err)
	}
	if _, code := storageClean("npm"); code != "not-found" {
		t.Fatalf("a place outside the home: %q", code)
	}
	if _, err := os.Stat(filepath.Join(out, "_cacache/x")); err != nil {
		t.Fatal("a place outside the home was emptied")
	}
}

func TestStorageGlob(t *testing.T) {
	dir := t.TempDir()
	stWrite(t, filepath.Join(dir, "a.deb"), 100)
	stWrite(t, filepath.Join(dir, "lock"), 1)
	stWrite(t, filepath.Join(dir, "partial/b.deb"), 100)
	if _, left, ok := storageEmpty(context.Background(), dir, "", []string{"*.deb"}); !ok || left != 0 {
		t.Fatalf("ok %v left %d", ok, left)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.deb")); err == nil {
		t.Fatal("a.deb stayed")
	}
	if _, err := os.Stat(filepath.Join(dir, "lock")); err != nil {
		t.Fatal("lock went")
	}
	if _, err := os.Stat(filepath.Join(dir, "partial/b.deb")); err != nil {
		t.Fatal("a folder went")
	}
}

func TestStorageKinds(t *testing.T) {
	ex := stExact("/home/u")
	for _, c := range []struct {
		parent     uint8
		path, name string
		want       uint8
	}{
		{stSys, "/var/lib/docker", "docker", stCtr},
		{stOther, "/home/u/app/node_modules", "node_modules", stDev},
		{stDev, "/home/u/app/node_modules/x", "x", stDev},
		{stOther, "/home/u/.cache", ".cache", stCache},
		{stSys, "/usr/local", "local", stApps},
		{stOther, "/home/u/Movies", "Movies", stOther},
	} {
		if got := stDirCat(ex, c.parent, c.path, c.name); got != c.want {
			t.Errorf("%s: %s, want %s", c.path, stCatNames[got], stCatNames[c.want])
		}
	}
	if stExtCat("a.MKV") != stMovies || stExtCat("noext") != stOther || stExtCat(".bashrc") != stOther {
		t.Error("extensions")
	}
	if stStartCat(ex, "/var/lib/docker/overlay2") != stCtr || stStartCat(ex, "/mnt/media") != stOther {
		t.Error("where a walk starts")
	}
}

// storageClean starts a clearing and waits for it, as the page does.
func storageClean(id string) (any, string) {
	if _, code := storageCleanStart(id); code != "" {
		return nil, code
	}
	for {
		b, code := storageCleanRead(id)
		if code != "" {
			return nil, code
		}
		if c := b.(storageCleaned); c.State != "running" {
			return c, ""
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestStorageEmptyTrash(t *testing.T) {
	home := t.TempDir()
	tr := filepath.Join(home, ".local/share/Trash")
	stWrite(t, filepath.Join(tr, "files/a"), 1<<20)
	stWrite(t, filepath.Join(tr, "files/dir/b"), 1<<20)
	stWrite(t, filepath.Join(tr, "info/a.trashinfo"), 10)
	stWrite(t, filepath.Join(tr, "info/dir.trashinfo"), 10)
	stWrite(t, filepath.Join(tr, "info/orphan.trashinfo"), 10)
	freed, left, ok := storageEmptyTrash(context.Background(), tr, home)
	if !ok || left != 0 || freed < 2<<20 {
		t.Fatalf("ok %v left %d freed %d", ok, left, freed)
	}
	for _, d := range []string{"files", "info"} {
		if ents, _ := os.ReadDir(filepath.Join(tr, d)); len(ents) != 0 {
			t.Fatalf("left in %s: %d", d, len(ents))
		}
	}
}

func TestStorageTrashChanged(t *testing.T) {
	home := t.TempDir()
	setHome(t, home)
	t.Setenv("XDG_DATA_HOME", "")
	p := filepath.Join(home, "work/big")
	stWrite(t, p, 100)
	fi, _ := os.Lstat(p)
	if _, code := storageTrash(p, fi.ModTime().Unix()-5, "file"); code != "changed" {
		t.Fatalf("another time: %q", code)
	}
	if _, code := storageTrash(p, fi.ModTime().Unix(), "dir"); code != "changed" {
		t.Fatalf("another kind: %q", code)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("it went")
	}
	if _, code := storageTrash(p, fi.ModTime().Unix(), "file"); code != "" {
		t.Fatalf("trash: %q", code)
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("it stayed")
	}
}

func TestStorageKept(t *testing.T) {
	home := t.TempDir()
	setHome(t, home)
	root := filepath.Join(home, "vol")
	stWrite(t, filepath.Join(root, "a/big"), 3<<20)
	stWrite(t, filepath.Join(root, "b/small"), 1<<20)
	if _, code := storageStart(root); code != "" {
		t.Fatal(code)
	}
	st := stWait(t, root)
	if st.State != "done" || len(st.Rows) != 2 {
		t.Fatalf("scan: %+v", st)
	}
	// A helper that restarted has it from the disk.
	for i := 0; i < 400; i++ {
		if _, err := os.Stat(storageKeptFile(root)); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	storageScans.Lock()
	delete(storageScans.m, root)
	storageScans.Unlock()
	b, code := storageRead(root, "")
	if code != "" {
		t.Fatal(code)
	}
	if k := b.(storageStatus); k.State != "done" || len(k.Rows) != 2 || k.Rows[0].Name != "a" || k.Size != st.Size || k.At != st.At {
		t.Fatalf("kept: %+v", k)
	}
}

func TestStorageGuardAndWait(t *testing.T) {
	home := t.TempDir()
	setHome(t, home)
	root := filepath.Join(home, "vol")
	stWrite(t, filepath.Join(root, "open/f"), 1<<20)
	stWrite(t, filepath.Join(root, "asks/f"), 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &stScan{root: root, start: time.Now(), state: "running", cancel: cancel}
	storageScans.Lock()
	storageScans.m[root] = s
	storageScans.Unlock()
	guard := map[string]bool{filepath.Join(root, "asks"): true}
	fi, _ := os.Lstat(root)
	s.links, s.devs, s.skip, s.exact, s.watch, s.guard, s.thin = map[[2]uint64]struct{}{}, map[uint64]bool{}, nil, map[string]uint8{}, map[string]int{}, guard, 1
	if d, ok := storageDevOf(root); ok {
		s.devs[d] = true
	}
	n := s.walk(ctx, root, "vol", fi, stOther, 0)
	var asks *stNode
	for _, k := range n.Kids {
		if k.Name == "asks" {
			asks = k
		}
	}
	if asks == nil || !asks.Guard || !asks.Denied || asks.Items != 0 || len(s.guarded) != 1 || s.denied.Load() != 0 {
		t.Fatalf("the guarded folder was read: %+v %v", asks, s.guarded)
	}
	if n.Size < 1<<20 || n.Size >= 2<<20 {
		t.Fatalf("size %d", n.Size)
	}
	if len(s.liveRows) != 2 {
		t.Fatalf("live rows: %d", len(s.liveRows))
	}
	storageScans.Lock()
	delete(storageScans.m, root)
	storageScans.Unlock()
}
