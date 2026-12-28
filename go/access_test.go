package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tailscale.com/types/key"
)

// accessStub puts a Mac's answers in place of the system's, with the answer
// file in a directory of the test's own.
func accessStub(t *testing.T, full *bool, guarded func(string) bool) (opened *int) {
	t.Helper()
	home := t.TempDir()
	setHome(t, home)
	t.Setenv("USERPROFILE", home) // os.UserHomeDir on Windows
	t.Setenv("XDG_CONFIG_HOME", "")
	if dir := configDir(); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	oldFull, oldOpen, oldGuarded, oldNamed, oldOn := accessFull, accessOpen, accessGuarded, accessNamed, accessOn
	oldGuide := accessGuide
	accessGuide = func(string) bool { return false }
	n := 0
	accessFull = func() bool { return *full }
	accessOpen = func() string { n++; return "" }
	accessGuarded = guarded
	accessNamed = guarded
	accessOn = true
	accessAskedState.Lock()
	accessAskedState.read, accessAskedState.asked = false, false
	accessAskedState.Unlock()
	t.Cleanup(func() {
		accessFull, accessOpen, accessGuarded, accessNamed, accessOn = oldFull, oldOpen, oldGuarded, oldNamed, oldOn
		accessGuide = oldGuide
		accessAskedState.Lock()
		accessAskedState.read, accessAskedState.asked = false, false
		accessAskedState.Unlock()
	})
	return &n
}

func TestAccessGate(t *testing.T) {
	full := false
	looked := 0
	accessStub(t, &full, func(p string) bool { looked++; return filepath.Base(p) == "Documents" })

	if accessGate("/Users/x/Documents", false) {
		t.Fatal("a page that does not know the offer is not given it")
	}
	if looked != 0 {
		t.Fatal("where the folder leads is not looked up for such a page")
	}
	if !accessGate("/Users/x/Documents", true) {
		t.Fatal("a guarded folder, no Full Disk Access, never asked: the offer")
	}
	if accessGate("/Users/x/code", true) {
		t.Fatal("a folder the system does not guard is read")
	}
	if !accessHold(true) || accessHold(false) {
		t.Fatal("a search holds off the guarded folders for a page that knows the offer, and for no other")
	}
	full = true
	if accessGate("/Users/x/Documents", true) || accessHold(true) {
		t.Fatal("with Full Disk Access there is nothing to offer")
	}
	full = false
	accessSetAsked()
	if accessGate("/Users/x/Documents", true) || accessHold(true) {
		t.Fatal("once answered, the offer is not made again")
	}
	// The answer outlives the process.
	accessAskedState.Lock()
	accessAskedState.read, accessAskedState.asked = false, false
	accessAskedState.Unlock()
	if !accessAsked() {
		t.Fatal("the answer was not kept on disk")
	}
	accessOn = false
	if accessGate("/Users/x/Documents", true) {
		t.Fatal("no offer where the system has no such switch")
	}
}

func TestAccessCommands(t *testing.T) {
	full := false
	opened := accessStub(t, &full, func(string) bool { return true })
	named := new(int)
	take := accessTakeName
	accessTakeName = func() { *named++ }
	t.Cleanup(func() { accessTakeName = take })

	body, code := runAccessCommand("access")
	if b, ok := body.(accessBody); code != "" || !ok || b.Full || b.Asked || b.Name == "" {
		t.Fatalf("access: %+v %q", body, code)
	}
	if accessAsked() {
		t.Fatal("asking how it stands is not an answer")
	}
	body, code = runAccessCommand("access-open")
	if b, ok := body.(accessBody); code != "" || !ok || !b.Asked || *opened != 1 {
		t.Fatalf("access-open: %+v %q opened=%d", body, code, *opened)
	}
	if *named != 1 {
		t.Fatalf("the list was shown before the program had its name: %d", *named)
	}
	full = true
	if b, _ := runAccessCommand("access"); !b.(accessBody).Full {
		t.Fatal("switched on, it is said to be")
	}
	if accessShow(); *named != 1 {
		t.Fatal("a program with the access was renamed, and would have lost it")
	}
	if _, code := runAccessCommand("access-nope"); code != "unknown-op" {
		t.Fatalf("an op it does not have: %q", code)
	}

	accessAskedState.Lock()
	accessAskedState.read, accessAskedState.asked = false, false
	accessAskedState.Unlock()
	os.Remove(accessAskedFile())
	if _, code := runAccessCommand("access-folders"); code != "" || !accessAsked() {
		t.Fatalf("access-folders keeps the answer: %q", code)
	}
	if *opened != 1 {
		t.Fatal("folder by folder opens nothing")
	}

	accessOn = false
	if _, code := runAccessCommand("access"); code != "unsupported" {
		t.Fatalf("off a Mac: %q", code)
	}
}

// A guarded folder is not read while the offer stands: its listing is
// "access-ask", for Files and for Music, and is the folder's own once the
// person has answered.
func TestAccessListings(t *testing.T) {
	full := false
	dir := t.TempDir()
	guardedDir := filepath.Join(dir, "Documents")
	if err := os.MkdirAll(filepath.Join(guardedDir, "inside"), 0o755); err != nil {
		t.Fatal(err)
	}
	accessStub(t, &full, func(p string) bool {
		return p == guardedDir || strings.HasPrefix(p, guardedDir+string(filepath.Separator))
	})

	if _, code := filesListWithin(guardedDir, filesListWait, true); code != "access-ask" {
		t.Fatalf("files list: %q", code)
	}
	if _, code := musicBrowseWithin(guardedDir, musicBrowseWait, true); code != "access-ask" {
		t.Fatalf("music browse: %q", code)
	}
	if b, code := filesListWithin(guardedDir, filesListWait, false); code != "" || len(b.Dirs) != 1 {
		t.Fatalf("a page from before the offer reads it: %q %+v", code, b)
	}
	if b, code := filesListWithin("", filesListWait, true); code != "" || b.Path != "" {
		t.Fatalf("the places are named, not read: %q", code)
	}
	// A search asked to start inside it is not started, and one that walks
	// to it leaves it, and what is in it, unread.
	var peer key.NodePublic
	if _, code := filesStartSearch(peer, nil, "inside", filepath.Join(guardedDir, "inside"), true); code != "access-ask" {
		t.Fatalf("a search inside a guarded folder: %q", code)
	}
	j := &filesJob{hold: true}
	if ents, ok := j.read(guardedDir); ok || ents != nil || len(j.asks) != 1 {
		t.Fatalf("a held search read a guarded folder: %v %v %v", ents, ok, j.asks)
	}
	accessSetAsked()
	if b, code := filesListWithin(guardedDir, filesListWait, true); code != "" || len(b.Dirs) != 1 {
		t.Fatalf("answered, it is read: %q %+v", code, b)
	}
	if _, code := musicBrowseWithin(guardedDir, musicBrowseWait, true); code != "" {
		t.Fatalf("answered, Music reads it: %q", code)
	}
}
