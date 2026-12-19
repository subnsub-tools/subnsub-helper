package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// privateTestAbs is a slash path made absolute on this system: Windows takes
// one only with a drive.
func privateTestAbs(p string) string {
	if runtime.GOOS == "windows" {
		return `C:` + filepath.FromSlash(p)
	}
	return p
}

func TestPrivateNames(t *testing.T) {
	for p, want := range map[string]bool{
		"/Users/x/Pictures/Photos Library.photoslibrary":                                true,
		"/Users/x/Pictures/Photos Library.photoslibrary/originals/A/1.heic":             true,
		"/Users/x/Pictures/PHOTOS LIBRARY.PHOTOSLIBRARY":                                true,
		"/Users/x/Library/Photos/Libraries/Syndication.photoslibrary":                   true,
		"/Users/x/Music/Music/Music Library.musiclibrary/Library.musicdb":               true,
		"/Users/x/Pictures/Photo Booth Library/Pictures/a.jpg":                          true,
		"/Users/x/Pictures/iPhoto Library.photolibrary":                                 true,
		"/Users/x/Pictures/Aperture Library.aplibrary":                                  true,
		"/Users/x/Music/iTunes/Previous iTunes Libraries/iTunes Library 2019-01-01.itl": true,
		"/Users/x/Music/iTunes/iTunes Library":                                          true,
		"/Users/x/Music/iTunes/iTunes Media/Music/a.m4a":                                false,
		"/Users/x/Music/iTunes/iTunes Library.itl":                                      true,
		`D:\Pictures\Old.photoslibrary\Masters`:                                         true,
		"/Users/x/Pictures":                                                             false,
		"/Users/x/Pictures/holiday.jpg":                                                 false,
		"/Users/x/Music/Music/Media.localized/Music/a.m4a":                              false,
		"/Users/x/photoslibrary":                                                        false,
		"/Users/x/Movies/TV/TV Library.tvlibrary":                                       false,
		"/Users/x/Library/Photos":                                                       true,
		"/Users/x/Library/Photos/Libraries/x.plist":                                     true,
		"/Users/x/Pictures/Photos":                                                      false,
		"/Users/x/Library/Mobile Documents/com~apple~CloudDocs/a.txt":                   true,
		"/Users/x/Library/Application Support/CloudDocs/session/db":                     true,
		"/Users/x/Library/Caches/com.apple.Music/x":                                     true,
		"/Users/x/Library/Caches/com.apple.TV":                                          true,
		"/Users/x/Library/Containers/com.apple.photolibraryd/Data":                      true,
		"/Users/x/Library/Caches/com.apple.Safari":                                      false,
		`C:\Users\x\iCloudDrive\a.txt`:                                                  true,
		`C:\Users\x\Pictures\iCloud Photos\a.jpg`:                                       true,
	} {
		if got := privatePath(p); got != want {
			t.Errorf("%q: %v, want %v", p, got, want)
		}
	}
	if !musicSkipDir("Photo Booth Library") || !filesNoDescend("Old.aplibrary") {
		t.Fatal("a walk would go into a library")
	}
	if musicRelOK("a/Music Library.musiclibrary/x.m4a") || !musicRelOK("a/b/x.m4a") {
		t.Fatal("musicRelOK")
	}
	if !privateAt("/Users/x/Library", "Photos") || !privateAt(`C:\Users\x\Library\`, "photos") || privateAt("/Users/x/Pictures", "Photos") || privateAt("", "Photos") {
		t.Fatal("privateAt: Library/Photos")
	}
	if musicRelOK("Library/Photos/a.m4a") || !musicRelOK("Pictures/Photos/a.m4a") {
		t.Fatal("musicRelOK: Library/Photos")
	}
}

// Asked about a library, the page is never offered Full Disk Access.
func TestPrivateIsNotWhyAccessIsOffered(t *testing.T) {
	full := false
	accessStub(t, &full, func(string) bool { return true })
	if !accessGate("/Users/x/Pictures", true) {
		t.Fatal("the stub does not gate")
	}
	if accessGate("/Users/x/Pictures/Photos Library.photoslibrary", true) || accessGate("/Users/x/Music/Music/Music Library.musiclibrary/x", true) {
		t.Fatal("a library made the offer")
	}
}

// A served folder neither lists nor serves a library in it.
func TestPrivateNotServed(t *testing.T) {
	dir := t.TempDir()
	serveMkdir(t, dir, map[string]string{"a.png": "x", "Photos Library.photoslibrary/b.png": "y"})
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	sf := serveFS{root}
	if _, err := sf.Open("Photos Library.photoslibrary/b.png"); err == nil {
		t.Fatal("served from inside a library")
	}
	ents, err := fs.ReadDir(sf, ".")
	if err != nil || len(ents) != 1 || ents[0].Name() != "a.png" {
		t.Fatalf("listed: %v %v", ents, err)
	}
	if serveInside(dir, "Photos Library.photoslibrary/b.png") != "" {
		t.Fatal("a picture inside a library was taken for the folder's")
	}
	var s serveItem
	serveCount(dir, &s, time.Now().Add(time.Minute))
	if s.Files != 1 {
		t.Fatalf("counted %d files", s.Files)
	}
}

// The names alone refuse, with nothing looked at.
func TestPrivateRefusedByName(t *testing.T) {
	for _, p := range []string{privateTestAbs("/nowhere/Photos Library.photoslibrary"), privateTestAbs("/nowhere/Photos Library.photoslibrary/x")} {
		if _, code := musicPathSyntax(p); code != "private" {
			t.Fatalf("%s: %q", p, code)
		}
		if _, code := musicPathArg(p); code != "private" {
			t.Fatalf("%s: %q", p, code)
		}
	}
	if _, code := musicPathSyntax(privateTestAbs("/nowhere/Pictures")); code != "" {
		t.Fatal(code)
	}
	for _, n := range []string{"iTunes Library.itl", "Photos Library.photoslibrary", "Photo Booth Library"} {
		if _, code := filesNameArg(n); code != "private" {
			t.Fatalf("name %q: %q", n, code)
		}
	}
	if _, code := filesNameArg("holiday.jpg"); code != "" {
		t.Fatal(code)
	}
	if _, err := cleanDavURL("https://nas.example/photo/Photos%20Library.photoslibrary/"); musicErrCode(err) != "private" {
		t.Fatalf("dav: %v", err)
	}
	if _, err := cleanDavURL("https://nas.example/music/"); err != nil {
		t.Fatal(err)
	}
	if _, code := storageRootArg(privateTestAbs("/Volumes/x/Old.aplibrary")); code != "private" {
		t.Fatal(code)
	}
	if !fatalFetch("private") {
		t.Fatal("a copy would ask again")
	}
}
