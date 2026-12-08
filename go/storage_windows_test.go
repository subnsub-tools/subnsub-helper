//go:build windows

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A scan of a folder on Windows: files and folders are counted, a junction
// is not gone into, a folder inside is read by its path, and the volumes
// name the system's drive.
func TestWindowsStorageScan(t *testing.T) {
	// What a scan keeps goes to a home of the test's own, not the account's.
	setHome(t, t.TempDir())
	vols := storageVolumes()
	if len(vols) == 0 || vols[0].Path != winSystemRoot() || vols[0].Total == 0 || vols[0].Free > vols[0].Total {
		t.Fatalf("volumes: %+v", vols)
	}
	if d, ok := storageDevOf(vols[0].Path); !ok || d == 0 {
		t.Fatalf("the volume's number: %v %v", d, ok)
	}
	base := t.TempDir()
	root := filepath.Join(base, "root")
	out := filepath.Join(base, "elsewhere")
	for _, d := range []string{filepath.Join(root, "a", "b"), out} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p string, n int) {
		if err := os.WriteFile(p, make([]byte, n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "one.bin"), 1000)
	write(filepath.Join(root, "a", "two.bin"), 2000)
	write(filepath.Join(root, "a", "b", "three.mp4"), 4000)
	write(filepath.Join(out, "far.bin"), 50000)
	// A junction needs no right a link does.
	if b, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(root, "jump"), out).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, b)
	}
	if _, code := storageStart(root); code != "" {
		t.Fatalf("scan: %q", code)
	}
	var st storageStatus
	deadline := time.Now().Add(30 * time.Second)
	for {
		res, code := storageRead(root, "")
		if code != "" {
			t.Fatalf("status: %q", code)
		}
		b, _ := json.Marshal(res)
		st = storageStatus{}
		json.Unmarshal(b, &st)
		if st.State != "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the scan did not end")
		}
		time.Sleep(50 * time.Millisecond)
	}
	b, _ := json.Marshal(st)
	// The junction is an entry of no size, and what it leads to is not counted.
	if st.State != "done" || st.Bytes != 7000 || st.Files != 4 {
		t.Fatalf("the scan: %s", b)
	}
	for _, r := range st.Rows {
		if r.Name == "jump" && (r.Size != 0 || r.Dir) {
			t.Errorf("the junction: %+v", r)
		}
	}
	res, code := storageRead(root, filepath.Join(root, "a"))
	if code != "" {
		t.Fatalf("a folder inside: %q", code)
	}
	b, _ = json.Marshal(res)
	var in storageStatus
	json.Unmarshal(b, &in)
	// A folder this small is kept as one figure, without what is inside it.
	if in.Size != 6000 || in.Items != 3 {
		t.Fatalf("inside a: %s", b)
	}
	if !storageUnder(`C:\`, `C:\Users`) || storageUnder(`C:\Users`, `C:\Usersx`) || !storageUnder(`C:\Users`, `C:\Users\a`) {
		t.Error("storageUnder on drive paths")
	}
}
