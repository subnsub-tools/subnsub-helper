//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A file somebody is reading is replaced once they are done: os.Rename
// alone fails there on Windows.
func TestRenameOverWaitsForAReader(t *testing.T) {
	dir := t.TempDir()
	path, tmp := filepath.Join(dir, "list"), filepath.Join(dir, "list.new")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmp, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err == nil {
		t.Skip("this Windows replaces a file that is open; nothing to wait for")
	}
	go func() {
		time.Sleep(100 * time.Millisecond)
		reader.Close()
	}()
	if err := renameOver(tmp, path); err != nil {
		t.Fatalf("the reader gone after 100 ms, the file was still not replaced: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "new" {
		t.Fatalf("the file holds %q", b)
	}
}
