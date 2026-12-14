package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A table handed out in pieces, as /proc does past a page, is read to its end.
func TestReadSmallToTheEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "table")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skip(err)
	}
	want := strings.Repeat("a", 4096) + "wlan0"
	go func() {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return
		}
		defer f.Close()
		f.WriteString(want[:4096])
		time.Sleep(50 * time.Millisecond)
		f.WriteString(want[4096:])
	}()
	if got, ok := readSmall(path); !ok || got != want {
		t.Fatalf("read %d of %d bytes", len(got), len(want))
	}
}
