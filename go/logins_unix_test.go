//go:build linux || darwin

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Only a regular file is read: a pipe where one should be (an
// authorized_keys in someone's home folder) is turned away at once, not
// waited on; nothing in a Photos library is opened, whatever link leads
// there.
func TestLoginsFile(t *testing.T) {
	dir := t.TempDir()
	pipe := filepath.Join(dir, "authorized_keys")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			t.Skip("this user may not make a FIFO here (Android's shell user)")
		}
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, _, err := readHead(pipe, 1<<10); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read a pipe")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waited on a pipe")
	}
	if _, _, err := readHead(dir, 1<<10); err == nil {
		t.Error("read a folder")
	}
	f := filepath.Join(dir, "keys")
	if err := os.WriteFile(f, []byte("ssh-ed25519 AAAA x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _, err := readHead(f, 1<<10); err != nil || string(b) != "ssh-ed25519 AAAA x\n" {
		t.Fatalf("file: %q %v", b, err)
	}
	lib := filepath.Join(dir, "Photos Library.photoslibrary")
	if err := os.Mkdir(lib, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lib, "keys"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(lib, filepath.Join(dir, "home")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(lib, "keys"), filepath.Join(dir, "home", "keys")} {
		if _, _, err := readHead(p, 1<<10); err == nil {
			t.Errorf("read %s", p)
		}
	}
}
