package transport

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Android's shell user may not make a hard link: the key is kept all the same,
// read back as it was made, and one already there is taken and not replaced.
func TestKeyWithoutHardLinks(t *testing.T) {
	was := hardLink
	defer func() { hardLink = was }()
	hardLink = func(from, to string) error {
		return &os.LinkError{Op: "link", Old: from, New: to, Err: syscall.EACCES}
	}
	dir := filepath.Join(t.TempDir(), "state")
	made, err := loadOrCreateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	again, err := loadOrCreateKey(dir)
	if err != nil || !again.Equal(made) {
		t.Fatalf("read back another key (%v)", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Fatalf("%d files left, want the key alone", len(left))
	}
	// the other process's key lands between the look and the rename
	race := filepath.Join(t.TempDir(), "state")
	hardLink = func(from, to string) error {
		b, _ := made.MarshalText()
		if err := os.WriteFile(to, append(b, 10), 0o600); err != nil {
			t.Fatal(err)
		}
		return syscall.EACCES
	}
	won, err := loadOrCreateKey(race)
	if err != nil || !won.Equal(made) {
		t.Fatalf("the key that was there first was not taken (%v)", err)
	}
	if left, _ := os.ReadDir(race); len(left) != 1 {
		t.Fatalf("%d files left, want the key alone", len(left))
	}
}
