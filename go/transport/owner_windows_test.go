//go:build windows

package transport

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A file under the user's own temporary folder is the owner's alone; the
// same file once Everyone may read it is not, and a key kept that way is
// refused as a world-readable one is on Unix.
func TestOwnerOnlyReadsTheAccessList(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := loadOrCreateKey(dir); err != nil {
		t.Fatalf("a key under the temporary folder: %v", err)
	}
	keyFile := filepath.Join(dir, nodeKeyFile)
	fi, err := os.Stat(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if !OwnerOnly(keyFile, fi) {
		t.Fatal("the key file just made is not taken for the owner's alone")
	}
	icacls := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("icacls", append([]string{keyFile}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("icacls %v: %v %s", args, err, out)
		}
	}
	// S-1-1-0 is Everyone, by its number: the name is the system language's.
	icacls("/grant", "*S-1-1-0:R")
	if OwnerOnly(keyFile, fi) {
		t.Fatal("a file Everyone may read was taken for the owner's alone")
	}
	if _, err := loadOrCreateKey(dir); err == nil {
		t.Fatal("a key Everyone may read was accepted")
	}
	icacls("/remove:g", "*S-1-1-0")
	if !OwnerOnly(keyFile, fi) {
		t.Fatal("the grant taken back, the file is still refused")
	}
	if _, err := loadOrCreateKey(dir); err != nil {
		t.Fatalf("the grant taken back: %v", err)
	}
	if OwnerOnly(filepath.Join(dir, "nope"), fi) {
		t.Fatal("a file that is not there is nobody's alone")
	}
}
