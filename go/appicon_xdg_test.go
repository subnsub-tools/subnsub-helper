//go:build (linux && !android) || freebsd

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAppIconOnADesktop(t *testing.T) {
	home := scratchHome(t)
	t.Setenv("XDG_DATA_HOME", "")
	sessions := t.TempDir()
	old := appIconDesktops
	appIconDesktops = []string{sessions}
	t.Cleanup(func() { appIconDesktops = old })

	p := filepath.Join(home, ".local/share/icons/hicolor/48x48/apps/subnsub-helper.png")
	if err := appIconEnsure(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("put on a machine without a desktop")
	}
	if err := os.WriteFile(filepath.Join(sessions, "gnome.desktop"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, spoil := range []bool{false, true} {
		if spoil {
			if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := appIconEnsure(); err != nil {
			t.Fatal(err)
		}
		have, err := os.ReadFile(p)
		want, _ := appIcons.ReadFile("icon/48.png")
		if err != nil || string(have) != string(want) {
			t.Fatalf("the picture is not there as it should be: %v", err)
		}
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(p), ".subnsub-*"))
	if len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}
