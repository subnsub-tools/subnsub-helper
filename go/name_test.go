//go:build unix

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigDirUnderEitherName(t *testing.T) {
	home := t.TempDir()
	cur := filepath.Join(home, ".config", helperName)
	old := filepath.Join(home, ".config", legacyName)
	if got := configDirIn(home); got != cur {
		t.Fatalf("a first install: %s, want %s", got, cur)
	}
	os.MkdirAll(old, 0o700)
	if got := configDirIn(home); got != old {
		t.Fatalf("installed before the rename: %s, want %s", got, old)
	}
	os.MkdirAll(cur, 0o700)
	if got := configDirIn(home); got != cur {
		t.Fatalf("both there: %s, want the new one %s", got, cur)
	}
	// A file under the new name is not a directory to use.
	os.RemoveAll(cur)
	os.WriteFile(cur, nil, 0o600)
	if got := configDirIn(home); got != old {
		t.Fatalf("a file under the new name: %s, want %s", got, old)
	}
}

func TestInstallNameFollowsTheDirectory(t *testing.T) {
	home := t.TempDir()
	setHome(t, home)
	if n := installName(); n != helperName {
		t.Fatalf("a first install is %s", n)
	}
	os.MkdirAll(filepath.Join(home, ".config", legacyName), 0o700)
	if n := installName(); n != legacyName {
		t.Fatalf("an install from before the rename is %s", n)
	}
	unit := filepath.Join(home, ".config", "systemd", "user", legacyName+".service")
	os.MkdirAll(filepath.Dir(unit), 0o700)
	os.WriteFile(unit, []byte("[Unit]\n"), 0o600)
	if p, b := systemdUnit(home); p != unit || string(b) != "[Unit]\n" {
		t.Fatalf("its unit: %q %q", p, b)
	}
}

// The name between the two: a machine installed as subnsub-helper keeps its
// directory and its unit, and the present name's directory wins once
// install.sh has made it.
func TestPriorNameIsAnInstallToo(t *testing.T) {
	home := t.TempDir()
	setHome(t, home)
	prior := filepath.Join(home, ".config", priorName)
	os.MkdirAll(filepath.Join(home, ".config", legacyName), 0o700)
	os.MkdirAll(prior, 0o700)
	if got := configDirIn(home); got != prior {
		t.Fatalf("the two older names there: %s, want the later one %s", got, prior)
	}
	if n := installName(); n != priorName {
		t.Fatalf("an install under the name before is %s", n)
	}
	unit := filepath.Join(home, ".config", "systemd", "user", priorName+".service")
	os.MkdirAll(filepath.Dir(unit), 0o700)
	os.WriteFile(unit, []byte("[Unit]\n"), 0o600)
	if p, _ := systemdUnit(home); p != unit {
		t.Fatalf("its unit: %q", p)
	}
	os.MkdirAll(filepath.Join(home, ".config", helperName), 0o700)
	if n := installName(); n != helperName {
		t.Fatalf("installed again under the present name: %s", n)
	}
}

func TestOwnBinaryName(t *testing.T) {
	for name, want := range map[string]bool{
		"subnsub": true, "subnsub.exe": true, "subnsub-helper": true, "subnsub-helper.exe": true,
		"subnsub-helper-linux-amd64": true, "subnsub-monitor": true,
		"subnsub-telegram": false, "subnsubx": false, "sh": false, "": false,
	} {
		if got := ownBinaryName(name); got != want {
			t.Errorf("%q: %v, want %v", name, got, want)
		}
	}
}

// The shim Windows gets in place of a link names the program beside it, and
// is told from a subnsub.cmd of somebody's own by its first line.
func TestBridgeShim(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, bridgeShim)
	os.WriteFile(p, []byte(bridgeShimText("subnsub-helper.exe")), 0o644)
	if !bridgeShimOurs(p) {
		t.Fatal("its own shim was not known")
	}
	if got, want := bridgeShimText("subnsub-helper.exe"), bridgeShimMark+"\r\n@\"%~dp0subnsub-helper.exe\" %*\r\n"; got != want {
		t.Fatalf("shim %q, want %q", got, want)
	}
	os.WriteFile(p, []byte("@echo off\r\n"), 0o644)
	if bridgeShimOurs(p) {
		t.Fatal("somebody's own subnsub.cmd was taken for the shim")
	}
}

// An installer from before the rename runs the program first and makes its
// directory after, under the name it knows: the directory with the install in
// it is the one, not the empty one of the present name.
func TestConfigDirPrefersTheOneThatHoldsAnInstall(t *testing.T) {
	home := t.TempDir()
	cur := filepath.Join(home, ".config", helperName)
	prior := filepath.Join(home, ".config", priorName)
	os.MkdirAll(cur, 0o700)
	os.WriteFile(filepath.Join(cur, "log"), []byte("x"), 0o600)
	os.MkdirAll(prior, 0o700)
	if got := configDirIn(home); got != cur {
		t.Fatalf("neither holds an install: %s, want the present name's %s", got, cur)
	}
	os.WriteFile(filepath.Join(prior, "manifest"), []byte("INSTALLED_BIN=/x\n"), 0o600)
	if got := configDirIn(home); got != prior {
		t.Fatalf("the install is under the earlier name: %s, want %s", got, prior)
	}
	os.WriteFile(filepath.Join(cur, "token"), []byte("x"), 0o600)
	if got := configDirIn(home); got != cur {
		t.Fatalf("both hold one: %s, want the present name's %s", got, cur)
	}
}

// A link between the program's own names goes with an uninstall; a subnsub
// that points at something else is somebody's own.
func TestOwnLink(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, priorName), []byte("x"), 0o755)
	os.Symlink(priorName, filepath.Join(dir, helperName))
	os.Symlink(filepath.Join(dir, priorName), filepath.Join(dir, legacyName))
	os.Symlink("/opt/other/program", filepath.Join(dir, "theirs"))
	os.Symlink("/opt/other/"+priorName, filepath.Join(dir, "elsewhere"))
	for name, want := range map[string]bool{helperName: true, legacyName: true, "theirs": false, "elsewhere": false, priorName: false, "absent": false} {
		if got := ownLink(filepath.Join(dir, name)); got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}
