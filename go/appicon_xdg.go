//go:build (linux && !android) || freebsd

package main

import (
	"bytes"
	"embed"
	"os"
	"path/filepath"
)

// The helper's picture on a Linux (or FreeBSD) desktop.
//
// There a program file carries no icon. GNOME's System Monitor looks for one
// in the icon theme, named as the process is, and draws a blank program where
// it finds none. So the company's mark is put into this account's own part of
// the theme under that name. KDE's looks an application up by the name of its
// systemd unit, which would have to start with "app-"; this one's does not.
//
// Only where a desktop is installed: a server has nobody to show it to.

//go:embed icon/32.png icon/48.png icon/256.png
var appIcons embed.FS

// Where the sessions a person can sign in to are listed; replaced in tests.
var appIconDesktops = []string{
	"/usr/share/wayland-sessions", "/usr/share/xsessions",
	"/usr/local/share/wayland-sessions", "/usr/local/share/xsessions",
}

func appIconDesktop() bool {
	for _, d := range appIconDesktops {
		if found, _ := filepath.Glob(filepath.Join(d, "*.desktop")); len(found) > 0 {
			return true
		}
	}
	return false
}

// appIconPut writes the pictures that are not there as they should be, for a
// program of each name.
func appIconPut(data string, names ...string) error {
	for _, size := range []string{"32", "48", "256"} {
		want, err := appIcons.ReadFile("icon/" + size + ".png")
		if err != nil {
			return err
		}
		dir := filepath.Join(data, "icons", "hicolor", size+"x"+size, "apps")
		for _, name := range names {
			p := filepath.Join(dir, name+".png")
			if have, err := os.ReadFile(p); err == nil && bytes.Equal(have, want) {
				continue
			}
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
			f, err := os.CreateTemp(dir, ".subnsub-*")
			if err != nil {
				return err
			}
			_, werr := f.Write(want)
			if werr == nil {
				werr = f.Chmod(0o644)
			}
			if cerr := f.Close(); werr == nil {
				werr = cerr
			}
			if werr == nil {
				werr = renameOver(f.Name(), p)
			}
			if werr != nil {
				os.Remove(f.Name())
				return werr
			}
		}
	}
	return nil
}

func appIconEnsure() error {
	if !appIconDesktop() {
		return nil
	}
	data := os.Getenv("XDG_DATA_HOME")
	if !filepath.IsAbs(data) {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		data = filepath.Join(home, ".local", "share")
	}
	name := helperName
	if self, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(self); err == nil {
			self = real
		}
		// The two names the helper has been installed under, and never
		// another program's.
		if filepath.Base(self) == legacyName {
			name = legacyName
		}
	}
	return appIconPut(data, name, "subnsub-telegram")
}

// startAppIcon: at each start, so that a machine installed before has it
// too. A service that may not write there (a systemd unit without the
// console) leaves it to the next run of install.sh, and says nothing.
func startAppIcon() { go appIconEnsure() }

// runAppIcon is `app-icon`, which install.sh runs.
func runAppIcon([]string) int {
	if err := appIconEnsure(); err != nil {
		warnf("app-icon: %v", err)
		return 1
	}
	return 0
}

func appIconName() string { return "" }
