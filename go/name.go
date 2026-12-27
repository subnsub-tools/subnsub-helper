package main

/* ── the program's name, and the ones it had ──

   2026-12-27 it became subnsub: the command, the binary, a new install's
   directory under ~/.config and its service, and the published files. Until
   then it was subnsub-helper, and until 2026-11-06 subnsub-monitor. The
   dashboard and the relay are still Monitor.

   A machine installed before keeps the names it was installed under until it
   is installed again: the binary at ~/.local/bin/subnsub-helper (or
   subnsub-monitor), the directory of that name under ~/.config, and
   <name>.service / /etc/init.d/<name>. An update replaces the file in place
   and changes none of that, so this build runs from any of the three, and
   never moves an install's directory itself: only install.sh does, with the
   service stopped. What such a machine gains at once is the command: a
   subnsub link beside the binary (bridgeOldNames).

   What does not change with the name, because two versions have to agree on
   it or a system keeps permissions under it: the salts tailnet.go and
   econ.go derive keys with, the domain the adapter feed is signed under
   (adapterfeed.go), the wire's own words (helper_version, the kind "helper"
   of a process), the socket's marker (sock_linux.go), and on a Mac the
   signing identifiers, the launchd label and the app the service is listed
   under (appicon_darwin.go). */

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	helperName = "subnsub"
	priorName  = "subnsub-helper"  // 2026-11-06 to 2026-12-27
	legacyName = "subnsub-monitor" // until 2026-11-06
)

// macAppFolder is, on a Mac, the folder in Application Support that holds
// the app the service is listed under (appicon_darwin.go). With the app's
// identifier, its file and the program in it, it keeps the name the app was
// signed and notarized under (macapp.sh).
const macAppFolder = "subnsub-helper"

// installNames are the names an install may go by, the present one first.
var installNames = []string{helperName, priorName, legacyName}

// oldInstallName: one of the names an install from before goes by.
func oldInstallName(n string) bool { return n == priorName || n == legacyName }

// ownBinaryName: a file name the installed binary may have, under any of the
// names (and what the old ones were followed by: a platform, .exe).
func ownBinaryName(base string) bool {
	return base == helperName || base == helperName+".exe" ||
		strings.HasPrefix(base, priorName) || strings.HasPrefix(base, legacyName)
}

// configDirIn is the install's directory under home: of the names' directories
// that are there, the first that holds an install, the present name before
// the older ones; else the first that is there at all; else the present
// name's (a first install, which install.sh makes).
//
// Holding an install comes before being there: an installer from before
// 2026-12-27 runs this program once to see that it runs, and only then makes
// the directory it writes to, under the name it knows. A directory this
// program made for itself in that first run (the log, on Windows) must not
// take the place of the one the token and the keys then went into.
func configDirIn(home string) string {
	first := ""
	for _, n := range installNames {
		d := filepath.Join(home, ".config", n)
		if st, err := os.Stat(d); err != nil || !st.IsDir() {
			continue
		}
		if configDirHolds(d) {
			return d
		}
		if first == "" {
			first = d
		}
	}
	if first != "" {
		return first
	}
	return filepath.Join(home, ".config", helperName)
}

// configDirHolds: the directory is an install's: what the installers write
// (manifest, token), or the identity this program made on its first report.
func configDirHolds(dir string) bool {
	for _, f := range []string{"manifest", "token", "agent-id"} {
		if st, err := os.Stat(filepath.Join(dir, f)); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

// installName is the name this install's own things go by: an older one on
// a machine installed under it and not since.
func installName() string {
	if dir := configDir(); dir != "" && oldInstallName(filepath.Base(dir)) {
		return filepath.Base(dir)
	}
	return helperName
}

// systemdUnit is this install's user unit, under any of the names, and its
// text; "" where there is none (not a systemd install).
func systemdUnit(home string) (string, []byte) {
	for _, n := range append([]string{installName()}, installNames...) {
		p := filepath.Join(home, ".config", "systemd", "user", n+".service")
		if b, err := os.ReadFile(p); err == nil {
			return p, b
		}
	}
	return "", nil
}

// bridgeOldNames gives a machine installed under an older name the command
// the pages now name (subnsub console on, …): a subnsub link beside a binary
// still called subnsub-helper or subnsub-monitor; on Windows, where a link
// needs rights an account may not have, a subnsub.cmd that runs it. Once, at
// the start of a long run; quietly, since a sandboxed service cannot write
// there and a machine without it has lost nothing it had. A subnsub that is
// already there, whatever it is, is left as it is.
func bridgeOldNames() {
	self, err := os.Executable()
	if err != nil || self == "" {
		return
	}
	if real, err := filepath.EvalSymlinks(self); err == nil && real != "" {
		self = real
	}
	base := filepath.Base(self)
	if runtime.GOOS == "windows" {
		stem := strings.TrimSuffix(strings.ToLower(base), ".exe")
		if !oldInstallName(stem) {
			return
		}
		shim := filepath.Join(filepath.Dir(self), bridgeShim)
		for _, f := range []string{shim, filepath.Join(filepath.Dir(self), helperName+".exe")} {
			if _, err := os.Lstat(f); err == nil || !os.IsNotExist(err) {
				return
			}
		}
		os.WriteFile(shim, []byte(bridgeShimText(base)), 0o644)
		return
	}
	if !oldInstallName(base) {
		return
	}
	// Beside subnsub-monitor, subnsub-helper as well: pages and scripts from
	// between the two renames name that one. Each by itself: one that is
	// there says nothing of the other.
	for _, n := range installNames {
		if n == base || n == legacyName {
			continue
		}
		link := filepath.Join(filepath.Dir(self), n)
		if _, err := os.Lstat(link); err == nil || !os.IsNotExist(err) {
			continue
		}
		os.Symlink(base, link)
	}
}

// ownLink: the link at path is one of the links between this program's names
// (bridgeOldNames, or the old name install.sh leaves pointing at the new
// binary), by what it points at; a subnsub of somebody's own that points
// elsewhere is not.
func ownLink(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return false
	}
	to, err := os.Readlink(path)
	if err != nil {
		return false
	}
	if filepath.IsAbs(to) && filepath.Dir(to) != filepath.Dir(path) {
		return false
	}
	if !filepath.IsAbs(to) && filepath.Base(to) != to {
		return false
	}
	for _, n := range installNames {
		if filepath.Base(to) == n {
			return true
		}
	}
	return false
}

// updateTmpPrefix starts the name of the file an update is downloaded into,
// beside the binary (update.go). Its own word after the name, so that what
// uninstall clears by it is never another file that only begins .subnsub-.
const updateTmpPrefix = "." + helperName + "-update-"

// The Windows stand-in for the link: it runs the program beside it, by the
// name that has, with what it was given.
const bridgeShim = helperName + ".cmd"

const bridgeShimMark = "@rem subnsub: runs the program beside this file, installed under its earlier name."

func bridgeShimText(base string) string {
	return bridgeShimMark + "\r\n@\"%~dp0" + base + "\" %*\r\n"
}

// bridgeShimOurs: the file is the stand-in this code wrote, and not a
// subnsub.cmd of somebody's own.
func bridgeShimOurs(path string) bool {
	b, err := os.ReadFile(path)
	return err == nil && strings.HasPrefix(string(b), bridgeShimMark)
}
