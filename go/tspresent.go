package main

// Whether Tailscale is on this machine at all, for a tailnet view that says
// "absent" (tsview.go): no tailscaled answered, which is true of a machine
// that has none and of one whose tailscaled is stopped, runs in userspace
// with a socket somewhere else, or is another user's to ask.
//
// The dashboard needs the difference for one thing. A computer of the account
// does not go by the name of ANOTHER device on the owner's tailnet, and a
// computer that says nothing of its own node can only be told from a device
// of the same name if it is known to have no Tailscale: then the device is
// not this machine, whatever it is. Where Tailscale is here and silent the
// device may be this machine, and the name is left alone.
//
// So the answer leans one way: "no" only where the places Tailscale lives on
// this system were looked at and all were empty; "yes" at the first sign of
// it; "" where the system does not let this process look (Android: other
// applications' files and processes are not an application's to see) or is
// one this file does not know.

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// tsPresent is "yes", "no" or "". A variable for the tests.
var tsPresent = func() string {
	goos := runtime.GOOS
	if goos == "linux" && onAndroid() {
		goos = "android"
	}
	has := tsPresentIn(goos, tsPresentHome(), os.Getenv, func(p string) bool {
		_, err := os.Lstat(p)
		return err == nil
	}, func(name string) bool {
		_, err := exec.LookPath(name)
		return err == nil
	}, tsPresentProcs)
	// An address in the tailnet's range on an interface that is up: the
	// tailnet road answers there (tailnet.go), so something put it there.
	if has == "no" && len(tailnetIfAddrs()) > 0 {
		has = "yes"
	}
	return has
}

func tsPresentHome() string {
	h, _ := os.UserHomeDir()
	return h
}

// tsPresentProcs is the names of the processes running, and whether they
// could be read: on Linux from /proc, where a tailscaled started from any
// path shows under its own name. Elsewhere not read.
func tsPresentProcs() ([]string, bool) {
	if runtime.GOOS != "linux" {
		return nil, false
	}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, false
	}
	var out []string
	for _, e := range ents {
		n := e.Name()
		if n == "" || n[0] < '0' || n[0] > '9' {
			continue
		}
		if b, err := os.ReadFile("/proc/" + n + "/comm"); err == nil {
			out = append(out, strings.TrimSpace(string(b)))
		}
	}
	// A /proc that shows this process alone (hidepid) says nothing of the others.
	return out, len(out) > 1
}

// tsPresentIn is tsPresent with everything it looks at passed in.
func tsPresentIn(goos, home string, env func(string) string, exists, onPath func(string) bool, procs func() ([]string, bool)) string {
	var files, names []string
	switch goos {
	case "linux":
		files = []string{
			"/var/lib/tailscale", "/var/run/tailscale", "/run/tailscale", "/var/db/tailscale", "/etc/default/tailscaled",
			"/usr/sbin/tailscaled", "/usr/bin/tailscaled", "/usr/local/sbin/tailscaled", "/usr/local/bin/tailscaled",
			"/usr/bin/tailscale", "/usr/local/bin/tailscale", "/opt/tailscale", "/snap/tailscale", "/var/packages/Tailscale",
		}
		if home != "" {
			files = append(files, filepath.Join(home, ".local", "share", "tailscale"), filepath.Join(home, ".config", "tailscale"))
		}
		names = []string{"tailscaled", "tailscale"}
	case "darwin":
		files = []string{
			"/Applications/Tailscale.app", "/Library/Tailscale", "/var/lib/tailscale",
			"/usr/local/bin/tailscaled", "/opt/homebrew/bin/tailscaled", "/usr/local/bin/tailscale", "/opt/homebrew/bin/tailscale",
		}
		if home != "" {
			files = append(files, filepath.Join(home, "Applications", "Tailscale.app"),
				filepath.Join(home, "Library", "Containers", "io.tailscale.ipn.macos"), filepath.Join(home, "Library", "Containers", "io.tailscale.ipn.macsys"))
		}
		names = []string{"tailscaled", "tailscale"}
	case "windows":
		for _, k := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "LOCALAPPDATA"} {
			if d := env(k); d != "" {
				files = append(files, filepath.Join(d, "Tailscale"), filepath.Join(d, "Tailscale IPN"))
			}
		}
		names = []string{"tailscale.exe", "tailscaled.exe", "tailscale-ipn.exe"}
	default:
		return ""
	}
	for _, f := range files {
		if exists(f) {
			return "yes"
		}
	}
	for _, n := range names {
		if onPath(n) {
			return "yes"
		}
	}
	if goos == "linux" {
		// Its files could be anywhere a person put them; a running tailscaled
		// is not. Where the processes cannot be read, nothing found is not
		// nothing there.
		ps, ok := procs()
		if !ok {
			return ""
		}
		for _, p := range ps {
			if p == "tailscaled" || p == "tailscale" {
				return "yes"
			}
		}
	}
	return "no"
}
