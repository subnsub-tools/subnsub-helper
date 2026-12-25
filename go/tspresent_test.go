package main

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"testing"
)

// Whether Tailscale is on the machine: "no" only where everything was looked
// at and nothing found.
func TestTSPresentIn(t *testing.T) {
	none := func(string) bool { return false }
	only := func(want string) func(string) bool { return func(p string) bool { return p == want } }
	env := func(k string) string {
		if k == "ProgramFiles" {
			return "PF"
		}
		return ""
	}
	procs := func(names ...string) func() ([]string, bool) {
		return func() ([]string, bool) { return names, true }
	}
	hidden := func() ([]string, bool) { return []string{"subnsub-helper"}, false }
	for _, c := range []struct {
		name, goos, want string
		exists, onPath   func(string) bool
		procs            func() ([]string, bool)
	}{
		{"a Linux machine with nothing of it", "linux", "no", none, none, procs("systemd", "sshd", "subnsub-helper")},
		{"its state directory", "linux", "yes", only("/var/lib/tailscale"), none, procs("systemd")},
		{"a directory under the home", "linux", "yes", only(filepath.Join("/home/u", ".local", "share", "tailscale")), none, procs("systemd")},
		{"the command on the path", "linux", "yes", none, only("tailscale"), procs("systemd")},
		{"a tailscaled started from anywhere", "linux", "yes", none, none, procs("systemd", "tailscaled")},
		{"processes that cannot be read", "linux", "", none, none, hidden},
		{"Android is not looked at", "android", "", only("/var/lib/tailscale"), none, procs("tailscaled")},
		{"a Mac with the app", "darwin", "yes", only("/Applications/Tailscale.app"), none, hidden},
		{"a Mac with the app's container alone", "darwin", "yes", only(filepath.Join("/home/u", "Library", "Containers", "io.tailscale.ipn.macos")), none, hidden},
		{"a Mac without", "darwin", "no", none, none, hidden},
		{"Windows with it", "windows", "yes", only(filepath.Join("PF", "Tailscale")), none, hidden},
		{"Windows without", "windows", "no", none, none, hidden},
		{"a system not known here", "freebsd", "", none, only("tailscaled"), hidden},
	} {
		if got := tsPresentIn(c.goos, "/home/u", env, c.exists, c.onPath, c.procs); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A view that says "absent" says whether Tailscale is here at all; no other does.
func TestTSViewAbsentSaysPresent(t *testing.T) {
	oldDial, oldPresent := tsLocalDial, tsPresent
	t.Cleanup(func() { tsLocalDial, tsPresent = oldDial, oldPresent })
	tsLocalDial = func(context.Context) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: net.UnknownNetworkError("none")}
	}
	for _, want := range []string{"no", "yes", ""} {
		tsPresent = func() string { return want }
		b := tsViewRead(context.Background())
		if b.State != "absent" || b.Has != want || b.Self != nil {
			t.Fatalf("absent view with Tailscale %q: %+v", want, b)
		}
	}
	// An address in the tailnet's range on an interface is a sign of it.
	oldIf := tailnetIfAddrs
	t.Cleanup(func() { tailnetIfAddrs = oldIf })
	tsPresent = oldPresent
	tailnetIfAddrs = func() []tailnetIfAddr { return []tailnetIfAddr{{"tailscale0", netip.MustParseAddr("100.64.0.9")}} }
	if got := tsPresent(); got == "no" {
		t.Fatalf("an address in the range, and still %q", got)
	}
	tailnetIfAddrs = oldIf
	// The real one answers one of the three on any system, and does not say
	// "no" of a system it does not know.
	tsPresent = oldPresent
	got := tsPresent()
	if got != "yes" && got != "no" && got != "" {
		t.Fatalf("tsPresent: %q", got)
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "windows" && got != "" {
		t.Fatalf("tsPresent on %s: %q", runtime.GOOS, got)
	}
}
