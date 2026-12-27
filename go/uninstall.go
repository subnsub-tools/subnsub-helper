package main

// Uninstalling from the Dashboard (user 2026-12-15: 通过在面板上操作 让 Helper
// 自毁 自己把自己清理干净了 … 就像没有装过一样).
//
// WHO MAY ASK. One signed command, kind "uninstall", taken over the tunnel
// alone (mailboxRefusal) and only under a key pinned here: a dashboard
// browser the owner enrolled. Not on a machine with nothing pinned (the
// tunnel takes no command there), not under a primary's delegated key (the
// kind is not in delegatedKinds), not from a portable copy (its certificate
// grants no such kind, and direct.go refuses it there besides). Nothing more
// is asked: whoever signs under a pinned key can already open a terminal here
// and type the uninstall line. This saves walking to the machine, and on a
// phone there is nowhere to type it.
//
// NOT THE MAIN HELPER. The machine that is the primary keeps what the others
// do not (the History, the Shelf list, the cloud keys), and one press in a
// panel is not how that goes: it is uninstalled at the machine itself, by
// the installer's uninstall line. Asked from the panel it answers
// "uninstall-primary" and removes nothing.
//
// WHAT IT TAKES. Everything the helper put on the machine, and nothing that
// was there before it or that the person made: what starts it, its directory
// (~/.config/subnsub-helper: every key, token, list, cache and log), the
// binary and the copy the last update set aside, the links between its two
// names, its icons and the app it is listed under on a Mac, the Telegram
// client it fetched, its terminal sessions, the phone's Linux. A phone
// installed from the page keeps all of it, the Terminal's home included,
// inside the helper's own directory, so there all of it goes, as the USB
// uninstall takes it.
//
// IN WHAT ORDER. The answer goes back first (the page shows it), then:
//  1. the relay is told, which puts the card away for good (unregister.go),
//     while the token is still here to say it with;
//  2. what the helper started ends: terminal sessions, the phone's Linux,
//     the Telegram client;
//  3. the files go;
//  4. what starts the helper goes, last, because on most systems that ends
//     this process (systemd stopping the unit, launchd booting the job out,
//     the keeper loop taking its child with it).
// A step that fails does not stop the next one: a half-removed helper that
// goes on running is worse than anything a step could leave.

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// The relay connect was started with (main.go), for the one request that
// takes the card away. The install's manifest says the same where there is
// one; this is the process's own word, and right where there is none.
var connectRelay string

// One uninstall per process: a second press while the first is under way is
// told so, and nothing is begun twice.
var uninstalling atomic.Bool

// uninstallStart begins the removal a moment after the answer has gone.
// Tests put their own here: the real one ends the process.
var uninstallStart = func(p uninstallPlan) {
	go func() {
		time.Sleep(1500 * time.Millisecond)
		selfUninstall(p)
	}()
}

// runUninstall judges the command and, when it is taken, starts the removal
// a moment after the answer has gone (the answer is the page's only news of
// it: the machine is gone a second later).
func runUninstall(c consoleCmd) consoleResult {
	res := consoleResult{ID: c.ID, Kind: "uninstall", Code: -1}
	t := loadTrust()
	if !t.sealed {
		res.Error = "unpinned"
		return res
	}
	// verifyCommand has passed it; this says whose signature it was. A
	// pinned dashboard key's and nobody else's.
	if commandSigner(c, agentID(), t) == nil {
		res.Error = "not-delegated"
		return res
	}
	// The main helper is taken off at the machine itself, never from here.
	if primaryIsPrimary() {
		res.Error = "uninstall-primary"
		return res
	}
	plan, why := uninstallPlanHere()
	if why != "" {
		res.Error = why
		return res
	}
	if !uninstalling.CompareAndSwap(false, true) {
		res.Error = "busy"
		return res
	}
	warnf("uninstall: asked from the Dashboard; removing this helper")
	// What the helper cannot take away itself, as the lines that would:
	// said now, for the page to show, since nothing will answer later.
	res.Out = plan.rootLeft
	uninstallStart(plan)
	res.Code = 0
	return res
}

// uninstallPlan is what this install is and where its things are, settled
// before the answer goes: a removal that would refuse is refused while the
// page is still listening.
type uninstallPlan struct {
	home  string // the account's home (a page-installed phone: the helper's own)
	conf  string // ~/.config/subnsub-helper, or the old name's
	name  string // subnsub-helper, or subnsub-monitor on an install from before the rename
	bin   string // the binary the service runs
	label string // the launchd label (macOS)
	relay string
	phone bool // installed on a phone from the page: home is the helper's own
	// The keep-alive loops (install.sh's keeper), read before the directory
	// that names them goes.
	keepers []int
	// Shell lines for what only root can remove (firewall-read's units,
	// turned on with sudo): "" when there is nothing of the kind.
	rootLeft string
}

func uninstallPlanHere() (uninstallPlan, string) {
	var p uninstallPlan
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) || filepath.Clean(home) == "/" {
		return p, "uninstall-unknown"
	}
	p.home = filepath.Clean(home)
	p.conf = configDirIn(p.home)
	p.name = installName()
	// The directory is the install's by its name alone; anything else is
	// not this code's to delete, whatever the environment says.
	if b := filepath.Base(p.conf); b != helperName && b != legacyName {
		return p, "uninstall-unknown"
	}
	man := readManifest(filepath.Join(p.conf, "manifest"))
	p.bin = man["INSTALLED_BIN"]
	if exe, err := os.Executable(); err == nil {
		if r, err := filepath.EvalSymlinks(exe); err == nil {
			exe = r
		}
		if p.bin == "" {
			p.bin = exe
		}
	}
	p.label = man["INSTALLED_LABEL"]
	p.relay = man["INSTALLED_RELAY"]
	if p.relay == "" {
		p.relay = connectRelay
	}
	p.phone = phoneInstallHome(p.home)
	p.keepers = keeperPids(p.home)
	p.rootLeft = fwUninstallLines()
	if why := uninstallCheck(p); why != "" {
		return p, why
	}
	return p, ""
}

// The install's own record of itself (install.sh writes it): KEY=VALUE lines.
func readManifest(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		v = strings.TrimSpace(v)
		if !ok || v == "" {
			continue
		}
		switch k {
		case "INSTALLED_BIN":
			if filepath.IsAbs(v) && strings.HasPrefix(filepath.Base(v), legacyName) || filepath.IsAbs(v) && strings.HasPrefix(filepath.Base(v), helperName) {
				out[k] = filepath.Clean(v)
			}
		case "INSTALLED_LABEL":
			if labelOK(v) {
				out[k] = v
			}
		case "INSTALLED_RELAY":
			if strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "http://") {
				out[k] = v
			}
		}
	}
	return out
}

func labelOK(s string) bool {
	if s == "" || len(s) > 100 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// The two homes the page's USB install uses (monitor-adb.js HOME_SHELL,
// HOME_ROOT): the helper's own directories, not a person's.
const (
	phoneHomeShell = "/data/local/tmp/subnsub-monitor-home"
	phoneHomeRoot  = "/data/adb/subnsub-monitor"
)

func phoneInstallHome(home string) bool {
	return onAndroid() && (home == phoneHomeShell || home == phoneHomeRoot)
}

func selfUninstall(p uninstallPlan) {
	// Never inside a test binary, whatever a test forgot to replace: this
	// stops the machine's real service.
	if flag.Lookup("test.v") != nil {
		return
	}
	if p.relay != "" {
		if err := unregisterMachine(p.relay, nil); err != nil {
			warnf("uninstall: the relay was not told (%v); removing this helper anyway", err)
		}
	}
	uninstallAway()
	endOwnProcesses(p)
	uninstallExtras(p)
	removeOwnFiles(p)
	// Last: on most systems this ends the process.
	supervisorsDown(p)
	warnf("uninstall: done")
	os.Exit(0)
}

// uninstallAway takes back what the helper set up away from its own files,
// while what it needs for that is still here: the folders it serves through
// Tailscale (serve.go), which would point at nothing once it is gone, and
// the Telegram sign-ins (telegram.go), which Telegram would go on listing.
// The uninstall from the panel does it before its files go; the installer's
// uninstall, which deletes the same directory, does it through `unregister`
// (main.go), its one call into the helper.
func uninstallAway() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for port, it := range serveOwned() {
		serveStop(ctx, port, "/", "", serveLocalURL(it.Local))
	}
	tgStopForGood()
	if dir := tgDir(); dir != "" {
		tgEndAll(ctx, dir, true)
	}
}

// removeAllOwn deletes a tree that is the helper's own, and refuses one with
// anything mounted inside it: os.RemoveAll walks into a mount as into any
// directory, and what is mounted there is somebody else's.
func removeAllOwn(dir string) error {
	if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) == "/" {
		return errors.New("not a directory of the helper's")
	}
	if mountedUnder(dir) {
		return errors.New(dir + " has something mounted inside it")
	}
	return os.RemoveAll(dir)
}

// tgStopForGood ends the Telegram client (telegram.go) and keeps it ended:
// its lifecycle lock is never let go again, so nothing starts it while the
// files go. Bounded: a client that will not stop is ended with the rest.
func tgStopForGood() {
	done := make(chan struct{})
	go func() {
		tgLife.Lock()
		tgRun.Lock()
		tgDrainLocked()
		tgRun.Unlock()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
	}
}
