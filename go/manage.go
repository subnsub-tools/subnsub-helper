package main

// The helper, as out shows and sets it on the Mac it runs on (user
// 2026-12-12: the helper's version row in out's General opens to a panel that
// manages it). put.sock {"op":"manage","what":…}:
//
//	state            what the panel shows, below
//	name   + name    this machine's name on the dashboard
//	auto   + on      the autoupdate switch
//	direct + on      the direct switch; off takes a restart, made here
//	console, on:false  the console off
//	update           looks for a newer helper now, and installs it
//	restart          starts the helper again, in place
//	disk             out is about to show the person Full Disk Access in
//	                 System Settings: the page's own offer of it (access.go)
//	                 counts as answered
//
// Each answers the state after it, or {"ok":false,"error":…}.
//
// These are the commands `subnsub-helper name`, `autoupdate` and so on already
// are for whoever is this user on this machine, and the socket is as close as
// that: owner only, in an owner-only directory. One is left out on purpose:
// the console is turned OFF here and never on. On, it lets the dashboard run
// commands as this user, and that stays a thing typed at the machine. The
// keys and passkeys are counted and not named.

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tailscale/tailcat"
)

var helperStarted = time.Now()

// relayRuns: this process pushes to a relay (connect), so it lives on with
// the direct tunnel off. Alone, the tunnel is all it runs.
var relayRuns atomic.Bool

// How long a change waits for a command under way (cmdGate) to end before it
// says busy; and how long the answer has to reach out before the process that
// wrote it is replaced.
var (
	manageGateWait    = 3 * time.Second
	manageRestartWait = 300 * time.Millisecond
	// The handover itself; a test takes its place.
	manageRestart = restartSelf
	manageUpdate  = runUpdate
)

var manageChecking atomic.Bool

type manageKept struct {
	// What Shelf items' links keep, and History's parts: how many, their
	// bytes, and the most there may be.
	Files      int   `json:"files"`
	FilesUsed  int64 `json:"files_used"`
	FilesMax   int64 `json:"files_max"`
	Records    int   `json:"records"`
	RecordUsed int64 `json:"records_used"`
	RecordMax  int64 `json:"records_max"`
}

func manageState() map[string]any {
	next, last := updateSnapshot()
	fixed := []string{}
	if strings.TrimSpace(os.Getenv(consoleEnvVar)) != "" {
		fixed = append(fixed, "console")
	}
	if strings.TrimSpace(os.Getenv(updateEnvVar)) != "" || strings.TrimSpace(os.Getenv(autoUpdateEnvVar)) != "" {
		fixed = append(fixed, "auto")
	}
	direct := directEnabled() && transportMode() != "relay"
	if _, set := os.LookupEnv(directEnvVar); set || transportMode() != "auto" || (direct && !relayRuns.Load()) {
		fixed = append(fixed, "direct")
	}
	primary := map[string]any{"here": primaryIsPrimary(), "known": primaryIsPrimary() || hostAtRead() != "", "name": managePrimaryName()}
	if primaryIsPrimary() && !hostOff() {
		primary["kept"] = manageKeeps()
	}
	st := map[string]any{
		"ok": true, "agent": agentID(), "name": agentLabel(), "version": helperVersion, "started": helperStarted.Unix(),
		"tunnel": directAddress() != "", "direct": direct,
		// The tunnel waits for a first browser to be let in (runDirect).
		"waiting": direct && len(loadAllowedClients()) == 0,
		"auto":    autoUpdateEnabled(), "next": next, "last": last, "newer": updateNewer(), "checking": manageChecking.Load(),
		"console": consoleEnabled(), "browsers": len(loadTrust().keys), "passkeys": len(loadPasskeys()),
		"primary": primary,
		// What this machine's environment decides, or the way it runs: the
		// switch is shown and cannot be moved.
		"fixed": fixed,
	}
	// What the system lets the helper do on this Mac (perms.go, access.go):
	// who it runs as, whether it has Full Disk Access, and the name System
	// Settings lists it by. The look itself is what puts the helper in that
	// list, switched off; not from macOS 27.3 on (access.go).
	if permsSupported() {
		who, _ := permsWho()
		st["as"] = who
	}
	if accessOn {
		st["disk"] = accessNow()
	}
	return st
}

func manageKeeps() manageKept {
	k := manageKept{FilesMax: hostMaxBytes(), RecordMax: harchMaxBytes()}
	hostState.Lock()
	for _, it := range hostLoadLocked() {
		k.Files++
		k.FilesUsed += it.Size
	}
	hostState.Unlock()
	harchState.Lock()
	if harchLoadLocked() {
		k.Records, k.RecordUsed = len(harchState.items), harchState.total
	}
	harchState.Unlock()
	return k
}

// managePrimaryName is the primary's name where this machine is not it: the
// one of the owner's other Macs whose tunnel is the one host-at names. "" when
// there is none, or it is a computer that is not on that list.
func managePrimaryName() string {
	if primaryIsPrimary() {
		return agentLabel()
	}
	at := hostAtRead()
	if at == "" {
		return ""
	}
	want, err := tailcat.ParseAddr(tailcat.Addr(at))
	if err != nil {
		return ""
	}
	for _, p := range putPeers() {
		if got, err := tailcat.ParseAddr(tailcat.Addr(p.Addr)); err == nil && got.ServerPublic == want.ServerPublic {
			return p.Name
		}
	}
	return ""
}

func manageLocal(c net.Conn, ask putAsk) {
	defer c.Close()
	say := func() { putAnswer(c, manageState()) }
	refuse := func(code string) { putAnswer(c, map[string]any{"ok": false, "error": code}) }
	if (ask.What == "auto" || ask.What == "direct" || ask.What == "console") && ask.On == nil {
		refuse("bad-args")
		return
	}
	switch ask.What {
	case "state":
		say()
	case "name":
		if err := setLabel(ask.Name); err != nil {
			refuse("failed")
			return
		}
		wakePush()
		// The other Macs are to call this one by it.
		primaryAsk(0)
		say()
	case "auto":
		if err := manageAuto(*ask.On); err != nil {
			refuse("failed")
			return
		}
		wakePush()
		say()
	case "console":
		if *ask.On {
			refuse("here-only")
			return
		}
		if err := manageConsoleOff(); err != nil {
			refuse("failed")
			return
		}
		warnf("console: turned off from out on this machine")
		wakePush()
		say()
	case "direct":
		manageDirect(c, *ask.On, refuse, say)
	case "update":
		if v := strings.TrimSpace(os.Getenv(updateEnvVar)); v != "" && !updateAllowed() {
			refuse("off")
			return
		}
		if !manageChecking.Swap(true) {
			go manageLook()
		}
		say()
	case "disk":
		if !accessOn {
			refuse("unsupported")
			return
		}
		// Answered once the program has its present name: out's guide goes by
		// the name in the answer.
		accessShow()
		say()
	case "restart":
		if !manageGate() {
			refuse("busy")
			return
		}
		say()
		go manageStartAgain("out asked")
	default:
		refuse("bad-args")
	}
}

// The timer counts only beside the update switch (autoUpdateEnabled), so on
// turns that on as well: the dashboard may then update this helper too, and
// out says so beside the switch. Off leaves it as it is.
func manageAuto(on bool) error {
	if on && !updateAllowed() {
		if err := setRemoteUpdate(true); err != nil {
			return err
		}
	}
	return setAutoUpdate(on)
}

// A console that is on is also what lets the timer run where the update
// switch was never set: taking the console away must not end the updates
// nobody asked to end.
func manageConsoleOff() error {
	if autoUpdateEnabled() {
		if err := setRemoteUpdate(true); err != nil {
			return err
		}
	}
	return setConsole(false)
}

func manageDirect(c net.Conn, on bool, refuse func(string), say func()) {
	if on {
		if transportMode() == "relay" {
			refuse("off")
			return
		}
		if err := setDirect(true); err != nil {
			refuse("failed")
			return
		}
		ensureDirect()
		wakePush()
		say()
		return
	}
	if !relayRuns.Load() {
		// The tunnel is all that runs here: off would leave a helper with
		// nothing to do, which ends and cannot be asked again.
		refuse("direct-only")
		return
	}
	if !directEnabled() {
		say()
		return
	}
	// Off counts from the next start (directEnabled), so the next start is
	// now. The gate before the switch: one that cannot be had changes nothing.
	if !manageGate() {
		refuse("busy")
		return
	}
	if err := setDirect(false); err != nil {
		releaseCmd()
		refuse("failed")
		return
	}
	say()
	go manageStartAgain("the direct tunnel was turned off from out")
}

// manageGate takes the gate every command runs under, so that a restart never
// cuts one short.
func manageGate() bool {
	ctx, cancel := context.WithTimeout(context.Background(), manageGateWait)
	defer cancel()
	return acquireCmd(ctx)
}

// manageStartAgain hands this process's place to the binary on disk, with the
// gate held. It returns where the handover did not happen (restart.go).
func manageStartAgain(why string) {
	time.Sleep(manageRestartWait)
	warnf("restarting: %s", why)
	manageRestart()
	releaseCmd()
}

// manageLook is the update button pressed on this machine: the same pass the
// timer makes, whichever way the timer's switch is.
func manageLook() {
	defer manageChecking.Store(false)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if !acquireCmd(ctx) {
		noteUpdatePass("failed")
		return
	}
	defer releaseCmd()
	res, swap := manageUpdate("out")
	noteUpdateResult(res, swap)
	wakePush()
	if swap {
		manageRestart()
	}
}

var updateNewerKnown struct {
	sync.Mutex
	yes bool
}

// noteNewer keeps the relay's word on whether a newer helper is published.
func noteNewer(yes bool) {
	updateNewerKnown.Lock()
	updateNewerKnown.yes = yes
	updateNewerKnown.Unlock()
}

func updateNewer() bool {
	updateNewerKnown.Lock()
	defer updateNewerKnown.Unlock()
	return updateNewerKnown.yes
}
