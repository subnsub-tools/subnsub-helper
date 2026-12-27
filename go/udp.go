package main

// udp — whether this helper uses UDP at all to reach the owner's other
// computers and browsers.
//
// Two helpers meet through a relay (DERP, over TCP 443) and then look for a
// way straight to each other over UDP, which is nearly always the better
// road. Not on a machine whose network holds its UDP back. The one that
// taught this: a hosted notebook whose provider shaped everything it sent
// over UDP to 1 Mbit/s in all, while its TCP ran at ten times that and more
// (2026-12-27: numbered packets offered at 2 Mbit/s arrived at exactly 1.0,
// five seconds late and none lost; two flows at once got half each). There
// the straight road is the slow one, a ping cannot tell, and what was fetched
// from that machine came at a tenth of a megabyte a second; through the relay
// the same fetch ran four to fourteen times faster.
//
// THE SWITCH IS A FILE, as the console's and carrying's are: `udp-off` in the
// config directory is there or it is not, written by 'subnsub-helper udp off'
// at the machine. With it this helper's tunnels open no UDP socket, and
// everything they send goes through the relay over TCP; the other end, with
// nothing answering it over UDP, sends the same way. MON_UDP=off says the
// same for as long as it is in the environment.
//
// WHAT IT COVERS: the helper's own tunnels, which is every road this helper
// makes. Two things beside them are not its to turn off. Choosing a relay
// region for the first time measures the regions, and that measuring sends a
// few STUN packets (transport/tailcat.go, chooseRegion; a region already
// chosen is kept and nothing is measured). And a computer with Tailscale of
// its own has the tailnet road for files and for out (tailnet.go): that is
// the operating system's Tailscale, which this switch does not reach.
//
// WHAT DOES NOT CHANGE: who may reach what, and what a relay can see. The
// tunnel between two helpers is WireGuard whichever road its packets take,
// and a port given through it is a TLS 1.3 session between the two ends
// inside that (mesh_stream.go). A relay passes on ciphertext addressed by a
// public key, whoever runs it.
//
// AUTOMATIC is the third word, 'subnsub-helper udp auto': UDP for as long as
// it is not seen to be the slow road, and the relay while it is. What is seen
// and what is done about it is in udp_auto.go; here it is one more thing the
// switch can say, in a file of its own (`udp-auto`), and this process takes
// what that file says at start as it takes the other.
//
// THE PAGE MAY TURN IT TOO. "mesh-udp" with "on", "off" or "auto" is the owner's press
// on the Security page: a command under a pinned key, from the tunnel alone
// and never under a delegated key (console.go), that writes the same file
// the command line does. The console's switch and carrying's are a machine's
// own word on what a page may ask of it, and are turned at the machine alone;
// this one decides only which road the packets take, so the page that may
// already change who reaches this machine may turn it. The answer goes back
// before the helper starts again, and the tunnel the page speaks through
// comes back whichever way the switch was turned, through the relay where
// not straight: a page that turned it off can always turn it on again.
//
// IT IS TAKEN AT START AND AT NO OTHER TIME. The library chooses its sockets
// when a tunnel starts, and its own switch is not one to turn under running
// goroutines (envknob.Setenv says so). The long-running helper therefore
// looks at the file every few seconds and, once it no longer says what this
// process started with, hands its place to itself (restartSelf): what it
// held is made again within seconds, on the other road. On Windows that
// handover is the service manager's, as an update's is (restart_windows.go):
// the helper stops and its task starts it again, within about a minute.
//
// A file that cannot be read says nothing. A home directory that is not
// there for a moment is not the owner turning the switch, and a helper that
// started again each time it came and went would be worse than either road:
// only a config directory that is there, with or without the file in it, is
// taken as an answer (udpSwitch).
//
// That handover passes the environment on, the library's variable with it,
// so what this helper set is marked as its own (udpMarkEnv) and taken back
// by the process that finds the switch on again. The same variable set by
// somebody else is theirs: it is never marked, never taken back, and
// reported as off.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"tailscale.com/envknob"
)

const (
	udpOffFile = "udp-off"
	udpEnvVar  = "MON_UDP"
	// The library's own switch: no UDP, every peer through the relay
	// (wgengine/magicsock/debugknobs.go).
	udpKnob = "TS_DEBUG_ALWAYS_USE_DERP"
	// Set beside udpKnob when this helper is the one that set it.
	udpMarkEnv = "MON_UDP_SET"
)

var (
	// What the switch said when this process started.
	udpWant atomic.Bool
	// Whether this process uses no UDP: the switch, or the library's
	// variable as somebody else set it.
	udpIsOff atomic.Bool
	// The library's variable was in the environment this process started
	// with, and not by this helper's doing: no file turns UDP on here.
	udpTheirs atomic.Bool
	// Until when (Unix nanoseconds) the helper does not start again: the
	// answer to the page's press is on its way back (runMeshUDP).
	udpAnswering atomic.Int64
)

const (
	// How often the long-running helper looks at the switch, and how long it
	// waits after a handover that did not happen.
	udpWatchEvery = 5 * time.Second
	udpRetry      = time.Minute
	// How long the answer to the page's press is given to get back before
	// the helper starts again and takes the tunnel it travels on with it.
	udpAnswerTime = 3 * time.Second
)

// udpSwitch reads the files: whether they say no UDP, and whether there was
// an answer to read at all. `udp-off` says it always; `udp-auto` says it for
// as long as its road is the relay (udp_auto.go).
func udpSwitch() (off, known bool) {
	if off, known = udpFileOff(); off || !known {
		return off, known
	}
	st, auto, known := udpAutoRead()
	return auto && st.relay(), known
}

// udpFileOff reads `udp-off`: whether it is there, and whether there was an
// answer to read at all. No file in a config directory that is there is an
// answer; a directory that is not there, or a file that cannot be looked at,
// is none.
func udpFileOff() (off, known bool) {
	path := meshPath(udpOffFile)
	if path == "" {
		return false, false
	}
	st, err := os.Stat(path)
	if err == nil {
		return st.Mode().IsRegular(), true
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, false
	}
	if d, err := os.Stat(filepath.Dir(path)); err != nil || !d.IsDir() {
		return false, false
	}
	return false, true
}

// udpSwitchOff: the file says no UDP.
func udpSwitchOff() bool {
	off, _ := udpSwitch()
	return off
}

// udpEnvOff: the environment says no UDP, whatever the file says.
func udpEnvOff() bool {
	v := strings.TrimSpace(os.Getenv(udpEnvVar))
	return v == "0" || strings.EqualFold(v, "off") || strings.EqualFold(v, "false")
}

// udpWanted: what the switch says now.
func udpWanted() bool { return udpSwitchOff() || udpEnvOff() }

// udpOff: this process uses no UDP.
func udpOff() bool { return udpIsOff.Load() }

// udpApply takes the switch, once, before anything in this process starts a
// tunnel: the first thing main does.
func udpApply() {
	want := udpWanted()
	ours := os.Getenv(udpMarkEnv) != ""
	set, _ := strconv.ParseBool(strings.TrimSpace(os.Getenv(udpKnob)))
	switch {
	case want && set && !ours:
		// Already off, and by somebody else: theirs stays theirs, so that
		// the switch turned on again does not take it from them.
	case want:
		envknob.Setenv(udpKnob, "true")
		os.Setenv(udpMarkEnv, "1")
	case ours:
		// Set by the process this one took over from, and the switch is on
		// again: taken back.
		envknob.Setenv(udpKnob, "")
		os.Unsetenv(udpKnob)
		os.Unsetenv(udpMarkEnv)
	}
	theirs, _ := strconv.ParseBool(strings.TrimSpace(os.Getenv(udpKnob)))
	udpWant.Store(want)
	udpIsOff.Store(want || theirs)
	udpTheirs.Store(set && !ours)
}

// setUDP writes the switch as always on or always off (setUDPMode).
func setUDP(on bool) error {
	if on {
		return setUDPMode("on")
	}
	return setUDPMode("off")
}

// udpTurned: the switch no longer says what this process started with. A
// switch that cannot be read has not been turned.
func udpTurned() bool {
	off, known := udpSwitch()
	return known && (off || udpEnvOff()) != udpWant.Load()
}

// udpWatch is the long-running helper's: it starts again when the switch is
// turned.
func udpWatch() { udpWatchLoop(nil, udpWatchEvery, udpRetry, restartSelf) }

// udpWatchLoop looks at the switch every so often until stop is closed (never,
// for the helper; a test closes it). A handover that did not happen leaves
// this process running as it was, and is tried again after retry.
func udpWatchLoop(stop <-chan struct{}, every, retry time.Duration, restart func()) {
	wait := func(d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-stop:
			return false
		case <-t.C:
			return true
		}
	}
	for wait(every) {
		if !udpTurned() {
			continue
		}
		// Turned by the page a moment ago: its answer gets back first.
		if d := time.Until(time.Unix(0, udpAnswering.Load())); d > 0 {
			if !wait(d) {
				return
			}
			if !udpTurned() {
				continue
			}
		}
		// Turned by this helper itself (udp_auto.go): only with nothing
		// open, and with no stream taken from here until it has started
		// again.
		held := false
		if udpAutoTook.Load() {
			if !udpAutoHold() {
				continue
			}
			held = true
		}
		if udpWanted() {
			warnf("udp: turned off here; starting again to send everything through the relay, over TCP")
		} else {
			warnf("udp: turned on here; starting again to look for the way straight to each computer")
		}
		restart()
		if held {
			udpAutoFree()
		}
		if !wait(retry) {
			return
		}
	}
}

// runMeshUDP is the page's press of the switch: Cmd is "on", "off" or "auto".
// It writes the files and answers {"udp_off": whether they now say no UDP,
// "udp_auto": whether the switch is automatic}. Where that turned the road,
// the helper starts again a few seconds later (udpWatch), and not before the
// answer has had udpAnswerTime to get back: the tunnel it travels on ends
// with this process. From on to automatic and back nothing starts again.
// "held": asked for on or automatic while this process's environment keeps
// UDP off whatever the files say (MON_UDP, or the library's variable as
// somebody else set it), which no file changes.
func runMeshUDP(c consoleCmd) consoleResult {
	res := consoleResult{ID: c.ID, Kind: c.Kind, Code: -1}
	if !meshCommandGate(&res) {
		return res
	}
	switch c.Cmd {
	case "on", "off", "auto":
	default:
		res.Error = "bad-args"
		return res
	}
	if c.Cmd != "off" && udpHeld() {
		res.Error = "held"
		return res
	}
	udpAnswering.Store(time.Now().Add(udpAnswerTime).UnixNano())
	if err := setUDPMode(c.Cmd); err != nil {
		udpAnswering.Store(0)
		res.Error = "unavailable"
		return res
	}
	b, _ := json.Marshal(map[string]any{"udp_off": udpSwitchOff(), "udp_auto": udpAutoIs()})
	res.Code, res.Out = 0, string(b)
	return res
}

// udpRunning asks the helper running here what it started with: whether it
// uses no UDP, and whether one answered at all. One from before this switch
// answers without the word, which reads as using UDP, as it does.
func udpRunning() (off, ok bool) {
	c, err := meshDialSock()
	if err != nil {
		return false, false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(putAskWait))
	io.WriteString(c, `{"op":"peers"}`+"\n")
	var v meshPeersAnswer
	if json.NewDecoder(c).Decode(&v) != nil || !v.OK {
		return false, false
	}
	return v.UDPOff, true
}

const (
	udpSaysAuto = "automatic: subnsub uses UDP here, and takes the relay, over TCP, for as long as UDP is seen to be the slow road"
	udpSaysOn   = "on: subnsub looks for a way straight to your other computers and browsers over UDP, and goes through the relay where there is none"
	udpSaysOff  = "off: subnsub's connections from here use no UDP; everything they send to your other computers and browsers goes through the relay, over TCP. What goes through stays encrypted between the two ends"
)

// udpTakes says how the running helper takes a turned switch on this system.
func udpTakes() string {
	if runtime.GOOS == "windows" {
		return "the running subnsub stops within a few seconds and its task starts it again, within about a minute"
	}
	return "the running subnsub takes this within a few seconds: its connections end and are made again"
}

// udpAutoNow says in words where the automatic switch stands.
func udpAutoNow() string {
	st, _, _ := udpAutoRead()
	day := func(u int64) string { return time.Unix(u, 0).Format("2006-01-02 15:04") }
	now := time.Now().Unix()
	switch {
	case st.relay():
		s := "through the relay now"
		if st.Until > now {
			s += ", until " + day(st.Until)
		}
		if st.Direct > 0 {
			s += ": sending ran at " + udpRate(st.Direct) + " over UDP"
			if st.Relay > 0 {
				s += ", and at " + udpRate(st.Relay) + " through the relay"
			}
		}
		return s
	case st.Until > now:
		return "over UDP now: the relay was no faster (" + udpRate(st.Relay) + ", to " + udpRate(st.Direct) + " over UDP), and is not tried again before " + day(st.Until)
	}
	return "over UDP now"
}

// runUDPCLI is 'udp [on|off|auto]': whether this helper uses UDP.
func runUDPCLI(args []string) int {
	switch {
	case len(args) == 0:
		// What is saved here, then what the helper that is running does:
		// its environment is not this command's, and it may not have taken
		// a switch just turned.
		saved := udpWanted()
		switch {
		case udpEnvOff():
			fmt.Println(udpSaysOff + " (" + udpEnvVar + "=off in this environment)")
		case udpAutoIs():
			fmt.Println(udpSaysAuto)
			fmt.Println(udpAutoNow())
		case saved:
			fmt.Println(udpSaysOff)
		default:
			fmt.Println(udpSaysOn)
		}
		switch running, ok := udpRunning(); {
		case !ok:
			if !saved && udpOff() {
				fmt.Println("(" + udpKnob + " is set in this environment: subnsub started from it uses no UDP)")
			}
		case running && !saved:
			fmt.Println("the running subnsub uses no UDP all the same: it has yet to take the switch, or " + udpEnvVar + "=off or " + udpKnob + " is in the environment it was started with")
		case !running && saved:
			fmt.Println("the running subnsub still uses UDP: it has yet to take the switch")
		}
		return 0
	case len(args) == 1 && (args[0] == "on" || args[0] == "off" || args[0] == "auto"):
		if err := setUDPMode(args[0]); err != nil {
			warnf("could not write the switch: %v", err)
			return 1
		}
		if args[0] != "off" && udpEnvOff() {
			defer fmt.Println("(" + udpEnvVar + "=off is in this environment; where the running subnsub has it too, it stays off)")
		}
		switch args[0] {
		case "on":
			fmt.Println("on; " + udpTakes())
		case "auto":
			fmt.Println("automatic; the running subnsub takes this within a few seconds. It uses UDP, and where what it sends to another of your computers is held back to a crawl, it starts again to send through the relay once nothing is open, and tries UDP again later")
		default:
			fmt.Println("off; " + udpTakes() + ", through the relay. For a machine whose network holds its UDP back; elsewhere the way straight there is the faster one")
		}
		return 0
	}
	warnf("say: subnsub udp [on|off|auto]")
	return 2
}
