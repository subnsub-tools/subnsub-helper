package main

// out's Helper panel on put.sock (manage.go): what it is told, each switch,
// the console that only goes off, the restart and the look for an update, and
// a direct tunnel turned off here that a dashboard does not turn on again.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/types/key"
)

func manageFixture(t *testing.T) (*primaryFixture, chan string) {
	t.Helper()
	f := newPrimaryFixture(t)
	hostReset(t)
	for _, v := range []string{consoleEnvVar, updateEnvVar, autoUpdateEnvVar, transportEnvVar} {
		t.Setenv(v, "")
	}
	if v, ok := os.LookupEnv(directEnvVar); ok {
		os.Unsetenv(directEnvVar)
		t.Cleanup(func() { os.Setenv(directEnvVar, v) })
	}
	did := make(chan string, 4)
	wasRestart, wasUpdate, wasWait, wasGate := manageRestart, manageUpdate, manageRestartWait, manageGateWait
	manageRestart = func() { did <- "restart" }
	manageUpdate = func(id string) (consoleResult, bool) {
		did <- "update " + id
		return consoleResult{Error: "update-none"}, false
	}
	manageRestartWait, manageGateWait = 0, 200*time.Millisecond
	relayRuns.Store(true)
	t.Cleanup(func() {
		manageRestart, manageUpdate, manageRestartWait, manageGateWait = wasRestart, wasUpdate, wasWait, wasGate
		relayRuns.Store(false)
		updState.Lock()
		updState.last = nil
		updState.Unlock()
	})
	return f, did
}

func manageAsk(t *testing.T, ask map[string]any) map[string]any {
	t.Helper()
	ask["op"] = "manage"
	got, _ := harchAsk(t, ask, nil)
	if len(got) != 1 {
		t.Fatalf("%v: %d answers", ask, len(got))
	}
	return got[0]
}

func manageDid(t *testing.T, did chan string, want string) {
	t.Helper()
	select {
	case got := <-did:
		if got != want {
			t.Fatalf("did %q, want %q", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("nothing happened, want %q", want)
	}
	// The gate is given back once it has.
	if !acquireCmdWithin(3 * time.Second) {
		t.Fatal("the gate was kept")
	}
	releaseCmd()
}

func acquireCmdWithin(d time.Duration) bool {
	select {
	case cmdGate <- struct{}{}:
		return true
	case <-time.After(d):
		return false
	}
}

func TestManageState(t *testing.T) {
	f, _ := manageFixture(t)
	s := manageAsk(t, map[string]any{"what": "state"})
	p := s["primary"].(map[string]any)
	if s["ok"] != true || s["version"] != helperVersion || s["console"] != false || s["auto"] != false || s["direct"] != false ||
		s["browsers"] != float64(1) || s["passkeys"] != float64(0) || p["here"] != false || p["known"] != false || p["kept"] != nil ||
		len(s["fixed"].([]any)) != 0 {
		t.Fatalf("state: %v", s)
	}
	// Nothing that opens a door goes out: no address, no key.
	for _, k := range []string{"addr", "key", "token"} {
		if _, has := s[k]; has {
			t.Fatalf("the state carries %s", k)
		}
	}
	f.primaryOn(t)
	if _, code := hostAccept("shelf-item-1", "a.txt", 5, "x", strings.NewReader("hello"), nil); code != "" {
		t.Fatal(code)
	}
	p = manageAsk(t, map[string]any{"what": "state"})["primary"].(map[string]any)
	kept, _ := p["kept"].(map[string]any)
	if p["here"] != true || kept == nil || kept["files"] != float64(1) || kept["files_used"] != float64(5) ||
		kept["files_max"] != float64(hostMaxBytes()) || kept["records_max"] != float64(harchMaxBytes()) {
		t.Fatalf("primary: %v", p)
	}
	for _, bad := range []map[string]any{{"what": "keys"}, {"what": "console"}, {"what": "auto"}, {"what": "direct"}} {
		if got := manageAsk(t, bad); got["error"] != "bad-args" {
			t.Fatalf("%v: %v", bad, got)
		}
	}
}

func TestManageSwitches(t *testing.T) {
	_, did := manageFixture(t)
	if s := manageAsk(t, map[string]any{"what": "name", "name": "  studio\n"}); s["name"] != "studio" || agentLabel() != "studio" {
		t.Fatalf("name: %v", s)
	}
	// On, the update switch comes with it; off, it stays.
	if s := manageAsk(t, map[string]any{"what": "auto", "on": true}); s["auto"] != true || !updateAllowed() {
		t.Fatalf("auto on: %v", s)
	}
	if s := manageAsk(t, map[string]any{"what": "auto", "on": false}); s["auto"] != false || !updateAllowed() {
		t.Fatalf("auto off: %v", s)
	}
	// The console is never turned on from here.
	if s := manageAsk(t, map[string]any{"what": "console", "on": true}); s["error"] != "here-only" || consoleEnabled() {
		t.Fatalf("console on: %v", s)
	}
	// Off, the timer it alone allowed goes on.
	if err := setRemoteUpdate(false); err != nil {
		t.Fatal(err)
	}
	setConsole(true)
	setAutoUpdate(true)
	if s := manageAsk(t, map[string]any{"what": "console", "on": false}); s["console"] != false || s["auto"] != true || consoleEnabled() {
		t.Fatalf("console off: %v", s)
	}
	// What the environment decides is said.
	t.Setenv(consoleEnvVar, "on")
	s := manageAsk(t, map[string]any{"what": "console", "on": false})
	if fixed := s["fixed"].([]any); s["console"] != true || len(fixed) != 1 || fixed[0] != "console" {
		t.Fatalf("console by the environment: %v", s)
	}
	select {
	case got := <-did:
		t.Fatalf("a switch did %q", got)
	default:
	}
}

func TestManageDirect(t *testing.T) {
	_, did := manageFixture(t)
	if err := setDirect(true); err != nil {
		t.Fatal(err)
	}
	// A command under way: nothing changes.
	cmdGate <- struct{}{}
	for _, ask := range []map[string]any{{"what": "direct", "on": false}, {"what": "restart"}} {
		if s := manageAsk(t, ask); s["error"] != "busy" || !directEnabled() {
			t.Fatalf("%v under a command: %v", ask, s)
		}
	}
	releaseCmd()
	// The tunnel alone keeps the helper up: it stays.
	relayRuns.Store(false)
	if s := manageAsk(t, map[string]any{"what": "direct", "on": false}); s["error"] != "direct-only" || !directEnabled() {
		t.Fatalf("direct off, tunnel only: %v", s)
	}
	relayRuns.Store(true)
	if s := manageAsk(t, map[string]any{"what": "direct", "on": false}); s["direct"] != false {
		t.Fatalf("direct off: %v", s)
	}
	manageDid(t, did, "restart")
	// A dashboard that finds no tunnel enrols itself: not here.
	k := key.NewNode().Public().String()
	if r := runAllow("c1", k); r.Error != "direct-off" || directEnabled() {
		t.Fatalf("allow after off: %+v", r)
	}
	// The installer's file counts over what was said before it.
	if err := os.WriteFile(filepath.Join(configDir(), directFileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if directTurnedOff() {
		t.Fatal("still off with the switch set")
	}
	os.Remove(filepath.Join(configDir(), directFileName))
	if err := setDirect(true); err != nil || directTurnedOff() || !directEnabled() {
		t.Fatalf("on again: %v", err)
	}
}

func TestManageUpdateAndRestart(t *testing.T) {
	_, did := manageFixture(t)
	manageAsk(t, map[string]any{"what": "update"})
	manageDid(t, did, "update out")
	s := manageAsk(t, map[string]any{"what": "state"})
	if last, _ := s["last"].(map[string]any); last == nil || last["result"] != "current" || s["checking"] != false {
		t.Fatalf("after the look: %v", s)
	}
	manageUpdate = func(string) (consoleResult, bool) { return consoleResult{}, true }
	manageAsk(t, map[string]any{"what": "update"})
	manageDid(t, did, "restart")
	manageAsk(t, map[string]any{"what": "restart"})
	manageDid(t, did, "restart")
	t.Setenv(updateEnvVar, "off")
	if s := manageAsk(t, map[string]any{"what": "update"}); s["error"] != "off" {
		t.Fatalf("update with MON_UPDATE=off: %v", s)
	}
}
