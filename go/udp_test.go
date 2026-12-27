package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"tailscale.com/envknob"
)

// udpClean leaves the library's switch, the mark and what this process
// remembers as a process with UDP has them, before the test and after it.
func udpClean(t *testing.T) {
	t.Helper()
	clear := func() {
		envknob.Setenv(udpKnob, "")
		os.Unsetenv(udpKnob)
		os.Unsetenv(udpMarkEnv)
		os.Unsetenv(udpEnvVar)
		udpWant.Store(false)
		udpIsOff.Store(false)
		udpTheirs.Store(false)
		udpAnswering.Store(0)
	}
	clear()
	t.Cleanup(clear)
}

func TestUDPSwitchIsAFile(t *testing.T) {
	testHome(t)
	udpClean(t)
	if udpSwitchOff() || udpWanted() {
		t.Fatal("off with no file")
	}
	if err := setUDP(true); err != nil {
		t.Fatalf("on with nothing to remove: %v", err)
	}
	if err := setUDP(false); err != nil {
		t.Fatal(err)
	}
	if err := setUDP(false); err != nil {
		t.Fatalf("off twice: %v", err)
	}
	if !udpSwitchOff() || !udpWanted() {
		t.Fatal("the file is there and the switch does not say off")
	}
	if st, err := os.Stat(meshPath(udpOffFile)); err != nil || !permIs(st, 0o600) {
		t.Fatalf("the switch file: %v %v", st, err)
	}
	if err := setUDP(true); err != nil {
		t.Fatal(err)
	}
	if udpSwitchOff() {
		t.Fatal("still off with the file removed")
	}
	os.Setenv(udpEnvVar, "off")
	if !udpEnvOff() || !udpWanted() || udpSwitchOff() {
		t.Fatal("the environment's word is not taken")
	}
	os.Setenv(udpEnvVar, "on")
	if udpEnvOff() || udpWanted() {
		t.Fatal("MON_UDP=on read as off")
	}
}

func TestUDPApply(t *testing.T) {
	testHome(t)
	udpClean(t)

	// Nothing says off: nothing is set.
	udpApply()
	if udpOff() || os.Getenv(udpKnob) != "" || os.Getenv(udpMarkEnv) != "" {
		t.Fatalf("set with the switch on: off=%v knob=%q mark=%q", udpOff(), os.Getenv(udpKnob), os.Getenv(udpMarkEnv))
	}

	// The switch off: the library is told, and the telling is marked ours.
	if err := setUDP(false); err != nil {
		t.Fatal(err)
	}
	udpApply()
	if !udpOff() || !udpWant.Load() || os.Getenv(udpKnob) != "true" || os.Getenv(udpMarkEnv) == "" {
		t.Fatalf("not set with the switch off: off=%v knob=%q mark=%q", udpOff(), os.Getenv(udpKnob), os.Getenv(udpMarkEnv))
	}
	if !envknob.Bool(udpKnob) {
		t.Fatal("the library does not read its switch as set")
	}

	// The process that takes over inherits both; with the switch on again it
	// takes them back.
	if err := setUDP(true); err != nil {
		t.Fatal(err)
	}
	udpApply()
	if udpOff() || udpWant.Load() || os.Getenv(udpKnob) != "" || os.Getenv(udpMarkEnv) != "" {
		t.Fatalf("not taken back: off=%v knob=%q mark=%q", udpOff(), os.Getenv(udpKnob), os.Getenv(udpMarkEnv))
	}
	if envknob.Bool(udpKnob) {
		t.Fatal("the library still reads its switch as set")
	}

	// Somebody else's: left as it is, and said to be off.
	envknob.Setenv(udpKnob, "true")
	udpApply()
	if !udpOff() || udpWant.Load() || os.Getenv(udpKnob) != "true" || os.Getenv(udpMarkEnv) != "" {
		t.Fatalf("another's variable: off=%v want=%v knob=%q mark=%q", udpOff(), udpWant.Load(), os.Getenv(udpKnob), os.Getenv(udpMarkEnv))
	}
	// And no reason to start again: the switch says what it said at start.
	if udpTurned() {
		t.Fatal("another's variable reads as the switch turned")
	}
}

// Set by somebody else and never by this helper: the switch going off and
// on again over it leaves it as it was (a handover passes the environment
// on, so each udpApply here is the next process's).
func TestUDPApplyLeavesAnothersVariable(t *testing.T) {
	testHome(t)
	udpClean(t)
	envknob.Setenv(udpKnob, "true")
	if err := setUDP(false); err != nil {
		t.Fatal(err)
	}
	udpApply()
	if !udpOff() || !udpWant.Load() || os.Getenv(udpMarkEnv) != "" {
		t.Fatalf("another's variable marked as ours: off=%v want=%v mark=%q", udpOff(), udpWant.Load(), os.Getenv(udpMarkEnv))
	}
	if err := setUDP(true); err != nil {
		t.Fatal(err)
	}
	udpApply()
	if !udpOff() || udpWant.Load() || os.Getenv(udpKnob) != "true" || !envknob.Bool(udpKnob) {
		t.Fatalf("another's variable taken from them: off=%v want=%v knob=%q", udpOff(), udpWant.Load(), os.Getenv(udpKnob))
	}
}

// A switch that cannot be read says nothing: no config directory is not the
// switch turned on.
func TestUDPSwitchUnreadableIsNoAnswer(t *testing.T) {
	testHome(t)
	udpClean(t)
	if off, known := udpSwitch(); off || known {
		t.Fatalf("no config directory: off=%v known=%v", off, known)
	}
	if err := setUDP(false); err != nil {
		t.Fatal(err)
	}
	if off, known := udpSwitch(); !off || !known {
		t.Fatalf("the file is there: off=%v known=%v", off, known)
	}
	udpApply()
	if udpTurned() {
		t.Fatal("turned, with the switch as it was at start")
	}
	dir := filepath.Dir(meshPath(udpOffFile))
	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}
	if off, known := udpSwitch(); off || known {
		t.Fatalf("the directory gone: off=%v known=%v", off, known)
	}
	if udpTurned() {
		t.Fatal("a config directory that went away reads as the switch turned on")
	}
	if err := os.Rename(dir+".away", dir); err != nil {
		t.Fatal(err)
	}
	if err := setUDP(true); err != nil {
		t.Fatal(err)
	}
	if off, known := udpSwitch(); off || !known {
		t.Fatalf("the file removed: off=%v known=%v", off, known)
	}
	if !udpTurned() {
		t.Fatal("not turned, with the file removed from a directory that is there")
	}
}

func TestUDPWatchStartsAgainWhenTurned(t *testing.T) {
	testHome(t)
	udpClean(t)
	if err := setUDP(true); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(meshPath(udpOffFile)), 0o700); err != nil {
		t.Fatal(err)
	}
	udpApply()
	restarts := make(chan struct{}, 8)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		udpWatchLoop(stop, 5*time.Millisecond, time.Hour, func() { restarts <- struct{}{} })
	}()
	// The loop is gone before the test's cleanup puts anything back.
	defer func() { close(stop); <-done }()

	select {
	case <-restarts:
		t.Fatal("started again with the switch as it was")
	case <-time.After(60 * time.Millisecond):
	}
	if err := setUDP(false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-restarts:
	case <-time.After(5 * time.Second):
		t.Fatal("did not start again when the switch was turned off")
	}
	// The handover did not happen (the stand-in returned): not tried again
	// before the wait is over.
	select {
	case <-restarts:
		t.Fatal("tried again at once")
	case <-time.After(60 * time.Millisecond):
	}
}

func TestUDPCLI(t *testing.T) {
	testHome(t)
	udpClean(t)
	if rc := runUDPCLI([]string{"sideways"}); rc != 2 {
		t.Fatalf("a word that is neither: %d", rc)
	}
	if rc := runUDPCLI([]string{"off"}); rc != 0 || !udpSwitchOff() {
		t.Fatalf("off: %d, file %v", rc, udpSwitchOff())
	}
	if rc := runUDPCLI(nil); rc != 0 {
		t.Fatalf("asking: %d", rc)
	}
	if rc := runUDPCLI([]string{"on"}); rc != 0 || udpSwitchOff() {
		t.Fatalf("on: %d, file %v", rc, udpSwitchOff())
	}
}

// The page's press: a command under the pinned key writes the file the
// command line writes, and is refused where the environment holds UDP off.
func TestMeshUDPCommand(t *testing.T) {
	f := newMeshFixture(t)
	udpClean(t)
	udpApply()
	if res := f.command(t, "mesh-udp", "", "sideways"); res.Code == 0 || res.Error != "bad-args" {
		t.Fatalf("a word that is neither: %d %q", res.Code, res.Error)
	}
	res := f.command(t, "mesh-udp", "", "off")
	if res.Code != 0 || res.Out != `{"udp_auto":false,"udp_off":true}` || !udpSwitchOff() {
		t.Fatalf("off: %d %q %q, file %v", res.Code, res.Error, res.Out, udpSwitchOff())
	}
	if !udpTurned() {
		t.Fatal("the running helper has nothing to start again for")
	}
	res = f.command(t, "mesh-udp", "", "on")
	if res.Code != 0 || res.Out != `{"udp_auto":false,"udp_off":false}` || udpSwitchOff() {
		t.Fatalf("on: %d %q %q, file %v", res.Code, res.Error, res.Out, udpSwitchOff())
	}
	// Held off by the environment this process started with: no file turns
	// it on, and the page is told so; off is still taken.
	os.Setenv(udpEnvVar, "off")
	udpApply()
	if res := f.command(t, "mesh-udp", "", "on"); res.Code == 0 || res.Error != "held" {
		t.Fatalf("on under MON_UDP=off: %d %q", res.Code, res.Error)
	}
	if res := f.command(t, "mesh-udp", "", "off"); res.Code != 0 || !udpSwitchOff() {
		t.Fatalf("off under MON_UDP=off: %d %q", res.Code, res.Error)
	}
	os.Unsetenv(udpEnvVar)
	// By somebody else's variable: the same. What this helper set under
	// MON_UDP is taken back first, so that the variable set next is not its
	// own.
	if err := setUDP(true); err != nil {
		t.Fatal(err)
	}
	udpApply()
	if udpOff() || os.Getenv(udpMarkEnv) != "" {
		t.Fatalf("not taken back: off=%v mark=%q", udpOff(), os.Getenv(udpMarkEnv))
	}
	envknob.Setenv(udpKnob, "true")
	udpApply()
	if res := f.command(t, "mesh-udp", "", "on"); res.Code == 0 || res.Error != "held" {
		t.Fatalf("on under another's variable: %d %q", res.Code, res.Error)
	}
	// And where the file said off at start as well: on would take the file
	// away and leave UDP off all the same.
	if err := setUDP(false); err != nil {
		t.Fatal(err)
	}
	udpApply()
	if res := f.command(t, "mesh-udp", "", "on"); res.Code == 0 || res.Error != "held" || !udpSwitchOff() {
		t.Fatalf("on under another's variable with the file off: %d %q, file %v", res.Code, res.Error, udpSwitchOff())
	}
	// Not without a pinned key's network on this machine.
	t.Setenv(meshEnvVar, "off")
	if res := f.command(t, "mesh-udp", "", "off"); res.Code == 0 || res.Error != "unsupported" {
		t.Fatalf("with the network closed here: %d %q", res.Code, res.Error)
	}
}

// The page's press is answered before the helper starts again: the watcher
// that finds the switch turned waits out the time the answer is given.
func TestUDPWatchLetsThePagesAnswerBack(t *testing.T) {
	f := newMeshFixture(t)
	udpClean(t)
	if err := os.MkdirAll(filepath.Dir(meshPath(udpOffFile)), 0o700); err != nil {
		t.Fatal(err)
	}
	udpApply()
	restarts := make(chan time.Time, 8)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		udpWatchLoop(stop, 5*time.Millisecond, time.Hour, func() { restarts <- time.Now() })
	}()
	defer func() { close(stop); <-done }()

	asked := time.Now()
	if res := f.command(t, "mesh-udp", "", "off"); res.Code != 0 {
		t.Fatalf("off: %d %q", res.Code, res.Error)
	}
	select {
	case at := <-restarts:
		if d := at.Sub(asked); d < udpAnswerTime-200*time.Millisecond {
			t.Fatalf("started again %v after the press, before the answer had its time", d)
		}
	case <-time.After(udpAnswerTime + 5*time.Second):
		t.Fatal("did not start again after the page's press")
	}
}
