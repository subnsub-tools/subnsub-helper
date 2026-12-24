package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var twinWordRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16}$`)

func TestTwinWords(t *testing.T) {
	run := twinRun()
	if !twinWordRe.MatchString(run) {
		t.Fatalf("run word %q is not what the relay takes", run)
	}
	if twinRun() != run {
		t.Fatal("the run word changed within one process")
	}
	a := twinHostWord("acct-1", "0123456789abcdef0123456789abcdef")
	if !twinWordRe.MatchString(a) {
		t.Fatalf("host word %q is not what the relay takes", a)
	}
	// Fixed: the relay compares this word across helper versions, so the
	// recipe may not drift.
	if want := "18jwdQ48mIcCgwk5"; a != want {
		t.Fatalf("host word = %q, want %q", a, want)
	}
	if a != twinHostWord("acct-1", "0123456789abcdef0123456789abcdef") {
		t.Fatal("the host word is not stable")
	}
	if a == twinHostWord("acct-2", "0123456789abcdef0123456789abcdef") {
		t.Fatal("two accounts made one host word")
	}
	if a == twinHostWord("acct-1", "fedcba9876543210fedcba9876543210") {
		t.Fatal("two installations made one host word")
	}
	if twinHostWord("", "x") != "" || twinHostWord("x", "") != "" {
		t.Fatal("a host word from nothing")
	}
}

func TestTwinStamp(t *testing.T) {
	setHome(t, t.TempDir())
	t.Setenv(secondEnv, "")
	said := func(v any) map[string]any {
		b, err := json.Marshal(twinStamp(v, "not a token"))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	for name, v := range map[string]any{"beacon": Beacon{}, "reading": Snapshot{}} {
		m := said(v)
		if m["run"] != twinRun() {
			t.Fatalf("%s: run = %v", name, m["run"])
		}
		if _, ok := m["second"]; ok {
			t.Fatalf("%s: second said unasked", name)
		}
		if _, ok := m["host"]; ok {
			t.Fatalf("%s: a host word from a token with no account in it", name)
		}
		if _, ok := m["split"]; ok {
			t.Fatalf("%s: split said by a helper that never was a copy", name)
		}
	}
	t.Setenv(secondEnv, "1")
	if m := said(Beacon{}); m["second"] != true {
		t.Fatalf("MON_SECOND=1: second = %v", m["second"])
	}
	t.Setenv(secondEnv, "")
	dir := configDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, secondFile), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if m := said(Snapshot{}); m["second"] != true {
		t.Fatalf("the installer's mark: second = %v", m["second"])
	}
	// Anything that is not a push is handed back as it came.
	if got := twinStamp("x", "t"); got != "x" {
		t.Fatalf("twinStamp changed %v", got)
	}
}

func twinFill(t *testing.T, dir string, names []string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func twinHas(dir, name string) bool {
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}

func TestTwinRemint(t *testing.T) {
	setHome(t, t.TempDir())
	dir := configDir()
	kept := []string{"token", "token.current", "name", "trusted-keys", "allowed-clients", "console", "second"}
	twinFill(t, dir, twinIdentityFiles)
	twinFill(t, dir, kept)
	twinFill(t, dir, []string{meshSeedFile + ".new"})
	const old = "AAAAAAAAAAAA"
	if err := os.WriteFile(filepath.Join(dir, "agent-id"), []byte(old+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	if err := twinRemint(dir, now); err != nil {
		t.Fatal(err)
	}
	for _, n := range append(append([]string{}, twinIdentityFiles...), meshSeedFile+".new", twinMarkFile) {
		if twinHas(dir, n) {
			t.Errorf("%s is still there", n)
		}
	}
	for _, n := range kept {
		if !twinHas(dir, n) {
			t.Errorf("%s went, and is the owner's setting", n)
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, "agent-id"))
	if err != nil {
		t.Fatal(err)
	}
	id := cleanID(string(b[:len(b)-1]))
	if id == "" || id == old {
		t.Fatalf("id after = %q", b)
	}
	if !twinNoted(dir, now.Add(time.Hour)) {
		t.Fatal("no note that this directory was split off a copy")
	}
	if twinNoted(dir, now.Add(twinNoteFor+time.Second)) {
		t.Fatal("the note outlived its time")
	}
}

func TestTwinResume(t *testing.T) {
	setHome(t, t.TempDir())
	t.Setenv(agentIDEnv, "")
	dir := configDir()
	twinFill(t, dir, []string{meshSeedFile, "agent-id", "token"})
	twinResume()
	if !twinHas(dir, meshSeedFile) {
		t.Fatal("a new identity made with no mark")
	}
	twinFill(t, dir, []string{twinMarkFile})
	// A running helper holds the directory: the work is its own.
	if f, busy, err := twinLockFile(filepath.Join(dir, twinLockName)); err == nil && !busy && f != nil {
		twinResume()
		if !twinHas(dir, meshSeedFile) || !twinHas(dir, twinMarkFile) {
			t.Fatal("a command did the running helper's work over it")
		}
		f.Close()
	}
	twinResume()
	if twinHas(dir, meshSeedFile) || twinHas(dir, twinMarkFile) || !twinHas(dir, "token") {
		t.Fatal("the work an earlier process began was not finished")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "agent-id"))
	if len(b) < 2 || cleanID(string(b[:len(b)-1])) == "" {
		t.Fatalf("id after = %q", b)
	}
}

func TestTwinRefused(t *testing.T) {
	setHome(t, t.TempDir())
	t.Setenv(secondEnv, "")
	dir := configDir()
	twinFill(t, dir, nil)
	if twinRefused(false) {
		t.Fatal("a plain second helper was told to try again at once")
	}
	if !twinHas(dir, refusedFile) || twinHas(dir, secondFile) {
		t.Fatal("the refusal was not left for the installer, or was waved through")
	}
	twinFill(t, dir, []string{firstReportFile})
	twinAccepted()
	if twinHas(dir, refusedFile) || twinHas(dir, firstReportFile) {
		t.Fatal("the installer's notes outlived an accepted push")
	}
	// Split off a copy two days ago: no longer the reason.
	stale := strconv.FormatInt(time.Now().Add(-48*time.Hour).Unix(), 10)
	if err := os.WriteFile(filepath.Join(dir, twinNoteFile), []byte(stale+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if twinRefused(true) || twinHas(dir, secondFile) {
		t.Fatal("an old note was taken for the reason")
	}
	// Split off a copy a moment ago: the identifier came with the copy.
	fresh := strconv.FormatInt(time.Now().Unix(), 10)
	if err := os.WriteFile(filepath.Join(dir, twinNoteFile), []byte(fresh+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !twinRefused(true) {
		t.Fatal("a fresh copy was not let through")
	}
	if !twinHas(dir, secondFile) || !twinHas(dir, twinNoteFile) {
		t.Fatal("the copy did not mark itself, or lost the note its pushes say `split` by")
	}
	if m, _ := json.Marshal(twinStamp(Beacon{}, "t")); !strings.Contains(string(m), `"split":true`) || !strings.Contains(string(m), `"second":true`) {
		t.Fatalf("a fresh copy's push = %s", m)
	}
	if twinRefused(true) {
		t.Fatal("let through a second time")
	}
}

func TestTwinLockFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), twinLockName)
	f, busy, err := twinLockFile(path)
	if err != nil || busy || f == nil {
		t.Skipf("no lock here: busy=%v err=%v", busy, err)
	}
	if g, busy, _ := twinLockFile(path); !busy || g != nil {
		t.Fatal("the lock was taken twice")
	}
	f.Close()
	g, busy, err := twinLockFile(path)
	if err != nil || busy || g == nil {
		t.Fatalf("the lock was not let go: busy=%v err=%v", busy, err)
	}
	g.Close()
}
