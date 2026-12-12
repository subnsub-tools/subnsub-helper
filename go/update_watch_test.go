package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A service as a watch sees it: what its process is at each second, and what
// changes it.
type fakeService struct {
	at       time.Duration
	pids     func(at time.Duration, reloads int, restored bool) (int, bool)
	reloads  int
	restored bool
	since    time.Duration // the last reload
	refuses  error
}

func (s *fakeService) watch() handoverWatch {
	return handoverWatch{
		pid:     func() (int, bool) { return s.pids(s.at-s.since, s.reloads, s.restored) },
		reload:  func() error { s.reloads++; s.since = s.at; return nil },
		restore: func() error { s.restored = s.refuses == nil; return s.refuses },
		sleep:   func(d time.Duration) { s.at += d },
	}
}

func TestHandoverWatch(t *testing.T) {
	sec := time.Second
	cases := []struct {
		name     string
		pids     func(at time.Duration, reloads int, restored bool) (int, bool)
		refuses  error
		want     string
		reloads  int
		restored bool
		within   time.Duration
	}{
		{"the exec was made: one process all along",
			func(time.Duration, int, bool) (int, bool) { return 7, true }, nil, "", 0, false, 15 * sec},
		{"the exec was not made, or launchd started it again by itself",
			func(at time.Duration, _ int, _ bool) (int, bool) {
				if at < 4*sec {
					return 0, true
				}
				return 9, true
			}, nil, "", 0, false, 20 * sec},
		{"2026-12-13: killed, and launchd refuses it until the job is loaded again",
			func(at time.Duration, reloads int, _ bool) (int, bool) {
				if reloads == 0 {
					return 0, true
				}
				return 11, true
			}, nil, "reloaded", 1, false, 30 * sec},
		{"the new version does not run at all",
			func(_ time.Duration, _ int, restored bool) (int, bool) {
				if !restored {
					return 0, true
				}
				return 12, true
			}, nil, "restored", 2, true, 45 * sec},
		{"the new version starts and dies, again and again",
			func(at time.Duration, reloads int, restored bool) (int, bool) {
				if restored {
					return 12, true
				}
				if n := int(at / (30 * sec)); at%(30*sec) < 3*sec {
					return 100 + 10*reloads + n, true
				}
				return 0, true
			}, nil, "restored", 2, true, 60 * sec},
		{"another process every second: not up, and not for ever",
			func(at time.Duration, _ int, _ bool) (int, bool) { return 100 + int(at/sec), true },
			nil, "down", 2, true, 200 * sec},
		{"the program there is not this update's any more",
			func(time.Duration, int, bool) (int, bool) { return 0, true }, os.ErrInvalid, "down", 1, false, 30 * sec},
		{"somebody unloaded the job: left alone",
			func(time.Duration, int, bool) (int, bool) { return 0, false }, nil, "", 0, false, sec},
	}
	for _, c := range cases {
		s := &fakeService{pids: c.pids, refuses: c.refuses}
		if got := s.watch().run(); got != c.want || s.reloads != c.reloads || s.restored != c.restored {
			t.Errorf("%s: %q after %d reloads, restored %v; want %q, %d, %v", c.name, got, s.reloads, s.restored, c.want, c.reloads, c.restored)
		}
		if s.at > c.within {
			t.Errorf("%s: took %v, more than %v", c.name, s.at, c.within)
		}
	}
}

func TestRestorePrevious(t *testing.T) {
	dir := t.TempDir()
	self, prev := filepath.Join(dir, "helper"), filepath.Join(dir, "helper.prev")
	os.WriteFile(self, []byte("new"), 0o755)
	os.WriteFile(prev, []byte("old"), 0o755)
	installed, _ := os.Stat(self)
	if err := restorePrevious(self, prev, installed); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{self, prev} {
		if b, _ := os.ReadFile(p); string(b) != "old" {
			t.Errorf("%s holds %q", filepath.Base(p), b)
		}
	}
	if _, err := os.Lstat(self + ".back"); err == nil {
		t.Error("a file was left behind")
	}
	// Installed again meanwhile, by hand or by an update: not ours to undo.
	os.Remove(self)
	os.WriteFile(self, []byte("newer"), 0o755)
	if err := restorePrevious(self, prev, installed); err == nil {
		t.Error("another file was replaced")
	}
	if b, _ := os.ReadFile(self); string(b) != "newer" {
		t.Errorf("the service's file holds %q", b)
	}
}

func TestUpdateUndoneIsLeftToThePerson(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := updateUndone(); got != "" {
		t.Fatalf("with no note: %q", got)
	}
	note := handoverNote{At: time.Now().Unix(), Version: "2099.01.01.1", From: helperVersion, Result: "restored"}
	handoverSay(configDir(), note)
	if got := updateUndone(); got != note.Version {
		t.Fatalf("after one was taken back: %q", got)
	}
	note.Result = "reloaded"
	handoverSay(configDir(), note)
	if got := updateUndone(); got != "" {
		t.Fatalf("after one that only had to be loaded again: %q", got)
	}
	// It was installed after all: nothing is held back.
	note.Result, note.Version = "restored", helperVersion
	handoverSay(configDir(), note)
	if got := updateUndone(); got != "" {
		t.Fatalf("running the very version: %q", got)
	}
}
