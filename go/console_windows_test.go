//go:build windows

package main

import (
	"strings"
	"testing"
	"time"
)

// console_test.go's two, as lines for cmd.

func TestRunConsoleCommandOnWindows(t *testing.T) {
	r := runConsoleCommand("w1", "echo a& echo e 1>&2& exit /b 3")
	if r.ID != "w1" {
		t.Fatalf("id %q", r.ID)
	}
	if r.Code != 3 {
		t.Fatalf("exit code %d, want 3: %+v", r.Code, r)
	}
	// stdout and stderr land in one stream, the way a terminal shows them.
	if !strings.Contains(r.Out, "a") || !strings.Contains(r.Out, "e") {
		t.Fatalf("output %q", r.Out)
	}
	if r.Error != "" {
		t.Fatalf("unexpected error %q", r.Error)
	}
}

// A program started behind the line keeps the output pipe open after cmd
// has gone: the answer must not wait for it.
func TestRunConsoleCommandSurvivesAStartedChildOnWindows(t *testing.T) {
	done := make(chan consoleResult, 1)
	go func() {
		done <- runConsoleCommand("w2", "start /b ping -n 60 127.0.0.1 >nul & echo started")
	}()
	select {
	case r := <-done:
		if !strings.Contains(r.Out, "started") {
			t.Fatalf("output %q", r.Out)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("a started child held the command open")
	}
}
