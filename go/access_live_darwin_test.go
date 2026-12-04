//go:build darwin

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestAccessLive is run by hand on a real Mac, as a program launchd starts
// (so that the system's answers are for it, not for a terminal or ssh):
//
//	GOOS=darwin go test -c -o access.test .
//	ACCESS_LIVE=1 ./access.test -test.run TestAccessLive -test.v
//
// It reads nothing the system guards and makes it ask nothing: without Full
// Disk Access for the test program, the check is refused at once, Documents
// is held back, and its listing is "access-ask". With ACCESS_LIVE=full it
// expects the switch to be on instead.
func TestAccessLive(t *testing.T) {
	mode := os.Getenv("ACCESS_LIVE")
	if mode == "" {
		t.Skip("set ACCESS_LIVE=1 on a Mac")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	docs := filepath.Join(home, "Documents")
	t0 := time.Now()
	full := accessFullSys()
	t.Logf("accessFullSys=%v in %v, name=%q, asked=%v", full, time.Since(t0).Round(time.Millisecond), accessName(), accessAsked())
	if time.Since(t0) > 3*time.Second {
		t.Fatal("the check waited")
	}
	if full != (mode == "full") {
		t.Fatalf("Full Disk Access: got %v with ACCESS_LIVE=%s", full, mode)
	}
	if accessAsked() {
		t.Skip("this Mac has answered the offer: nothing more to see")
	}
	t0 = time.Now()
	gate := accessGate(docs, true)
	_, code := filesListWithin(docs, filesListWait, true)
	t.Logf("gate=%v list=%q in %v", gate, code, time.Since(t0).Round(time.Millisecond))
	if full {
		if gate || code != "" {
			t.Fatalf("with Full Disk Access Documents is read: gate=%v code=%q", gate, code)
		}
		return
	}
	if !gate || code != "access-ask" {
		t.Fatalf("without it Documents is held back: gate=%v code=%q", gate, code)
	}
	if time.Since(t0) > 2*time.Second {
		t.Fatal("holding it back waited on something")
	}
}
