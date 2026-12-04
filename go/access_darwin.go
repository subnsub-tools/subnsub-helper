//go:build darwin

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"time"
)

const accessSupported = true

// accessPane: System Settings, Privacy & Security, Full Disk Access.
const accessPane = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"

// accessFullSys: whether this program has Full Disk Access, told by a file
// only that unlocks: the account's own record of what it allowed. Without it
// the open is refused at once and nobody is asked anything.
func accessFullSys() bool {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	f, err := storageOpen(ctx, filepath.Join(home, "Library/Application Support/com.apple.TCC/TCC.db"))
	if err != nil {
		return false
	}
	f.Close()
	return true
}

var accessOpened atomic.Int64

// accessOpenSys brings System Settings up on the Full Disk Access page, on
// the screen of whoever is signed in at this Mac. A second press within a few
// seconds of one that opened it is that one's.
func accessOpenSys() string {
	now := time.Now().UnixNano()
	if last := accessOpened.Load(); last != 0 && now-last < int64(3*time.Second) {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "/usr/bin/open", accessPane).Run(); err != nil {
		return "no-screen"
	}
	accessOpened.Store(now)
	return ""
}
