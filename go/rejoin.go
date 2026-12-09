package main

import (
	"os"
	"path/filepath"
)

// A computer the owner removed from the Dashboard (the × on its card) is
// refused by the relay from then on: 410 "machine removed" to every push.
// Its helper was never uninstalled, so it is still here, and the one way back
// is to install it again on this computer. The installer says so with the
// rejoin subcommand, which leaves a mark; the next push carries it (rejoin,
// in the signed body), the relay takes that push and lifts the refusal, and
// the mark goes once a push has been accepted.
//
// The mark is a file and not a flag to the service, because the installer
// writes it before the service it starts has read anything.

const rejoinFile = "rejoin"

// relayRemoved is what the relay answers a removed computer's push with.
const relayRemoved = "machine removed"

// removedEvery is how often a removed computer still asks: often enough that
// a removal taken back by other means is noticed within the day, seldom
// enough to be no load. Installing again does not wait for it: the service
// starts anew and pushes at once.
const removedEvery = 3600.0

// rejoinPath is where the mark is kept; "" where this helper has no
// directory of its own, and then there is no mark: a file of that name in
// whatever directory it was started from is somebody else's.
func rejoinPath() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, rejoinFile)
}

// rejoinAsk leaves the mark.
func rejoinAsk() error {
	dir := configDir()
	if dir == "" {
		return os.ErrNotExist
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(rejoinPath(), []byte("1\n"), 0o600)
}

// rejoinDue reports whether the next push is to carry the mark.
func rejoinDue() bool {
	p := rejoinPath()
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

// rejoinDone takes the mark away: a push that carried it was accepted.
func rejoinDone() {
	if p := rejoinPath(); p != "" {
		_ = os.Remove(p)
	}
}
