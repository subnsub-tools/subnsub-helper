package main

/* ── after an update on a Mac: is the new version running? ──

   The handover (restart.go) is an exec in place, and on every system but one
   it either happens or returns an error to a process that is still running.
   On macOS it can also end the process: the kernel reads the new file's
   signature inside execve, and one it cannot take is a kill, with nothing
   left to return to. launchd then starts the job again, and can refuse that
   too: it remembers which program the job was, and the file is another one
   now. KeepAlive does not help a job in that state. A Mac was without its
   helper for twenty minutes this way on 2026-12-13, and for one minute on
   2026-12-07. (What made the signature unreadable is put right in
   updateTry; this is for whatever comes next.)

   So the outgoing process leaves somebody behind who can see the outcome:
   the version it is, run from the copy kept beside the new one (.prev), in a
   session of its own, so that neither launchd nor the handover takes it
   along. It watches for a minute at most, and it

     1. does nothing where the service has one process that stays;
     2. loads the job again where it has none, which is what install.sh does
        and what makes launchd read the program anew;
     3. puts the previous version back where that did not help, and loads
        the job once more.

   It never touches a job somebody unloaded, and never a program file that is
   not the one this update put there. What it did is left in update-watch
   for the helper that comes up (updateUndone): a version that was taken back
   is not installed again by the timer. */

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

const (
	updateWatchFile = "update-watch"

	handoverSteady = 12 * time.Second // one process for so long: it runs
	handoverGone   = 8 * time.Second  // none for so long: it does not
	handoverLimit  = 60 * time.Second // neither by then: it comes and goes
)

// handoverNote is what update-watch holds.
type handoverNote struct {
	At      int64  `json:"at"`
	Version string `json:"version"` // the one that was installed
	From    string `json:"from"`    // the one before it
	Result  string `json:"result"`  // reloaded | restored | down
}

// handoverWatch is the watch with the service taken out of it, so that it
// can be gone through in a test.
type handoverWatch struct {
	// The service's process, 0 where it has none; false where there is no
	// such service to ask about.
	pid     func() (int, bool)
	reload  func() error
	restore func() error
	sleep   func(time.Duration)
}

// run is what came of it: "" where there was nothing to do.
func (w handoverWatch) run() string {
	up, there := w.settled()
	if up || !there {
		return ""
	}
	// Its error is not the end of it: an unload that failed and a load that
	// worked is a service that runs, and that is what is looked at.
	w.reload()
	if up, _ = w.settled(); up {
		return "reloaded"
	}
	if w.restore() != nil {
		return "down"
	}
	w.reload()
	if up, _ = w.settled(); up {
		return "restored"
	}
	return "down"
}

// settled: whether the service has one process that stays, and whether there
// is such a service at all.
func (w handoverWatch) settled() (up, there bool) {
	const step = time.Second
	last := 0
	var same, gone time.Duration
	for spent := time.Duration(0); spent < handoverLimit; spent += step {
		pid, ok := w.pid()
		switch {
		case !ok:
			return false, false
		case pid == 0:
			last, same = 0, 0
			if gone += step; gone >= handoverGone {
				return false, true
			}
		case pid != last:
			last, same, gone = pid, 0, 0
		default:
			if same += step; same >= handoverSteady {
				return true, true
			}
		}
		w.sleep(step)
	}
	return false, true
}

// handoverSay leaves the outcome for the helper that comes up.
func handoverSay(dir string, n handoverNote) {
	b, err := json.Marshal(n)
	if err != nil || dir == "" {
		return
	}
	path := filepath.Join(dir, updateWatchFile)
	if os.WriteFile(path+".new", append(b, '\n'), 0o600) != nil || renameOver(path+".new", path) != nil {
		os.Remove(path + ".new")
	}
}

func handoverRead() (n handoverNote) {
	dir := configDir()
	if dir == "" {
		return
	}
	if b, err := os.ReadFile(filepath.Join(dir, updateWatchFile)); err == nil && len(b) < 4096 {
		json.Unmarshal(b, &n)
	}
	return
}

// updateUndone is the version that did not start here and was taken back, ""
// where there is none. The timer leaves it alone, or it would be installed
// and taken back every hour; a later one is installed as usual, and so is
// this one when somebody asks for it.
func updateUndone() string {
	if n := handoverRead(); n.Result == "restored" && n.Version != helperVersion {
		return n.Version
	}
	return ""
}

// noteHandover is what the helper says of a watch that had to act. Asked
// some time after the start: the watch ends when it has seen the service stay
// up, and only then writes what it did.
func noteHandover() {
	n := handoverRead()
	if n.At == 0 || time.Since(time.Unix(n.At, 0)) > 10*time.Minute {
		return
	}
	switch n.Result {
	case "reloaded":
		warnf("update: %s did not start by itself here; it was loaded again", n.Version)
	case "restored":
		warnf("update: %s did not start here; %s was put back", n.Version, n.From)
		updState.Lock()
		if updState.last == nil {
			updState.last = &updateLast{At: n.At, Result: "failed"}
		}
		updState.Unlock()
	}
}

// sameInstalled says whether the file at the service's path is still the one
// the update put there: the same file, and the same size and time. A file
// system hands a removed file's number to the next file it makes, so a file
// written there since can look like the same file by its number alone.
func sameInstalled(now, installed os.FileInfo) bool {
	return os.SameFile(now, installed) && now.Size() == installed.Size() && now.ModTime().Equal(installed.ModTime())
}

// restorePrevious puts the kept copy back under the service's name, unless
// the file there is no longer the one the update put there. The copy stays.
// A second name for the same file where the file system has those: its
// signature has been read and is good, and nothing is written.
func restorePrevious(self, prev string, installed os.FileInfo) error {
	now, err := os.Stat(self)
	if err != nil || !sameInstalled(now, installed) {
		return os.ErrInvalid
	}
	tmp := self + ".back"
	os.Remove(tmp)
	if os.Link(prev, tmp) != nil {
		if err := copyFile(prev, tmp); err != nil {
			return err
		}
	}
	if err := renameOver(tmp, self); err != nil {
		os.Remove(tmp)
		return err
	}
	syncDir(filepath.Dir(self))
	return nil
}
