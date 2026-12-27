package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Two computers under one machine id, and two helpers on one computer.
//
// This computer's id is a file in the helper's own directory (agent.go) and
// so are its keys. A disk image, a virtual machine made from another, a home
// directory restored somewhere else: the directory is copied, and two
// helpers report under one id with one key — one card on the Dashboard
// that says whichever spoke last. Neither of the two can see that from where
// it is; the relay can, given two things to go by, so every push says them
// (in the signed body, to the relay alone, never on the tunnel):
//
//	run     a random word made when this process started.
//	host    a hash of the operating system installation's own identifier
//	        (hostid.go) with the account's id: the same from every helper on
//	        this installation, different on another, and nothing to anybody
//	        who has not the identifier already. Empty where the system has no
//	        identifier this helper reads (Windows, Android).
//	second  the owner said this helper shares its computer, or its
//	        computer's identifier, with another on purpose: the installer's
//	        --second, or MON_SECOND=1 (containers started from one image all
//	        carry the image's identifier). `host` is then left out.
//	split   this helper made itself a new identity within the last day
//	        because it was a copy (twinNoteFile): a new computer, which the
//	        relay must not take for the original installed again — it still
//	        carries the original's name, and may carry its identifier.
//
// The relay's rules are monitor-worker/src/twin.js. What comes back is one
// of two refusals, each a 409 with words:
//
// "machine id in use on another computer" (twinSplitWords): another helper
// is reporting under this id and this one is the copy. It becomes a computer
// of its own: a new id, and every key that says who this computer is made
// anew (twinIdentityFiles) — a copy that kept the original's keys could sign
// as it, open what was sealed for it and sit at its address. Then the helper
// starts over and comes back as a new card. What the owner set (the token,
// the name, the switches, which browsers may watch, the tiles) stays: it is
// the same owner's computer. A helper whose id is pinned from outside
// (MON_AGENT_ID) cannot give itself another and says so instead; so does one
// that finds another process holding this very directory (twinAlone) — that
// is one computer running the helper twice, and the files are not this
// process's to replace.
//
// "another helper on this computer" (twinSecondWords): this is a new id on
// an installation that already has a helper reporting. Refused until that
// one has stopped, or until the owner says it is meant (--second). Written
// where the installer finds it (refusedFile), so the person installing is
// told at once and not by a card that never appears.

// Both are the relay's own words (monitor-worker/src/twin.js): compared, never
// shown, so they stay as the relay says them.
const (
	twinSplitWords  = "machine id in use on another computer"
	twinSecondWords = "another helper on this computer"

	// A new identity is being made: finished by whichever helper process
	// starts next, if this one dies between the first file and the last.
	twinMarkFile = "twin-split"
	// This directory was split off a copy, and when (unix seconds). For
	// twinNoteFor after that every push says `split`, and being refused as
	// a second helper means the copy carried the installation's identifier
	// with it — a virtual machine made from a template — and is answered
	// by saying `second`.
	twinNoteFile = "twin-note"
	twinNoteFor  = 24 * time.Hour

	secondFile   = "second"
	secondEnv    = "MON_SECOND"
	refusedFile  = "refused"
	twinLockName = "run.lock"
	// Left by the installer and taken away by the first accepted push: how
	// the installer knows to stop waiting for a refusal.
	firstReportFile = "first-report"

	// How often a helper refused as a second one asks again: the refusal
	// ends by itself a couple of minutes after the other helper stops.
	twinSecondEvery = 120.0
)

// twinIdentityFiles is what says WHICH computer this is, and what was
// recorded about the computer the directory was copied from. Each is made
// anew by its owner when it is missing.
var twinIdentityFiles = []string{
	// this computer's key, the keys it dials the owner's other computers
	// with, and what it holds of the owner's network under that key
	meshSeedFile, meshPeersFile, meshCarryFile, netFile, joinFile, joinSeedFile,
	// the tunnel's node key and what its address is made of
	"tailcat.key", "tailcat.psk", addressFileName,
	// the spare road's key, the key readings are sealed under, the probes' key
	econKeyFile, sealDataFile, probesKeyFile,
	// the app's pairing
	putSeedFile, putPeersFile,
	// being the Main Helper is not copied
	primarySignFile, primarySeedFile, primaryRosterFile, primaryTicketsFile, primaryDropsFile,
	// the other computer's installation, silences and reach
	hostIDFile, outageFile, outageDeclareFile, reachFile,
	rejoinFile, refusedFile,
}

// twinRun is this process's word: twelve random bytes.
var twinRun = sync.OnceValue(func() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(b)
})

var twinCode = sync.OnceValue(hostIdentity)

// twinHostWord is the installation word: what the relay compares, and
// nothing it can turn back into the identifier.
func twinHostWord(account, code string) string {
	if account == "" || code == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("subnsub-host-v1\n" + account + "\n" + code))
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

func twinHost(token string) string {
	account, ok := tokenIdentity(strings.TrimSpace(token))
	if !ok {
		return ""
	}
	return twinHostWord(account, twinCode())
}

// twinSecond reports whether the owner said this helper shares its computer
// or its computer's identifier on purpose.
func twinSecond() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(secondEnv))) {
	case "1", "on", "true", "yes":
		return true
	}
	if dir := configDir(); dir != "" {
		if _, err := os.Stat(filepath.Join(dir, secondFile)); err == nil {
			return true
		}
	}
	return false
}

// twinStamp puts the three on one push.
func twinStamp(v any, token string) any {
	run := twinRun()
	if run == "" {
		return v
	}
	second := twinSecond()
	host := ""
	if !second {
		host = twinHost(token)
	}
	split := false
	if dir := configDir(); dir != "" {
		split = twinNoted(dir, time.Now())
	}
	switch b := v.(type) {
	case Beacon:
		b.Run, b.Host, b.Second, b.Split = run, host, second, split
		return b
	case Snapshot:
		b.Run, b.Host, b.Second, b.Split = run, host, second, split
		return b
	}
	return v
}

// ── one directory, one process ───────────────────────────────────────────

var twinLock struct {
	sync.Mutex
	f *os.File
}

// twinAlone reports whether this process is the only helper reporting from
// its directory: it holds the directory's lock, or can take it now. The
// push loop asks at its start, so the first one there holds it; a helper
// started beside it does not, for as long as the first one lives. Where the
// lock cannot be asked (no directory, a file system without locks), the
// answer is yes: that is every helper as it was before.
func twinAlone() bool {
	twinLock.Lock()
	defer twinLock.Unlock()
	if twinLock.f != nil {
		return true
	}
	dir := configDir()
	if dir == "" {
		return true
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return true
	}
	f, busy, err := twinLockFile(filepath.Join(dir, twinLockName))
	if busy {
		return false
	}
	if err == nil {
		twinLock.f = f
	}
	return true
}

// ── becoming a computer of its own ───────────────────────────────────────

// twinSplit answers the relay's "this id is in use on another computer".
// Where it can, it makes this computer a new identity and starts the helper
// over, and does not return on the platforms where starting over replaces
// the process. It returns false where nothing was changed, and has then said
// why.
func twinSplit() bool {
	if cleanID(os.Getenv(agentIDEnv)) != "" {
		warnf("another computer is reporting under this machine id, and the id is set from outside (%s): give each computer its own, or leave it unset", agentIDEnv)
		return false
	}
	dir := configDir()
	if dir == "" {
		warnf("another computer is reporting under this machine id, and there is no directory here to keep a new one in")
		return false
	}
	if !twinAlone() {
		warnf("another subnsub process is reporting from %s on this computer; this one stops reporting", dir)
		return false
	}
	warnf("another computer is reporting under this machine id (a copied disk or directory): this one becomes a computer of its own, with a new id and new keys")
	if err := twinRemint(dir, time.Now()); err != nil {
		warnf("could not make a new identity: %v", err)
		return false
	}
	restartSelf()
	return true
}

// twinRemint replaces the identity in dir. The mark goes down first and
// comes up last: neither half-way state is one to run in (the old keys under
// a new id are still the other computer's keys; new keys under the old id
// are refused by the relay, which holds that id for the old key), so a
// helper that finds the mark finishes the work before it reads anything.
func twinRemint(dir string, now time.Time) error {
	mark := filepath.Join(dir, twinMarkFile)
	if err := os.WriteFile(mark, []byte("1\n"), 0o600); err != nil {
		return err
	}
	for _, name := range twinIdentityFiles {
		for _, p := range []string{name, name + ".new"} {
			if err := os.Remove(filepath.Join(dir, p)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	if err := writeID(dir, filepath.Join(dir, "agent-id"), newID()); err != nil {
		return err
	}
	note := strconv.FormatInt(now.Unix(), 10) + "\n"
	if err := os.WriteFile(filepath.Join(dir, twinNoteFile), []byte(note), 0o600); err != nil {
		return err
	}
	return os.Remove(mark)
}

// twinResume finishes a new identity that an earlier process began. Called
// before anything reads this computer's id or keys, by every command — so
// under the directory's lock: while a running helper holds it the work is
// that helper's (it is in the middle of it, or done), and a command that saw
// the mark a moment before it went must not do the work a second time over
// the keys the restarted helper has just made.
func twinResume() {
	dir := configDir()
	if dir == "" || cleanID(os.Getenv(agentIDEnv)) != "" {
		return
	}
	mark := filepath.Join(dir, twinMarkFile)
	if _, err := os.Stat(mark); err != nil {
		return
	}
	f, busy, _ := twinLockFile(filepath.Join(dir, twinLockName))
	if busy {
		return
	}
	if f != nil {
		defer f.Close()
	}
	if _, err := os.Stat(mark); err != nil {
		return
	}
	if err := twinRemint(dir, time.Now()); err != nil {
		warnf("could not finish making this computer's new identity: %v", err)
	}
}

// twinNoted reports whether this directory was split off a copy within
// twinNoteFor.
func twinNoted(dir string, now time.Time) bool {
	b, err := os.ReadFile(filepath.Join(dir, twinNoteFile))
	if err != nil {
		return false
	}
	at, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || at <= 0 {
		return false
	}
	age := now.Sub(time.Unix(at, 0))
	return age > -time.Hour && age < twinNoteFor
}

// twinRefused answers the relay's "another helper on this computer". It
// returns true where the next push will say something else and is worth
// sending at once: this directory was split off a copy a moment ago, so the
// installation's identifier came with the copy and the helper it names is
// the original, on another computer.
func twinRefused(said bool) bool {
	dir := configDir()
	if dir == "" {
		if !said {
			warnf("another subnsub is already reporting from this computer")
		}
		return false
	}
	if !twinSecond() && twinNoted(dir, time.Now()) {
		// The note stays: the pushes go on saying `split` for its day.
		if err := os.WriteFile(filepath.Join(dir, secondFile), []byte("1\n"), 0o600); err == nil {
			warnf("this computer has the same installation identifier as the one it was copied from; reporting as a computer of its own")
			return true
		}
	}
	if !said {
		const words = "another subnsub is already reporting from this computer. Use that one, or uninstall it first; to run a second one here on purpose (another user, containers from one image), install with --second or set MON_SECOND=1."
		warnf("%s", words)
		_ = os.WriteFile(filepath.Join(dir, refusedFile), []byte(words+"\n"), 0o600)
	}
	return false
}

// twinAccepted takes the installer's two notes away: a push was accepted.
func twinAccepted() {
	if dir := configDir(); dir != "" {
		_ = os.Remove(filepath.Join(dir, refusedFile))
		_ = os.Remove(filepath.Join(dir, firstReportFile))
	}
}
