package main

// What keeps the Telegram sign-ins. On 2026-12-19 two accounts were signed out
// and deleted from the main helper without anyone asking for it: the helper's
// own tests ran on that computer, and ending the primary role deleted the
// folder from a goroutine that looked it up after the test had put the real
// HOME back. Nothing said who had done it, and there was no second copy.
//
// Since then only two things end a sign-in: the owner removing it (disable,
// logout, remove, other API credentials), and an uninstall. Turning Telegram
// off, or the primary role ending, stops the client and leaves the files.
// Each change is noted with the computer that asked (tgNoteDown), beside the
// folder and not in it. And one other computer of the owner's keeps a copy of
// the sign-ins, which its Out! encrypts: do "copy" gives it, do "restore"
// brings it back where the folder is gone.

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	tgNotesFile = "telegram-log.jsonl"
	tgNotesMax  = 64 << 10
	tgNotesKeep = 100
	// The copy as it travels, packed. Sixteen accounts are about 30 KB.
	tgCopyMax = 40 << 10
	// The computer that keeps the copy, once it has not been heard from for
	// this long, gives way to another that asks.
	tgKeeperAway = 7 * 24 * 60 * 60
	tgKeeperSeen = 24 * 60 * 60
)

// tgFrom is the computer a request comes from: a member by its key on the
// tunnel, or this one.
type tgFromKey struct{}

func tgFrom(ctx context.Context) string {
	if s, _ := ctx.Value(tgFromKey{}).(string); s != "" {
		return s
	}
	return agentID()
}

// tgNote is one line of the record. Do is off, on, disable, logout, remove,
// credentials, signed-in, already-signed-in, signed-out (Telegram ended it), role-ended or restored.
type tgNote struct {
	At      int64  `json:"at"`
	Do      string `json:"do"`
	By      string `json:"by,omitempty"`
	Account string `json:"account,omitempty"`
}

func tgNotes() []tgNote {
	path := primaryPath(tgNotesFile)
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var notes []tgNote
	for _, line := range bytes.Split(b, []byte{'\n'}) {
		var n tgNote
		if json.Unmarshal(line, &n) == nil && n.Do != "" {
			notes = append(notes, n)
		}
	}
	return notes
}

func tgNoteDown(do, by, account string) {
	path := primaryPath(tgNotesFile)
	if path == "" {
		return
	}
	warnf("telegram: %s, asked by %s", do, cmp.Or(by, "nobody"))
	line, _ := json.Marshal(tgNote{At: time.Now().Unix(), Do: do, By: by, Account: account})
	line = append(line, '\n')
	if st, err := os.Stat(path); err == nil && st.Size() > tgNotesMax {
		notes := tgNotes()
		var kept bytes.Buffer
		for _, n := range notes[max(0, len(notes)-tgNotesKeep):] {
			b, _ := json.Marshal(n)
			kept.Write(append(b, '\n'))
		}
		tgWrite(path, append(kept.Bytes(), line...))
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		warnf("telegram: could not note it down: %v", err)
		return
	}
	defer f.Close()
	f.Write(line)
}

// tgLast is what Out! says about a Telegram that is off.
type tgLast struct {
	Do string `json:"do"`
	By string `json:"by,omitempty"`
	At int64  `json:"at"`
}

type tgKeeper struct {
	By string `json:"by"`
	At int64  `json:"at"`
}

// tgCopyInfo tells the owner's computers which of them keeps the copy, and
// what the copy would hold now: a keeper with another mark asks for it again.
type tgCopyInfo struct {
	Mark string `json:"mark"`
	By   string `json:"by,omitempty"`
}

// mark names the sign-ins: it changes when one is added, ended or replaced,
// and is empty when there is none to keep.
func (a *tgApp) mark() string {
	lines := []string{a.Hash}
	for _, p := range a.Profiles {
		if p.Valid {
			lines = append(lines, p.Account+"/"+p.Dir)
		}
	}
	if len(lines) == 1 {
		return ""
	}
	sort.Strings(lines[1:])
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:8])
}

func (a *tgApp) keeper() string {
	if a.Keeper == nil || time.Now().Unix()-a.Keeper.At > tgKeeperAway {
		return ""
	}
	return a.Keeper.By
}

func (a *tgApp) copyInfo() *tgCopyInfo {
	mark := a.mark()
	if mark == "" {
		return nil
	}
	return &tgCopyInfo{Mark: mark, By: a.keeper()}
}

// tgOffState is the answer while Telegram is off: turned off with the
// accounts still here, removed, never set up, or gone though nobody removed it.
func tgOffState() tgState {
	st := tgState{State: "off", Accounts: []tgAccount{}, Settings: tgDefaults(false), Progress: map[string]int{}}
	if !primaryIsPrimary() {
		return st
	}
	st.Primary = agentID()
	notes := tgNotes()
	if app := tgReadKept(); app != nil {
		names := []string{}
		for _, p := range app.Profiles {
			if p.Valid {
				names = append(names, cmp.Or(p.Name, p.Username, p.Phone))
			}
		}
		st.Kept, st.Copy = &names, app.copyInfo()
	} else {
		st.Lost = len(notes) > 0 && notes[len(notes)-1].Do != "disable"
	}
	for i := len(notes) - 1; i >= 0 && !st.Lost; i-- {
		if n := notes[i]; n.Do == "off" || n.Do == "disable" {
			st.Last = &tgLast{Do: n.Do, By: n.By, At: n.At}
			break
		}
	}
	return st
}

// tgSwitchLocked turns Telegram off or on again, for backups and chats alike,
// with tgLife and tgRun held. The accounts stay signed in.
func tgSwitchLocked(app *tgApp, off bool, by string) string {
	switch {
	case app == nil:
		return "off"
	case app.Off == off:
		return ""
	case app.Version != 2 || app.Upgrade:
		return "not-ready"
	case app.Pending != "":
		return "busy"
	}
	tgDrainLocked()
	// What the client still said while it ended is kept.
	if app = tgReadKept(); app == nil {
		return "failed"
	}
	app.Off = off
	if !off {
		app.resetSince() // What came to the Shelf meanwhile is not sent.
	}
	if app.save() != nil {
		return "failed"
	}
	tgRun.st = tgState{}
	if off {
		tgNoteDown("off", by, "")
	} else {
		tgNoteDown("on", by, "")
	}
	return ""
}

// tgRetire ends what the primary role ran. The sign-ins stay: they are the
// owner's to end, and work again should the role come back. Nothing here may
// touch a file later than it returns.
func tgRetire() {
	if tgReadKept() != nil {
		tgNoteDown("role-ended", "", "")
	}
	go func() {
		tgLife.Lock()
		defer tgLife.Unlock()
		tgRun.Lock()
		defer tgRun.Unlock()
		if primaryIsPrimary() {
			return // The role is back already.
		}
		tgDrainLocked()
		tgRun.stopping = false
		tgRun.st = tgState{}
	}()
}

// tgBundle is the copy: the account list without pictures, and each account's
// session as the client keeps it.
type tgBundle struct {
	V        int               `json:"v"`
	At       int64             `json:"at"`
	Primary  string            `json:"primary"`
	App      tgApp             `json:"app"`
	Sessions map[string][]byte `json:"sessions"`
}

// tgGiveCopy gives the sign-ins to the one computer that keeps them besides
// this one. Like tgGiveApp it answers a member's key on the tunnel and no one
// else: this computer's own Out! would keep it on the same disk.
func tgGiveCopy(ctx context.Context) json.RawMessage {
	if !primaryIsPrimary() {
		return tgRefusal("not-primary")
	}
	by := tgFrom(ctx)
	if by == agentID() {
		return tgRefusal("bad-args")
	}
	tgRun.Lock()
	defer tgRun.Unlock()
	app := tgReadKept()
	if app == nil {
		return tgRefusal("off")
	}
	if tgRun.stopping || app.Version != 2 || app.Upgrade {
		return tgRefusal("not-ready")
	}
	mark := app.mark()
	if mark == "" {
		return tgRefusal("signed-out")
	}
	if k := app.keeper(); k != "" && k != by {
		return tgRefusal("kept")
	}
	b := tgBundle{V: 1, At: time.Now().Unix(), Primary: agentID(), App: *app, Sessions: map[string][]byte{}}
	b.App.Keeper, b.App.Pending, b.App.Expected, b.App.Profiles = nil, "", "", nil
	for _, p := range app.Profiles {
		p.Avatar, p.Photo = "", ""
		if p.Valid {
			s, err := os.ReadFile(filepath.Join(tgDir(), p.Dir, tgSessionFile))
			if err != nil || !json.Valid(s) {
				return tgRefusal("not-ready") // The client is writing it.
			}
			b.Sessions[p.Dir] = s
		}
		b.App.Profiles = append(b.App.Profiles, p)
	}
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	if json.NewEncoder(z).Encode(b) != nil || z.Close() != nil || packed.Len() > tgCopyMax {
		return tgRefusal("failed")
	}
	app.Keeper = &tgKeeper{By: by, At: b.At}
	if app.save() != nil {
		return tgRefusal("failed")
	}
	out, _ := json.Marshal(map[string]any{"ok": true, "mark": mark, "at": b.At, "primary": b.Primary, "data": packed.Bytes()})
	return out
}

// tgKeeperHere notes, once a day, that the keeper is still about.
func tgKeeperHere(by string) {
	tgRun.Lock()
	defer tgRun.Unlock()
	if tgRun.stopping {
		return
	}
	if app := tgReadKept(); app != nil && app.Keeper != nil && app.Keeper.By == by && time.Now().Unix()-app.Keeper.At > tgKeeperSeen {
		app.Keeper.At = time.Now().Unix()
		app.save()
	}
}

func tgUnpack(packed []byte) *tgBundle {
	z, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(z, 1<<20))
	var b tgBundle
	if err != nil || json.Unmarshal(raw, &b) != nil || b.V != 1 {
		return nil
	}
	// By the same rules as the file it becomes.
	app, _ := json.Marshal(b.App)
	if a := tgParseApp(app); a == nil || a.Version != 2 || a.Pending != "" {
		return nil
	}
	for _, p := range b.App.Profiles {
		if p.Valid && !json.Valid(b.Sessions[p.Dir]) {
			return nil
		}
	}
	return &b
}

// tgRestore brings the copy back to a primary that has no sign-ins. What was
// ended here by hand after the copy was made stays ended.
func tgRestore(ctx context.Context, packed []byte) string {
	b := tgUnpack(packed)
	if b == nil {
		return "bad-args"
	}
	tgLife.Lock()
	defer tgLife.Unlock()
	tgRun.Lock()
	defer tgRun.Unlock()
	root := tgDir()
	switch {
	case !primaryIsPrimary():
		return "not-primary"
	case root == "":
		return "failed"
	case tgReadKept() != nil:
		return "stale"
	}
	app := b.App
	for _, n := range tgNotes() {
		if n.At < b.At {
			continue
		}
		switch p := app.profile(n.Account); n.Do {
		case "disable":
			return "ended"
		case "off", "on":
			app.Off = n.Do == "off"
		case "logout", "remove":
			if p == nil {
				continue
			}
			if app.Active == n.Account {
				app.Active = ""
			}
			p.Dir, p.Valid = "", false
			if n.Do == "remove" {
				for i := range app.Profiles {
					if app.Profiles[i].Account == n.Account {
						app.Profiles = append(app.Profiles[:i], app.Profiles[i+1:]...)
						break
					}
				}
			}
		}
	}
	if app.mark() == "" {
		return "ended"
	}
	list := filepath.Join(root, tgAppFile)
	if _, err := os.Stat(list); err == nil && os.Rename(list, list+".unreadable") != nil {
		return "failed"
	}
	for _, p := range app.Profiles {
		if !p.Valid {
			continue
		}
		dir := filepath.Join(root, p.Dir)
		if os.MkdirAll(dir, 0o700) != nil || os.Chmod(root, 0o700) != nil {
			return "failed"
		}
		file := filepath.Join(dir, tgSessionFile)
		if st, err := os.Stat(file); err == nil && st.Size() > 0 {
			continue // The list alone was gone.
		}
		if tgWrite(file, b.Sessions[p.Dir]) != nil {
			return "failed"
		}
	}
	app.resetSince()
	app.Keeper = nil
	if by := tgFrom(ctx); by != agentID() {
		app.Keeper = &tgKeeper{By: by, At: time.Now().Unix()}
	}
	if app.save() != nil {
		return "failed"
	}
	tgRun.st = tgState{}
	tgNoteDown("restored", tgFrom(ctx), "")
	return ""
}
