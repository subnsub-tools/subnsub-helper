package main

import (
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Full Disk Access, on a Mac.
//
// macOS asks the person at the screen before a program reads Desktop,
// Documents, Downloads, the media folders, iCloud Drive or another disk
// (musicGuarded), one folder at a time, and the read waits for the answer.
// On a Mac nobody sits at, that answer never comes. One switch in System
// Settings, Full Disk Access, answers for all of them, but the system has no
// question for it: the person turns it on in a list.
//
// So the first time a page opens a guarded folder on a Mac without it, the
// folder is not read and the system is not made to ask: the page is told
// "access-ask" and offers the person the two ways (user, 2026-12-04: the
// first time the system's one-off question would do but Full Disk Access is
// the better answer, ask for that). Full Disk
// Access: the helper opens that page of System Settings on the Mac
// (access-open), a guide is shown beside it (put_guide.go, guide_darwin.go),
// and the page asks "access" until it is on. This folder only:
// the page says so (access-folders) and opens the folder again, and the
// system asks as it always did. Either answer is kept (accessAsked), and the
// offer is not made by itself again on this Mac.
//
// Only a page that names the offer (acc in its command) is given it: one
// from before it gets the system's question, as before.
//
// Measured on macOS 15.7 (2026-12-04), with a program started by launchd as
// the helper is: the first refused read puts the program in the Full Disk
// Access list, switched off, by itself; switched on there, the same process
// reads within a second, with no restart; and /usr/bin/open on the pane's
// address brings System Settings up on that page.
//
// On macOS 27.3.1 (2026-12-28) neither the list nor the address does: the
// refused read leaves the program out of the list, where the person adds it
// with +, and the address stops at Privacy & Security, one level above the
// page. Both guides say so.

// accessBody is what a page is told of it.
type accessBody struct {
	// Full: this program has Full Disk Access now.
	Full bool `json:"full"`
	// Name: the program as System Settings lists it.
	Name string `json:"name,omitempty"`
	// Asked: the offer was answered on this Mac before.
	Asked bool `json:"asked"`
	// Guide: System Settings was opened with a guide beside it (access-open).
	Guide bool `json:"guide,omitempty"`
}

// The system's part, replaced in tests.
var (
	accessFull = accessFullSys
	accessOpen = accessOpenSys
	// The program takes its present name before the list that shows it is.
	accessTakeName = accessNameSys
	accessGuarded  = musicGuardedLinks
	// By its name alone, nothing looked at: for a walk, which follows no links.
	accessNamed = filesGuarded
	accessOn    = accessSupported
	// The person is guided through the page System Settings was opened on, by
	// out on this Mac or by the small app (guide_darwin.go). True where a guide
	// is shown.
	accessGuide = accessGuideSys
)

var accessAskedState struct {
	sync.Mutex
	read  bool
	asked bool
}

func accessAskedFile() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "access-asked")
}

// accessAsked: the offer was answered here before. Kept as a file beside the
// helper's other settings, which --uninstall removes.
func accessAsked() bool {
	s := &accessAskedState
	s.Lock()
	defer s.Unlock()
	if !s.read {
		s.read = true
		if p := accessAskedFile(); p != "" {
			if _, err := os.Lstat(p); err == nil {
				s.asked = true
			}
		}
	}
	return s.asked
}

// accessSetAsked keeps the answer. One that cannot be written holds until
// the helper starts again.
func accessSetAsked() {
	s := &accessAskedState
	s.Lock()
	defer s.Unlock()
	s.read, s.asked = true, true
	if p := accessAskedFile(); p != "" {
		if f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			f.Close()
		}
	}
}

// accessGate: p is not to be read yet, and the page is to make the offer
// instead. acc: the page knows the offer. Where a link leads is looked up
// last and only when everything else says yes, since that look may be slow.
func accessGate(p string, acc bool) bool {
	// A Photos or Music library is refused as it is (private.go), and is
	// never what the offer is made for.
	return acc && accessOn && !privatePath(p) && !accessAsked() && accessGuarded(p) && !privateBeforeGuard(p) && !accessFull()
}

// accKey is the name a look goes by among the looks under way
// (musicWithin): one asked for by a page with the offer is its own, and never
// answered by, or answers, one asked for by a page without it.
func accKey(op string, acc bool) string {
	if acc {
		return op + "+acc\n"
	}
	return op + "\n"
}

// accessHold: a search is to leave the guarded folders unread rather than
// have the system ask about each in turn — Desktop, Documents, Downloads and
// the rest are a question apiece.
func accessHold(acc bool) bool {
	return acc && accessOn && !accessAsked() && !accessFull()
}

// accessName is the entry the owner looks for in Privacy & Security.
func accessName() string {
	if name := appIconName(); name != "" {
		return name
	}
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return ""
	}
	// Started through an older name's link, or renamed since (name_darwin.go).
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	return filepath.Base(exe)
}

// accessShow is for the moment the person is about to be shown the list.
func accessShow() {
	accessSetAsked()
	if !accessFull() {
		accessTakeName()
	}
}

func accessNow() accessBody {
	return accessBody{Full: accessFull(), Name: accessName(), Asked: accessAsked()}
}

// runAccessCommand: the three questions a page has, from the files door and
// the music door alike — both are the console's grant, to a pinned key, over
// the tunnel.
//
//	access          → how it stands (accessBody)
//	access-open     → System Settings opened on Full Disk Access; the answer kept
//	access-folders  → the answer kept: folder by folder, as the system asks
func runAccessCommand(op string) (any, string) {
	if !accessOn {
		return nil, "unsupported"
	}
	switch op {
	case "access":
		return accessNow(), ""
	case "access-open":
		accessShow()
		if code := accessOpen(); code != "" {
			return nil, code
		}
		shown := make(chan bool, 1)
		go func() { shown <- accessGuide(accessName()) }()
		b := accessNow()
		select {
		case b.Guide = <-shown:
		case <-time.After(3 * time.Second):
			// Out! has not said: the page tells the steps itself.
		}
		return b, ""
	case "access-folders":
		accessSetAsked()
		return accessNow(), ""
	}
	return nil, "unknown-op"
}
