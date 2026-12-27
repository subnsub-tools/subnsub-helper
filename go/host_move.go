package main

// host_move.go — what a primary hosted outlives the role (user 2026-12-05:
// moving the primary must not lose the files it hosts, and links already
// given should go on opening).
//
// A link names the machine: http://<the primary's tailnet name>:<port>/s/
// <token>/<name>. So when the page makes another machine the primary, it
// stands the old one down with primary-off {"keep":true}. The role's own
// files go as before (the signing key, the roster, the tickets, the members'
// keys); what was hosted stays. The machine goes on answering its links, and
// moves each item to the new primary over the road every member has to its
// primary (host.go: host-at, and the host door's put with moved=1). Once an
// item is there, its bytes go from here and its old link answers with a
// redirect to the new one (hosted/moved.json, kept 60 days), so a link copied
// before the move still opens for as long as this machine is on the tailnet.
// A link to a machine that is gone for good cannot be answered by anyone:
// that is the one case a move loses.
//
// An item taken down on the new primary before it arrived there must not come
// back with the move: the primary keeps the ids taken down (hosted/
// dropped.json, 60 days) and refuses a moved item among them with "dropped",
// whereupon the old primary lets it go without a redirect. out asking for a
// link again, which it may after taking one down, is a put of its own and
// clears the mark.
//
// primary-off without "keep" — the page standing the primary down with none
// after it — removes everything hosted, as before: no primary is left to take
// the items, or to take them down.

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	hostMovedName   = "moved.json"
	hostDroppedName = "dropped.json"
	hostMarkKeep    = 60 * 24 * time.Hour
	hostMovedMax    = 2000
	hostDroppedMax  = 4000
)

type hostMovedEntry struct {
	Token string `json:"token"`
	URL   string `json:"url"`
	At    int64  `json:"at"`
}

type hostDroppedEntry struct {
	ID string `json:"id"`
	At int64  `json:"at"`
}

func hostMarkLive(at int64, now time.Time) bool {
	return now.Sub(time.Unix(at, 0)) < hostMarkKeep
}

// ── redirects, on the old primary ────────────────────────────────────────

func hostMovedLoadLocked() []hostMovedEntry {
	dir := hostDir()
	if dir == "" {
		return nil
	}
	var list []hostMovedEntry
	if readJSONFile(filepath.Join(dir, hostMovedName), &list) != nil {
		return nil
	}
	now := time.Now()
	kept := list[:0]
	for _, e := range list {
		if hostTokenRE.MatchString(e.Token) && hostMovedValid(e.URL) && hostMarkLive(e.At, now) {
			kept = append(kept, e)
		}
	}
	return kept
}

// hostMovedTo is where an item that was here went, by its old token.
func hostMovedTo(token string) (string, bool) {
	if !hostTokenRE.MatchString(token) || hostOff() {
		return "", false
	}
	hostState.Lock()
	defer hostState.Unlock()
	for _, e := range hostMovedLoadLocked() {
		if e.Token == token {
			return e.URL, true
		}
	}
	return "", false
}

// hostMovedValid: a link as a primary gives one, and nothing else to send a
// reader to.
func hostMovedValid(link string) bool {
	u, err := url.Parse(link)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" &&
		u.User == nil && strings.HasPrefix(u.Path, "/s/") && len(link) <= 2048
}

// hostMoveDoneLocked lets an item here go: its redirect first (when it has a
// new link), then the index, then its bytes. A failure leaves it to the next
// round, which finds it at the primary and finishes.
func hostMoveDoneLocked(it hostItem, link string) bool {
	dir := hostDir()
	if dir == "" {
		return false
	}
	if link != "" {
		moved := hostMovedLoadLocked()
		kept := moved[:0]
		for _, e := range moved {
			if e.Token != it.Token {
				kept = append(kept, e)
			}
		}
		kept = append(kept, hostMovedEntry{Token: it.Token, URL: link, At: time.Now().Unix()})
		if len(kept) > hostMovedMax {
			kept = kept[len(kept)-hostMovedMax:]
		}
		if err := writeJSONFile(filepath.Join(dir, hostMovedName), kept); err != nil {
			warnf("host: could not keep where %s went: %v", it.Name, err)
			return false
		}
	}
	list := hostLoadLocked()
	kept := list[:0]
	for _, have := range list {
		if have.Token != it.Token {
			kept = append(kept, have)
		}
	}
	if err := hostSaveLocked(kept); err != nil {
		warnf("host: could not let %s go: %v", it.Name, err)
		return false
	}
	os.Remove(filepath.Join(dir, it.Token))
	return true
}

// ── what was taken down, on the primary ──────────────────────────────────

func hostDroppedLoadLocked() []hostDroppedEntry {
	dir := hostDir()
	if dir == "" {
		return nil
	}
	var list []hostDroppedEntry
	if readJSONFile(filepath.Join(dir, hostDroppedName), &list) != nil {
		return nil
	}
	now := time.Now()
	kept := list[:0]
	for _, e := range list {
		if hostIDRE.MatchString(e.ID) && hostMarkLive(e.At, now) {
			kept = append(kept, e)
		}
	}
	return kept
}

func hostDroppedSaveLocked(list []hostDroppedEntry) {
	dir := hostDir()
	if dir == "" {
		return
	}
	if len(list) > hostDroppedMax {
		list = list[len(list)-hostDroppedMax:]
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	if err := writeJSONFile(filepath.Join(dir, hostDroppedName), list); err != nil {
		warnf("host: could not note what was taken down: %v", err)
	}
}

// hostDroppedMarkLocked notes an id taken down, or clears it (out asked for
// its link again).
func hostDroppedMarkLocked(id string, down bool) {
	list := hostDroppedLoadLocked()
	kept := list[:0]
	found := false
	for _, e := range list {
		if e.ID == id {
			found = true
			continue
		}
		kept = append(kept, e)
	}
	if down {
		kept = append(kept, hostDroppedEntry{ID: id, At: time.Now().Unix()})
	} else if !found {
		return
	}
	hostDroppedSaveLocked(kept)
}

func hostWasDroppedLocked(id string) bool {
	for _, e := range hostDroppedLoadLocked() {
		if e.ID == id {
			return true
		}
	}
	return false
}

// ── the move ─────────────────────────────────────────────────────────────

// hostHolding: this machine is no primary and still has items to move.
func hostHolding() bool {
	if hostOff() || primaryIsPrimary() {
		return false
	}
	hostState.Lock()
	defer hostState.Unlock()
	return len(hostLoadLocked()) > 0
}

var hostMoveCh = make(chan struct{}, 1)

// hostMoveKick: something changed — the role ended, or a primary said where it
// is — and the move is tried now.
func hostMoveKick() {
	select {
	case hostMoveCh <- struct{}{}:
	default:
	}
}

// The waits after a round that left items behind.
var hostMoveRetry = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}

// hostMoveWait is how long one item may take on its way: two minutes, and a
// second for each 256 KiB, slow roads included.
func hostMoveWait(size int64) time.Duration {
	return 2*time.Minute + time.Duration(size/(256<<10))*time.Second
}

// runHostMove carries the move for as long as the carrier lives.
func runHostMove(ctx context.Context) {
	fails := 0
	for {
		var wait <-chan time.Time
		var t *time.Timer
		// The hosted files, then the copy of out's History
		// (history_archive.go): each its own round, both retried.
		left := hostMoveRound(ctx)
		if harchMoveRound(ctx) {
			left = true
		}
		// And the Shelf's list (shelf_list.go).
		if shelfMoveRound(ctx) {
			left = true
		}
		// And what is known of History's backups (history_backup.go).
		if hbackMoveRound(ctx) {
			left = true
		}
		if left {
			t = time.NewTimer(hostMoveRetry[min(fails, len(hostMoveRetry)-1)])
			wait = t.C
			fails++
		} else {
			fails = 0
		}
		select {
		case <-ctx.Done():
			if t != nil {
				t.Stop()
			}
			return
		case <-hostMoveCh:
			fails = 0
		case <-wait:
		}
		if t != nil {
			t.Stop()
		}
	}
}

var hostMoveSaid struct {
	sync.Mutex
	why string
}

// hostMoveSay puts a reason the move stopped in the log once, until it changes.
func hostMoveSay(why string) {
	hostMoveSaid.Lock()
	defer hostMoveSaid.Unlock()
	if why != "" && why != hostMoveSaid.why {
		warnf("host: the items hosted here are not moved to the primary yet: %s", why)
	}
	hostMoveSaid.why = why
}

// hostMoveRound moves what it can and says whether anything is left.
func hostMoveRound(ctx context.Context) bool {
	if hostOff() || primaryIsPrimary() {
		return false
	}
	hostState.Lock()
	items := append([]hostItem(nil), hostLoadLocked()...)
	hostState.Unlock()
	if len(items) == 0 {
		return false
	}
	addr := hostAtRead()
	if addr == "" {
		hostMoveSay("no primary has said where it is")
		return true
	}
	road, err := hostRoadFor(addr)
	if err != nil {
		hostMoveSay(err.Error())
		return true
	}
	defer road.Close()
	moved := 0
	defer func() {
		if moved > 0 {
			warnf("host: moved %d hosted item(s) to the primary", moved)
		}
	}()
	for _, it := range items {
		if ctx.Err() != nil || primaryIsPrimary() {
			return true
		}
		link, code, err := hostMoveOne(ctx, road, it)
		switch {
		case err != nil:
			hostMoveSay("the primary does not answer")
			return true
		case code == "dropped" || code == "gone":
			// Taken down on the primary meanwhile, or no bytes left here:
			// nothing to send a reader to.
			link = ""
		case code != "":
			hostMoveSay(code)
			return true
		case !hostMovedValid(link):
			hostMoveSay("the primary gave no link")
			return true
		}
		hostState.Lock()
		ok := hostMoveDoneLocked(it, link)
		hostState.Unlock()
		if !ok {
			return true
		}
		if link != "" {
			moved++
		}
	}
	hostMoveSay("")
	return false
}

// hostMoveOne takes one item to the primary, unless it is there already: its
// link there, or why not ("gone": its bytes are not here).
func hostMoveOne(ctx context.Context, road hostRoad, it hostItem) (string, string, error) {
	link, code, err := road.have(ctx, it.ID)
	if err != nil || code != "not-hosted" {
		return link, code, err
	}
	f, err := os.Open(filepath.Join(hostDir(), it.Token))
	if err != nil {
		if os.IsNotExist(err) {
			return "", "gone", nil
		}
		return "", "failed", nil
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || fi.Size() != it.Size {
		return "", "gone", nil
	}
	pctx, cancel := context.WithTimeout(ctx, hostMoveWait(it.Size))
	defer cancel()
	return road.move(pctx, it.ID, it.Name, it.Size, f)
}
