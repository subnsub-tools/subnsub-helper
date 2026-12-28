package main

// shelf_list.go — out's Shelf list on the primary helper (user 2026-12-15:
// the main helper keeps the Shelf's list, so that the Shelf is there when no
// Mac is on, for a Mac that joins then and for a phone).
//
// out on each Mac keeps the Shelf in step with the others over put's links
// (Shelf.swift), and the primary has kept the bytes of its images and files
// for their links (host.go). Neither says what is on the Shelf: with every
// Mac off, nobody knew. This is the list: each item as out wrote it (its
// card, opaque here) with when it leaves the Shelf, an image's or a file's
// small picture ("thumb"), and a text's own bytes ("body"). The bytes of
// images and files stay where they were, under hosted/, by the same id.
//
// An item removed on any Mac is remembered here without end (gone.jsonl) and
// never taken back; one whose time is over is removed here as it would be on
// a Mac, whether or not a Mac is on to say so.
//
// Files (in the 0700 config dir, on the primary):
//
//	shelf-list/items/<id>.json   {"id","expires","item","thumb","body","at","from","locked","lockAt","lockWhy"}
//	shelf-list/blobs/<id>.thumb  the small picture, 0600
//	shelf-list/blobs/<id>.body   a text's bytes, 0600
//	shelf-list/gone.jsonl        {"id","at","lock"} a line, each removal; lock: when the item was last locked
//	                             or unlocked, Unix milliseconds, where it ever was
//
// The members reach it through the primary's host door (host.go), with the
// same keys:
//
//	GET  /v1/host/shelf/list                   every item's id, when it leaves, what is kept of it, when its card was put; the removals
//	GET  /v1/host/shelf/item?id=               one item, its card included
//	POST /v1/host/shelf/item?id=&at=           a card put or changed; at: when it leaves (Unix seconds);
//	                                           with lockAt=, lock= and why= of a lock it comes with
//	GET  /v1/host/shelf/blob?id=&what=         the picture or the text
//	POST /v1/host/shelf/blob?id=&what=&size=   the same, exactly size bytes of it
//	POST /v1/host/shelf/remove                 {"ids":[…]}: {"kept":[…]} names those that are locked, and stay;
//	                                           "locks" of a list that moves here: the lock in gone.jsonl, by its id
//	POST /v1/host/shelf/lock                   {"locks":[{"id","on","at","why"}]}: locked or unlocked, the later change kept
//	GET  /v1/host/shelf/wait?rev=              held until the list is another than rev says, shelfWaitMost at the longest:
//	                                           {"rev":…,"history":…}, history another once History changed here (harchNews)
//
// and out on a Mac reaches it through the helper there, on put.sock
// (shelfLocal): {"op":"shelf-list","do":…}.
//
// The wait is how a removal, or an item put there by a browser, is on every
// Mac at once and not at a Mac's next pass (user 2026-12-27): out on each
// Mac keeps one question held, and goes over the list when it is answered.
//
// A locked item (user 2026-12-28) stays until it is unlocked: no removal and
// no time takes it off, whoever asks, and its bytes stay with it (shelfDrop).
// The lock is kept beside the card, not in
// it, since a card is never changed once a Mac has it; of two changes the
// later one counts, by the clock of whoever made it. An item unlocked past its
// time stays a day more (shelfUnlocked), so that it does not go at once.
//
// The primary role ending: with another machine taking it, the list goes
// there (shelfMoveRound, beside the files' and History's move); with none
// after it, the list is removed.

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	shelfDirName  = "shelf-list"
	shelfItemsDir = "items"
	shelfBlobsDir = "blobs"
	shelfGoneName = "gone.jsonl"
	// A card, as out wrote it.
	shelfItemMax = 64 << 10
	// A small picture; a text (out sends a larger one to no Mac whole either).
	shelfThumbMax = 1 << 20
	shelfBodyMax  = 8 << 20
	// Items kept at most, and the bytes of their pictures and texts.
	shelfItemsMax         = 20000
	shelfBlobsMax   int64 = 2 << 30
	shelfRemoveMax        = 5000
	shelfPrefix           = "/v1/host/shelf/"
	shelfListPath         = shelfPrefix + "list"
	shelfItemPath         = shelfPrefix + "item"
	shelfBlobPath         = shelfPrefix + "blob"
	shelfRemovePath       = shelfPrefix + "remove"
	shelfWaitPath         = shelfPrefix + "wait"
	shelfLockPath         = shelfPrefix + "lock"
	// Locks changed at once at most, and what a lock may say it is for.
	shelfLocksMax   = 5000
	shelfLockWhyMax = 32
	// How long an item stays after it was unlocked, at least.
	shelfUnlocked = 24 * 3600
	// How far ahead of this machine's clock another's may set a lock.
	shelfLockAhead = 2 * time.Minute
)

// How long a wait is held with nothing new: with the time it may take to
// reach the primary first (hostDialWait), under the minute out waits for a
// first answer. A member's helper waits shelfWaitSlack longer for the answer
// before it takes the road for lost.
var shelfWaitMost = 30 * time.Second

const shelfWaitSlack = 15 * time.Second

// What a Mac puts comes as a card, then its picture, then its text, each its
// own request: the list is said to be another once they have stopped coming
// for shelfNewsQuiet, so that a Mac woken by the card does not take the item
// without its picture. Not later than shelfNewsLate after the first of them.
var (
	shelfNewsQuiet = 2 * time.Second
	shelfNewsLate  = 8 * time.Second
)

// shelfNews is what the waits wait on: a number that is another after every
// change of the list, said with when this helper began (a helper that began
// again cannot say what changed meanwhile, so that is a change too).
var shelfNews struct {
	sync.Mutex
	n uint64
	// Counts the changes of History said here (harchNews): the Macs hold one
	// question for both, and are told of either by it.
	history uint64
	// Closed at the next change.
	ch chan struct{}
	// A change that is said a little later (shelfNewsSoon), and since when one waits.
	soon  *time.Timer
	since time.Time
}

var shelfNewsBegan = strconv.FormatInt(time.Now().UnixNano(), 36)

// shelfNewsNow says the list is another, to every wait.
func shelfNewsNow() {
	shelfNews.Lock()
	defer shelfNews.Unlock()
	shelfNewsLocked()
}

func shelfNewsLocked() {
	if shelfNews.soon != nil {
		shelfNews.soon.Stop()
		shelfNews.soon = nil
	}
	shelfNews.n++
	if shelfNews.ch != nil {
		close(shelfNews.ch)
		shelfNews.ch = nil
	}
}

// harchNews says History changed here, by what did not come from a Mac: a
// record removed on the Dashboard, a day put back from its backup. The Macs go
// over it at once, not at their next pass.
func harchNews() {
	shelfNews.Lock()
	defer shelfNews.Unlock()
	shelfNews.history++
	shelfNewsLocked()
}

// shelfNewsSoon says it once the puts have stopped coming (shelfNewsQuiet).
func shelfNewsSoon() {
	shelfNews.Lock()
	defer shelfNews.Unlock()
	now := time.Now()
	if shelfNews.soon == nil {
		shelfNews.since = now
	} else {
		shelfNews.soon.Stop()
	}
	wait := shelfNewsQuiet
	if left := shelfNewsLate - now.Sub(shelfNews.since); left < wait {
		wait = max(left, 0)
	}
	var t *time.Timer
	t = time.AfterFunc(wait, func() {
		shelfNews.Lock()
		defer shelfNews.Unlock()
		// Another put, or a change said at once, took this one's place.
		if shelfNews.soon == t {
			shelfNews.soon = nil
			shelfNewsLocked()
		}
	})
	shelfNews.soon = t
}

// shelfRev is the list's state as a word, and what is closed when it is another.
func shelfRev() (string, <-chan struct{}) {
	shelfNews.Lock()
	defer shelfNews.Unlock()
	if shelfNews.ch == nil {
		shelfNews.ch = make(chan struct{})
	}
	return shelfNewsBegan + "." + strconv.FormatUint(shelfNews.n, 36), shelfNews.ch
}

// shelfWait answers the list's state: at once when it is not the one the
// asker has, else when it changes, or after shelfWaitMost with the same one.
// It says nothing of what changed; the asker reads the list. With it, the
// same word for History (harchNews): another one, and the asker goes over that.
func shelfWait(ctx context.Context, have string) harchAnswer {
	if hostOff() {
		return harchAnswer{code: "off"}
	}
	if !primaryIsPrimary() {
		return harchAnswer{code: "not-primary"}
	}
	rev, changed := shelfRev()
	if have == rev {
		t := time.NewTimer(shelfWaitMost)
		defer t.Stop()
		select {
		case <-changed:
		case <-t.C:
		case <-ctx.Done():
			return harchAnswer{code: "failed"}
		}
		if !primaryIsPrimary() {
			return harchAnswer{code: "not-primary"}
		}
		rev, _ = shelfRev()
	}
	shelfNews.Lock()
	history := shelfNewsBegan + "." + strconv.FormatUint(shelfNews.history, 36)
	shelfNews.Unlock()
	return harchJSON(map[string]string{"rev": rev, "history": history})
}

// shelfRec is an item as kept. Item is out's own, read back as it was put.
type shelfRec struct {
	ID      string          `json:"id"`
	Expires float64         `json:"expires"`
	Item    json.RawMessage `json:"item,omitempty"`
	// The bytes kept of each; 0: none.
	Thumb int64 `json:"thumb,omitempty"`
	Body  int64 `json:"body,omitempty"`
	// When the card, the picture or the text was last put (shelfStamp).
	At   int64  `json:"at"`
	From string `json:"from,omitempty"`
	// Locked: kept until it is unlocked. LockAt: when that last changed, Unix
	// milliseconds, 0 when it never was. LockWhy: "background" for the picture
	// the Dashboard's background was chosen from.
	Locked  bool   `json:"locked,omitempty"`
	LockAt  int64  `json:"lockAt,omitempty"`
	LockWhy string `json:"lockWhy,omitempty"`
}

// past says whether the item's time on the Shelf is over.
func (m *shelfRec) past(now float64) bool {
	if m.Locked {
		return false
	}
	return m.Expires <= now && (m.LockAt == 0 || float64(m.LockAt)/1000+shelfUnlocked <= now)
}

// shelfLockAsk is one item locked or unlocked. At: when, Unix milliseconds;
// 0 for now, by this machine's clock.
type shelfLockAsk struct {
	ID  string `json:"id"`
	On  bool   `json:"on"`
	At  int64  `json:"at"`
	Why string `json:"why,omitempty"`
}

func (l shelfLockAsk) ok() bool {
	if !harchIDRE.MatchString(l.ID) || l.At < 0 || len(l.Why) > shelfLockWhyMax {
		return false
	}
	for _, r := range l.Why {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return true
}

var shelfState struct {
	sync.Mutex
	loaded bool
	dir    string
	// Without their cards, which stay on disk.
	items map[string]*shelfRec
	gone  map[string]int64
	// When a removed item was last locked or unlocked: a Mac that was off
	// since then may still say it is locked, and is not to bring it back.
	goneLock map[string]int64
	total    int64
}

func shelfDir() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, shelfDirName)
}

func shelfBlobFile(dir, id, what string) string {
	return filepath.Join(dir, shelfBlobsDir, id+"."+what)
}

func shelfBlobLimit(what string) int64 {
	switch what {
	case "thumb":
		return shelfThumbMax
	case "body":
		return shelfBodyMax
	}
	return 0
}

// shelfLoadLocked reads the list once, and again when the config dir is
// another (a test's home).
func shelfLoadLocked() bool {
	dir := shelfDir()
	if dir == "" {
		return false
	}
	if shelfState.loaded && shelfState.dir == dir {
		return true
	}
	shelfState.loaded, shelfState.dir = true, dir
	shelfState.items = map[string]*shelfRec{}
	shelfState.gone = map[string]int64{}
	shelfState.goneLock = map[string]int64{}
	shelfState.total = 0
	if f, err := os.Open(filepath.Join(dir, shelfGoneName)); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 4096), 1<<16)
		for sc.Scan() {
			var g shelfGone
			if json.Unmarshal(sc.Bytes(), &g) == nil && harchIDRE.MatchString(g.ID) {
				shelfState.gone[g.ID] = g.At
				if g.Lock > 0 {
					shelfState.goneLock[g.ID] = g.Lock
				}
			}
		}
		f.Close()
	}
	entries, _ := os.ReadDir(filepath.Join(dir, shelfItemsDir))
	for _, e := range entries {
		name := e.Name()
		id := strings.TrimSuffix(name, ".json")
		if id == name || !harchIDRE.MatchString(id) {
			continue
		}
		var it shelfRec
		if readJSONFile(filepath.Join(dir, shelfItemsDir, name), &it) != nil || it.ID != id {
			continue
		}
		it.Item = nil
		// Removed before it could be deleted (the helper stopped between
		// the two): the removal is what holds.
		if _, gone := shelfState.gone[id]; gone {
			os.Remove(shelfBlobFile(dir, id, "thumb"))
			os.Remove(shelfBlobFile(dir, id, "body"))
			os.Remove(filepath.Join(dir, shelfItemsDir, name))
			continue
		}
		for _, what := range []string{"thumb", "body"} {
			size := &it.Thumb
			if what == "body" {
				size = &it.Body
			}
			if *size <= 0 {
				*size = 0
				continue
			}
			fi, err := os.Stat(shelfBlobFile(dir, id, what))
			if err != nil || fi.Size() != *size {
				*size = 0
				continue
			}
			shelfState.total += *size
		}
		rec := it
		shelfState.items[id] = &rec
	}
	// Pieces of pictures and texts that never arrived.
	blobs, _ := os.ReadDir(filepath.Join(dir, shelfBlobsDir))
	for _, e := range blobs {
		if strings.HasPrefix(e.Name(), ".part-") {
			os.Remove(filepath.Join(dir, shelfBlobsDir, e.Name()))
		}
	}
	return true
}

// shelfSaveLocked writes an item, its card read back from disk where the
// one in hand has none.
func shelfSaveLocked(m *shelfRec, item json.RawMessage) error {
	path := filepath.Join(shelfState.dir, shelfItemsDir, m.ID+".json")
	it := *m
	it.Item = item
	if it.Item == nil {
		var old shelfRec
		if readJSONFile(path, &old) == nil {
			it.Item = old.Item
		}
	}
	return writeJSONFile(path, it)
}

func shelfDeleteLocked(id string) {
	m, ok := shelfState.items[id]
	if !ok {
		return
	}
	dir := shelfState.dir
	shelfState.total -= m.Thumb + m.Body
	os.Remove(shelfBlobFile(dir, id, "thumb"))
	os.Remove(shelfBlobFile(dir, id, "body"))
	os.Remove(filepath.Join(dir, shelfItemsDir, id+".json"))
	delete(shelfState.items, id)
}

// shelfGone is a line of gone.jsonl.
type shelfGone struct {
	ID   string `json:"id"`
	At   int64  `json:"at"`
	Lock int64  `json:"lock,omitempty"`
}

// shelfGoneLocked notes removals. locks: when items that are not here were
// last locked or unlocked, as another machine kept it; nil for none.
func shelfGoneLocked(ids []string, locks map[string]int64) error {
	dir := shelfState.dir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, shelfGoneName), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	now := time.Now().Unix()
	w := bufio.NewWriter(f)
	var fresh []shelfGone
	seen := map[string]bool{}
	for _, id := range ids {
		if _, ok := shelfState.gone[id]; ok || seen[id] {
			continue
		}
		seen[id] = true
		g := shelfGone{ID: id, At: now, Lock: locks[id]}
		if m := shelfState.items[id]; m != nil {
			g.Lock = max(g.Lock, m.LockAt)
		}
		b, _ := json.Marshal(g)
		w.Write(append(b, '\n'))
		fresh = append(fresh, g)
	}
	// Remembered only once written: a removal that did not reach the disk is
	// asked for again, not taken as done.
	if err := w.Flush(); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	for _, g := range fresh {
		shelfState.gone[g.ID] = g.At
		if g.Lock > 0 {
			shelfState.goneLock[g.ID] = g.Lock
		}
	}
	if len(fresh) > 0 {
		shelfNewsNow()
	}
	return nil
}

// shelfBackLocked forgets a removal: its item turned out to be locked.
func shelfBackLocked(id string) error {
	f, err := os.CreateTemp(shelfState.dir, ".gone-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	w := bufio.NewWriter(f)
	for g, at := range shelfState.gone {
		if g != id {
			b, _ := json.Marshal(shelfGone{ID: g, At: at, Lock: shelfState.goneLock[g]})
			w.Write(append(b, '\n'))
		}
	}
	err = w.Flush()
	if err == nil {
		err = f.Sync()
	}
	if err2 := f.Close(); err == nil {
		err = err2
	}
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(shelfState.dir, shelfGoneName))
	}
	if err != nil {
		warnf("shelf list: could not forget a removal: %v", err)
		return err
	}
	delete(shelfState.gone, id)
	delete(shelfState.goneLock, id)
	return nil
}

// shelfSweepLocked removes what has been on the Shelf for its time, as a
// removal: every Mac does the same for the same item (ShelfStore.expire).
func shelfSweepLocked() {
	now := float64(time.Now().Unix())
	var old []string
	for id, m := range shelfState.items {
		if m.past(now) {
			old = append(old, id)
		}
	}
	if len(old) == 0 {
		return
	}
	if err := shelfGoneLocked(old, nil); err != nil {
		warnf("shelf list: could not note what is past its time: %v", err)
		return
	}
	// What a device put there through the door (shelf_put.go) may never
	// have been on a Mac, so no Mac sees it leave and takes its bytes down
	// as the Macs do for their own: they are taken down here. Not under
	// this lock: what is hosted has its own.
	var down []string
	for _, id := range old {
		if m := shelfState.items[id]; m != nil && m.From == shelfPutFrom {
			down = append(down, id)
		}
		shelfDeleteLocked(id)
	}
	if len(down) > 0 {
		go func() {
			for _, id := range down {
				if code := shelfDrop(id); code != "" && code != "locked" {
					warnf("shelf list: could not take down the bytes of %s, past its time", id)
				}
			}
		}()
	}
}

// ── what the primary does ────────────────────────────────────────────────

// shelfServeAsk answers one request on the list: from a member through the
// host door, or from out on this machine when it is the primary.
func shelfServeAsk(method, path string, q url.Values, body io.Reader, size int64, from string, tick func()) harchAnswer {
	if hostOff() {
		return harchAnswer{code: "off"}
	}
	if !primaryIsPrimary() {
		return harchAnswer{code: "not-primary"}
	}
	id := strings.ToLower(q.Get("id"))
	read := func(most int64) ([]byte, string) {
		if size <= 0 || size > most {
			return nil, "bad-args"
		}
		if tick != nil {
			tick()
		}
		b, err := io.ReadAll(io.LimitReader(body, size))
		if err != nil || int64(len(b)) != size {
			return nil, "bad-size"
		}
		return b, ""
	}
	done := func(code string) harchAnswer {
		if code != "" {
			return harchAnswer{code: code}
		}
		return harchJSON(map[string]bool{"ok": true})
	}
	switch {
	case method == http.MethodGet && path == shelfListPath:
		return shelfList()
	case method == http.MethodGet && path == shelfItemPath:
		return shelfItem(id)
	case method == http.MethodPost && path == shelfItemPath:
		at, err := strconv.ParseFloat(q.Get("at"), 64)
		if err != nil {
			return harchAnswer{code: "bad-args"}
		}
		var lock *shelfLockAsk
		if s := q.Get("lockAt"); s != "" {
			when, err := strconv.ParseInt(s, 10, 64)
			lock = &shelfLockAsk{ID: id, On: q.Get("lock") == "1", At: when, Why: q.Get("why")}
			if err != nil || when <= 0 || !lock.ok() {
				return harchAnswer{code: "bad-args"}
			}
		}
		b, code := read(shelfItemMax)
		if code != "" {
			return harchAnswer{code: code}
		}
		return done(shelfPutItem(id, at, b, from, lock))
	case method == http.MethodGet && path == shelfBlobPath:
		return shelfOpenBlob(id, q.Get("what"))
	case method == http.MethodPost && path == shelfBlobPath:
		what := q.Get("what")
		most := shelfBlobLimit(what)
		if n, err := strconv.ParseInt(q.Get("size"), 10, 64); most == 0 || err != nil || n != size {
			return harchAnswer{code: "bad-args"}
		}
		b, code := read(most)
		if code != "" {
			return harchAnswer{code: code}
		}
		return done(shelfPutBlob(id, what, b))
	case method == http.MethodPost && path == shelfRemovePath:
		b, code := read(128 * shelfRemoveMax)
		if code != "" {
			return harchAnswer{code: code}
		}
		var ask struct {
			IDs   []string         `json:"ids"`
			Locks map[string]int64 `json:"locks"`
		}
		if json.Unmarshal(b, &ask) != nil || len(ask.IDs) > shelfRemoveMax {
			return harchAnswer{code: "bad-args"}
		}
		kept, code := shelfRemove(ask.IDs, ask.Locks)
		if code != "" {
			return harchAnswer{code: code}
		}
		return harchJSON(map[string]any{"ok": true, "kept": kept})
	case method == http.MethodPost && path == shelfLockPath:
		b, code := read(128 * shelfLocksMax)
		if code != "" {
			return harchAnswer{code: code}
		}
		var ask struct {
			Locks []shelfLockAsk `json:"locks"`
		}
		if json.Unmarshal(b, &ask) != nil || len(ask.Locks) == 0 || len(ask.Locks) > shelfLocksMax {
			return harchAnswer{code: "bad-args"}
		}
		for i := range ask.Locks {
			ask.Locks[i].ID = strings.ToLower(ask.Locks[i].ID)
			if !ask.Locks[i].ok() {
				return harchAnswer{code: "bad-args"}
			}
		}
		return done(shelfLock(ask.Locks))
	}
	return harchAnswer{code: "not-allowed"}
}

// shelfList is every item by its id: [id, when it leaves, whether its
// picture is kept (1 or 0), whether its text is, when its card was last put
// (for a reader that keeps cards, shelf_door.go), its lock: 0 when it never
// had one, else [locked (1 or 0), when that changed, what for]]; and the
// removals.
func shelfList() harchAnswer {
	shelfState.Lock()
	if !shelfLoadLocked() {
		shelfState.Unlock()
		return harchAnswer{code: "failed"}
	}
	shelfSweepLocked()
	flag := func(n int64) int {
		if n > 0 {
			return 1
		}
		return 0
	}
	items := make([][]any, 0, len(shelfState.items))
	for id, m := range shelfState.items {
		var lock any = 0
		if m.LockAt > 0 {
			on := 0
			if m.Locked {
				on = 1
			}
			lock = []any{on, m.LockAt, m.LockWhy}
		}
		items = append(items, []any{id, m.Expires, flag(m.Thumb), flag(m.Body), m.At, lock})
	}
	gone := make([]string, 0, len(shelfState.gone))
	for id := range shelfState.gone {
		gone = append(gone, id)
	}
	shelfState.Unlock()
	sort.Strings(gone)
	return harchJSON(map[string]any{"items": items, "gone": gone})
}

func shelfItem(id string) harchAnswer {
	if !harchIDRE.MatchString(id) {
		return harchAnswer{code: "bad-args"}
	}
	shelfState.Lock()
	defer shelfState.Unlock()
	if !shelfLoadLocked() {
		return harchAnswer{code: "failed"}
	}
	m, ok := shelfState.items[id]
	if !ok {
		if _, g := shelfState.gone[id]; g {
			return harchAnswer{code: "gone"}
		}
		return harchAnswer{code: "missing"}
	}
	var it shelfRec
	if readJSONFile(filepath.Join(shelfState.dir, shelfItemsDir, id+".json"), &it) != nil {
		return harchAnswer{code: "failed"}
	}
	it.Thumb, it.Body = m.Thumb, m.Body
	return harchJSON(it)
}

// shelfStamp is the time of a put, Unix milliseconds, and never the one the
// item had: a reader that keeps what it read (shelf_door.go) sees by it that
// the card, the picture or the text is another now.
func shelfStamp(was int64) int64 {
	if now := time.Now().UnixMilli(); now > was {
		return now
	}
	return was + 1
}

// shelfPutItem keeps a card, new or as a Mac has it now, with the lock it has
// there. What is kept of the item beside it stays.
func shelfPutItem(id string, expires float64, raw []byte, from string, lock *shelfLockAsk) string {
	if !harchIDRE.MatchString(id) || math.IsNaN(expires) || math.IsInf(expires, 0) || expires <= 0 ||
		len(raw) == 0 || len(raw) > shelfItemMax || raw[0] != '{' || !json.Valid(raw) {
		return "bad-args"
	}
	shelfState.Lock()
	defer shelfState.Unlock()
	if !shelfLoadLocked() {
		return "failed"
	}
	return shelfPutItemLocked(id, expires, raw, from, lock)
}

func shelfPutItemLocked(id string, expires float64, raw []byte, from string, lock *shelfLockAsk) string {
	m, ok := shelfState.items[id]
	next := shelfRec{Expires: expires}
	if ok {
		next = *m
		next.Expires = expires
	}
	if lock != nil {
		next.setLock(*lock)
	}
	if _, g := shelfState.gone[id]; g {
		// Removed before this machine heard that it is locked: the lock holds,
		// and the item is let in again. Not for a lock from before the last one
		// known when it was removed: that Mac has not heard of the unlocking.
		if lock == nil || !next.Locked || next.LockAt <= shelfState.goneLock[id] || shelfBackLocked(id) != nil {
			return "gone"
		}
	} else if next.past(float64(time.Now().Unix())) {
		return "gone"
	}
	if !ok {
		if len(shelfState.items) >= shelfItemsMax {
			return "full"
		}
		if err := os.MkdirAll(filepath.Join(shelfState.dir, shelfItemsDir), 0o700); err != nil {
			return "failed"
		}
		m = &shelfRec{ID: id, From: from}
	}
	was := *m
	m.Expires, m.At = expires, shelfStamp(m.At)
	m.Locked, m.LockAt, m.LockWhy = next.Locked, next.LockAt, next.LockWhy
	if err := shelfSaveLocked(m, json.RawMessage(raw)); err != nil {
		*m = was
		warnf("shelf list: could not save an item: %v", err)
		return "failed"
	}
	shelfState.items[id] = m
	shelfNewsSoon()
	return ""
}

// setLock takes a lock or an unlock that is later than the one the item has,
// and says whether it did. One dated ahead of this machine's clock counts as
// made now: a Mac whose clock is wrong is not to hold every later change off.
func (m *shelfRec) setLock(l shelfLockAsk) bool {
	now := time.Now().UnixMilli()
	at := l.At
	if at == 0 {
		at = max(now, m.LockAt+1)
	} else if at > now+shelfLockAhead.Milliseconds() {
		if l.On == m.Locked && (!l.On || l.Why == m.LockWhy) {
			// Said again on every pass of that Mac: no change, and no news.
			return false
		}
		at = max(now, m.LockAt+1)
	}
	if at <= m.LockAt {
		return false
	}
	m.Locked, m.LockAt, m.LockWhy = l.On, at, ""
	if l.On {
		m.LockWhy = l.Why
	}
	return true
}

// shelfLock locks items or unlocks them. One that is not on the Shelf is
// passed over: it may have been removed meanwhile.
func shelfLock(locks []shelfLockAsk) string {
	shelfState.Lock()
	defer shelfState.Unlock()
	if !shelfLoadLocked() {
		return "failed"
	}
	changed := false
	defer func() {
		if changed {
			shelfNewsNow()
		}
	}()
	for _, l := range locks {
		m := shelfState.items[l.ID]
		if m == nil {
			continue
		}
		was := *m
		if !m.setLock(l) {
			continue
		}
		if err := shelfSaveLocked(m, nil); err != nil {
			*m = was
			warnf("shelf list: could not save a lock: %v", err)
			return "failed"
		}
		changed = true
	}
	return ""
}

// shelfDrop takes down the bytes of an item that left the Shelf (hostDrop):
// "locked" for one that is locked there, "failed" where they stay up. Under
// the list's lock, so that no lock comes in between; what is hosted is never
// held while that is waited for.
func shelfDrop(id string) string {
	shelfState.Lock()
	defer shelfState.Unlock()
	if primaryIsPrimary() && shelfLoadLocked() {
		if m := shelfState.items[id]; m != nil && m.Locked {
			return "locked"
		}
	}
	if !hostDrop(id) {
		return "failed"
	}
	return ""
}

// shelfTakeOff takes items off the Shelf with their bytes. kept: those that
// are locked, and stay. left: those whose bytes could not be taken down, and
// that stay on the list for it, so that the same asked again finds them.
func shelfTakeOff(ids []string) (kept, left []string, code string) {
	shelfState.Lock()
	defer shelfState.Unlock()
	if !shelfLoadLocked() {
		return nil, nil, "failed"
	}
	var off []string
	for _, id := range ids {
		m := shelfState.items[id]
		switch {
		case m == nil:
		case m.Locked:
			kept = append(kept, id)
		case !hostDrop(id):
			left = append(left, id)
		default:
			off = append(off, id)
		}
	}
	if len(off) == 0 {
		return kept, left, ""
	}
	if err := shelfGoneLocked(off, nil); err != nil {
		warnf("shelf list: could not note a removal: %v", err)
		return kept, append(left, off...), ""
	}
	for _, id := range off {
		shelfDeleteLocked(id)
	}
	return kept, left, ""
}

// shelfLockedOf is those of ids that are locked now.
func shelfLockedOf(ids []string) map[string]bool {
	shelfState.Lock()
	defer shelfState.Unlock()
	out := map[string]bool{}
	if !shelfLoadLocked() {
		return out
	}
	for _, id := range ids {
		if m := shelfState.items[id]; m != nil && m.Locked {
			out[id] = true
		}
	}
	return out
}

// shelfPutBlob keeps an item's picture or text, in place of the one it had.
func shelfPutBlob(id, what string, b []byte) string {
	most := shelfBlobLimit(what)
	if !harchIDRE.MatchString(id) || most == 0 || len(b) == 0 || int64(len(b)) > most {
		return "bad-args"
	}
	shelfState.Lock()
	defer shelfState.Unlock()
	if !shelfLoadLocked() {
		return "failed"
	}
	return shelfPutBlobLocked(id, what, b)
}

func shelfPutBlobLocked(id, what string, b []byte) string {
	m, ok := shelfState.items[id]
	if !ok {
		if _, g := shelfState.gone[id]; g {
			return "gone"
		}
		return "missing"
	}
	size := &m.Thumb
	if what == "body" {
		size = &m.Body
	}
	if shelfState.total-*size+int64(len(b)) > shelfBlobsMax {
		return "full"
	}
	dir := filepath.Join(shelfState.dir, shelfBlobsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "failed"
	}
	part := filepath.Join(dir, ".part-"+id+"."+what)
	if err := os.WriteFile(part, b, 0o600); err != nil {
		os.Remove(part)
		return "failed"
	}
	if err := os.Rename(part, shelfBlobFile(shelfState.dir, id, what)); err != nil {
		os.Remove(part)
		return "failed"
	}
	shelfState.total += int64(len(b)) - *size
	*size = int64(len(b))
	m.At = shelfStamp(m.At)
	if err := shelfSaveLocked(m, nil); err != nil {
		warnf("shelf list: could not save an item: %v", err)
		return "failed"
	}
	shelfNewsSoon()
	return ""
}

// shelfAdd keeps a new item whole, its card with its small picture or its
// text, so that nobody reading the list sees the one without the other (a
// Mac takes a card it finds without a picture as it is). For what a device
// adds through the door (shelf_put.go); "exists" for one that is here.
func shelfAdd(id string, expires float64, card []byte, what string, blob []byte, from string) string {
	if !harchIDRE.MatchString(id) || math.IsNaN(expires) || math.IsInf(expires, 0) || expires <= 0 ||
		len(card) == 0 || len(card) > shelfItemMax || card[0] != '{' || !json.Valid(card) ||
		(len(blob) > 0 && (shelfBlobLimit(what) == 0 || int64(len(blob)) > shelfBlobLimit(what))) {
		return "bad-args"
	}
	shelfState.Lock()
	defer shelfState.Unlock()
	// The role may have ended while the request was read: the list goes
	// with it (shelfWipe, under this lock), and is not begun again here.
	if hostOff() || !primaryIsPrimary() {
		return "not-primary"
	}
	if !shelfLoadLocked() {
		return "failed"
	}
	shelfSweepLocked()
	if _, ok := shelfState.items[id]; ok {
		return "exists"
	}
	if code := shelfPutItemLocked(id, expires, card, from, nil); code != "" {
		return code
	}
	if len(blob) > 0 {
		if code := shelfPutBlobLocked(id, what, blob); code != "" {
			shelfDeleteLocked(id)
			return code
		}
	}
	// Whole as it stands: said at once, not after the wait a Mac's puts get.
	shelfNewsNow()
	return ""
}

// shelfKnown says why an id is not one to add: "exists" on the Shelf now,
// "gone" removed from it; "" for neither.
func shelfKnown(id string) string {
	shelfState.Lock()
	defer shelfState.Unlock()
	if !shelfLoadLocked() {
		return "failed"
	}
	shelfSweepLocked()
	if _, ok := shelfState.items[id]; ok {
		return "exists"
	}
	if _, ok := shelfState.gone[id]; ok {
		return "gone"
	}
	return ""
}

// shelfOnList is those of ids that are on the Shelf now, each once.
func shelfOnList(ids []string) []string {
	shelfState.Lock()
	defer shelfState.Unlock()
	if !shelfLoadLocked() {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, id := range ids {
		if _, ok := shelfState.items[id]; ok && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// shelfFile is what an item's card says of the file it was made from: its
// length, and when it had last changed, in Unix milliseconds.
func shelfFile(id string) (size int64, changed float64, ok bool) {
	shelfState.Lock()
	defer shelfState.Unlock()
	if !shelfLoadLocked() || shelfState.items[id] == nil {
		return 0, 0, false
	}
	var it shelfRec
	var card struct {
		Size     int64    `json:"size"`
		Modified *float64 `json:"modified"`
	}
	if readJSONFile(filepath.Join(shelfState.dir, shelfItemsDir, id+".json"), &it) != nil ||
		json.Unmarshal(it.Item, &card) != nil || card.Modified == nil {
		return 0, 0, false
	}
	return card.Size, (*card.Modified + shelfApple) * 1000, true
}

func shelfOpenBlob(id, what string) harchAnswer {
	if !harchIDRE.MatchString(id) || shelfBlobLimit(what) == 0 {
		return harchAnswer{code: "bad-args"}
	}
	shelfState.Lock()
	defer shelfState.Unlock()
	if !shelfLoadLocked() {
		return harchAnswer{code: "failed"}
	}
	m, ok := shelfState.items[id]
	if !ok {
		if _, g := shelfState.gone[id]; g {
			return harchAnswer{code: "gone"}
		}
		return harchAnswer{code: "missing"}
	}
	size := m.Thumb
	if what == "body" {
		size = m.Body
	}
	if size <= 0 {
		return harchAnswer{code: "missing"}
	}
	f, err := os.Open(shelfBlobFile(shelfState.dir, id, what))
	if err != nil {
		return harchAnswer{code: "missing"}
	}
	return harchAnswer{size: size, body: f}
}

// shelfRemove takes items off the Shelf, remembered so that no Mac brings one
// back, and says which of them are locked and stay. locks as for
// shelfGoneLocked.
func shelfRemove(ids []string, locks map[string]int64) (kept []string, code string) {
	kept = []string{}
	clean := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.ToLower(id)
		if !harchIDRE.MatchString(id) {
			return kept, "bad-args"
		}
		clean = append(clean, id)
	}
	shelfState.Lock()
	defer shelfState.Unlock()
	if !shelfLoadLocked() {
		return kept, "failed"
	}
	off := clean[:0]
	for _, id := range clean {
		if m := shelfState.items[id]; m != nil && m.Locked {
			kept = append(kept, id)
			continue
		}
		off = append(off, id)
	}
	if err := shelfGoneLocked(off, locks); err != nil {
		warnf("shelf list: could not note a removal: %v", err)
		return kept, "failed"
	}
	for _, id := range off {
		shelfDeleteLocked(id)
	}
	return kept, ""
}

// shelfWipe removes the list: the primary role ended with no machine taking it.
func shelfWipe() {
	shelfState.Lock()
	defer shelfState.Unlock()
	if dir := shelfDir(); dir != "" {
		if err := os.RemoveAll(dir); err != nil {
			warnf("shelf list: could not remove %s: %v", dir, err)
		}
	}
	shelfState.loaded = false
	// The pieces a device was sending waited in that folder (shelf_put.go).
	shelfPartsForget()
	// Whoever waits on the list hears that it is not kept here anymore.
	shelfNewsNow()
}

// shelfHolding: a list is kept here, and this machine is no primary.
func shelfHolding() bool {
	if hostOff() || primaryIsPrimary() {
		return false
	}
	shelfState.Lock()
	defer shelfState.Unlock()
	if !shelfLoadLocked() {
		return false
	}
	return len(shelfState.items) > 0 || len(shelfState.gone) > 0
}

// ── the host door, on the primary ────────────────────────────────────────

func (h *directHandler) shelfServe(w http.ResponseWriter, r *http.Request, agent string) {
	var body io.Reader = http.NoBody
	size := int64(0)
	if r.Method == http.MethodPost {
		if r.ContentLength < 0 {
			h.refuse(w, http.StatusBadRequest, "bad-args")
			return
		}
		body, size = r.Body, r.ContentLength
	}
	rc := http.NewResponseController(w)
	var a harchAnswer
	if r.Method == http.MethodGet && r.URL.Path == shelfWaitPath {
		// Held, and over when the member that asks goes away.
		a = shelfWait(r.Context(), r.URL.Query().Get("rev"))
	} else {
		a = shelfServeAsk(r.Method, r.URL.Path, r.URL.Query(), body, size, agent, func() {
			rc.SetReadDeadline(time.Now().Add(hostIdle))
		})
	}
	if a.code != "" {
		status := harchStatus(a.code)
		if a.code == "not-allowed" {
			status = http.StatusForbidden
		}
		h.refuse(w, status, a.code)
		return
	}
	defer a.body.Close()
	if r.Method == http.MethodGet && r.URL.Path == shelfBlobPath {
		w.Header().Set("Content-Type", "application/octet-stream")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.FormatInt(a.size, 10))
	rc.SetWriteDeadline(time.Now().Add(hostIdle))
	hostCopy(&hostWriter{ResponseWriter: w, rc: rc}, a.body, a.size, nil)
}

// ── out on this Mac, on put.sock ─────────────────────────────────────────

// shelfLocal answers out's {"op":"shelf-list","do":…}:
//
//	list                       → {"ok":true,"size":N} and the list's N bytes
//	item      id               → the item, the same way
//	item-put  id at size       → {"ok":true,"send":true}, size bytes of the
//	                             card from out, then the answer
//	blob      id what          → the picture's or the text's bytes
//	blob-put  id what size     → send, the bytes, then the answer
//	remove    size             → send, {"ids":[…]}, then the answer
//	lock      size             → send, {"locks":[…]}, then the answer
//	wait      what             → {"rev":…}, once the list is another than
//	                             what says (the rev of the last answer), or
//	                             after shelfWaitMost with the same one
//
// Refusals: no-primary, unreachable, off, bad-args, not-primary, gone,
// missing, full, failed; and from a primary older than the list, bad-args
// or not-allowed.
func shelfLocal(c net.Conn, r *bufio.Reader, ask putAsk) {
	defer c.Close()
	fail := func(code string) { putAnswer(c, map[string]any{"ok": false, "error": code}) }
	if hostOff() {
		fail("off")
		return
	}
	id := strings.ToLower(ask.ID)
	q := url.Values{}
	method, path, upload := http.MethodGet, "", false
	most := int64(0)
	switch ask.Do {
	case "list":
		path = shelfListPath
	case "item", "item-put":
		path, q["id"] = shelfItemPath, []string{id}
		if ask.Do == "item-put" {
			method, upload, most = http.MethodPost, true, shelfItemMax
			q["at"] = []string{strconv.FormatFloat(ask.At, 'f', -1, 64)}
			if ask.LockAt != 0 {
				q["lockAt"], q["lock"], q["why"] = []string{strconv.FormatInt(ask.LockAt, 10)}, []string{"0"}, []string{ask.What}
				if ask.On != nil && *ask.On {
					q["lock"] = []string{"1"}
				}
			}
		}
	case "blob", "blob-put":
		path, q["id"], q["what"] = shelfBlobPath, []string{id}, []string{ask.What}
		if ask.Do == "blob-put" {
			method, upload, most = http.MethodPost, true, shelfBlobLimit(ask.What)
			q["size"] = []string{strconv.FormatInt(ask.Size, 10)}
		}
	case "remove":
		path, method, upload, most = shelfRemovePath, http.MethodPost, true, 64*shelfRemoveMax
	case "lock":
		path, method, upload, most = shelfLockPath, http.MethodPost, true, 128*shelfLocksMax
	case "wait":
		if len(ask.What) > 64 {
			fail("bad-args")
			return
		}
		shelfWaitLocal(c, r, ask.What)
		return
	default:
		fail("bad-args")
		return
	}
	if (path == shelfItemPath || path == shelfBlobPath) && !harchIDRE.MatchString(id) {
		fail("bad-args")
		return
	}
	if upload && (ask.Size <= 0 || ask.Size > most) {
		fail("bad-args")
		return
	}
	hostDoorLocal(c, r, ask.Size, method, path, q, upload, shelfServeAsk)
}

// ── the move, to the machine that takes the role ─────────────────────────

// shelfMoveRound takes the list kept here to the new primary, over the road
// a member has to it, and says whether anything is left. The bytes of images
// and files go with the hosted files (host_move.go).
func shelfMoveRound(ctx context.Context) bool {
	if !shelfHolding() {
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
	// The code the primary refused with, or an error when it did not answer.
	call := func(path string, q url.Values, body []byte) (string, error) {
		cctx, cancel := context.WithTimeout(ctx, hostDialWait)
		defer cancel()
		resp, err := road.history(cctx, http.MethodPost, path, q, strings.NewReader(string(body)), int64(len(body)))
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return harchRefusal(resp), nil
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return "", nil
	}
	shelfState.Lock()
	gone := make([]string, 0, len(shelfState.gone))
	for id := range shelfState.gone {
		gone = append(gone, id)
	}
	locks := maps.Clone(shelfState.goneLock)
	ids := make([]string, 0, len(shelfState.items))
	for id := range shelfState.items {
		ids = append(ids, id)
	}
	dir := shelfState.dir
	shelfState.Unlock()
	sort.Strings(gone)
	// The removals first: nothing they cover goes there.
	for start := 0; start < len(gone); start += shelfRemoveMax {
		some := gone[start:min(len(gone), start+shelfRemoveMax)]
		had := map[string]int64{}
		for _, id := range some {
			if at := locks[id]; at > 0 {
				had[id] = at
			}
		}
		b, _ := json.Marshal(map[string]any{"ids": some, "locks": had})
		if code, err := call(shelfRemovePath, url.Values{}, b); err != nil || code != "" {
			hostMoveSay("the primary does not take the Shelf's removals")
			return true
		}
	}
	left := false
	for _, id := range ids {
		if ctx.Err() != nil || primaryIsPrimary() {
			return true
		}
		var it shelfRec
		if err := readJSONFile(filepath.Join(dir, shelfItemsDir, id+".json"), &it); err != nil || len(it.Item) == 0 {
			// Kept here until it can be read: an item is never let go unsent.
			hostMoveSay("an item of the Shelf's list could not be read")
			left = true
			continue
		}
		shelfState.Lock()
		m, ok := shelfState.items[id]
		if ok {
			it.Expires, it.Thumb, it.Body = m.Expires, m.Thumb, m.Body
			it.Locked, it.LockAt, it.LockWhy = m.Locked, m.LockAt, m.LockWhy
		}
		shelfState.Unlock()
		if !ok {
			continue
		}
		put := url.Values{"id": {id}, "at": {strconv.FormatFloat(it.Expires, 'f', -1, 64)}}
		if it.LockAt > 0 {
			put["lockAt"], put["lock"], put["why"] = []string{strconv.FormatInt(it.LockAt, 10)}, []string{"0"}, []string{it.LockWhy}
			if it.Locked {
				put["lock"] = []string{"1"}
			}
		}
		code, err := call(shelfItemPath, put, it.Item)
		if err != nil {
			hostMoveSay("the primary does not answer")
			return true
		}
		if code != "" && code != "gone" {
			hostMoveSay(code)
			left = true
			continue
		}
		sent := true
		if code == "" {
			for what, size := range map[string]int64{"thumb": it.Thumb, "body": it.Body} {
				if size <= 0 {
					continue
				}
				b, err := os.ReadFile(shelfBlobFile(dir, id, what))
				if err != nil || int64(len(b)) != size {
					continue
				}
				q := url.Values{"id": {id}, "what": {what}, "size": {strconv.FormatInt(size, 10)}}
				bcode, err := call(shelfBlobPath, q, b)
				if err != nil {
					hostMoveSay("the primary does not answer")
					return true
				}
				// Full there: the item goes on without it.
				if bcode != "" && bcode != "full" && bcode != "gone" && bcode != "missing" {
					hostMoveSay(bcode)
					sent = false
					break
				}
			}
		}
		if !sent {
			left = true
			continue
		}
		// This machine may have become the primary again meanwhile: what it
		// keeps then is its own.
		shelfState.Lock()
		if primaryIsPrimary() {
			shelfState.Unlock()
			return true
		}
		shelfDeleteLocked(id)
		shelfState.Unlock()
	}
	if left {
		return true
	}
	shelfState.Lock()
	defer shelfState.Unlock()
	if primaryIsPrimary() || (shelfState.loaded && len(shelfState.items) > 0) {
		return true
	}
	if err := os.RemoveAll(dir); err != nil {
		warnf("shelf list: could not remove %s: %v", dir, err)
	}
	shelfState.loaded = false
	return false
}

// shelfWaitLocal is out's held question (shelfLocal's "wait"): answered here
// where this machine is the primary, else carried to it. The other asks are
// over in the time their bytes take; this one is held, so it ends when out
// goes away, and when the road it is on is given up (this Mac slept, another
// request on it got no answer): the next road has the same key, and a held
// wait is not to keep the old one beside it (hostShared). The caller closes c.
func shelfWaitLocal(c net.Conn, r *bufio.Reader, have string) {
	fail := func(code string) { putAnswer(c, map[string]any{"ok": false, "error": code}) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// out says nothing more on this connection: a read that ends is out gone
	// (or the caller, closing c once this has returned).
	c.SetReadDeadline(time.Time{})
	go func() {
		var b [1]byte
		r.Read(b[:])
		cancel()
	}()
	var a harchAnswer
	if primaryIsPrimary() {
		a = shelfWait(ctx, have)
	} else {
		addr := hostAtRead()
		if addr == "" {
			fail("no-primary")
			return
		}
		road, err := hostRoadFor(addr)
		if err != nil {
			fail("unavailable")
			return
		}
		defer road.Close()
		// The primary holds it shelfWaitMost: silent past that, it is not there.
		late, stop := context.WithTimeout(ctx, shelfWaitMost+shelfWaitSlack)
		defer stop()
		q := url.Values{"rev": {have}}
		var resp *http.Response
		if t, ok := road.(*hostTunnel); ok {
			go func() {
				select {
				case <-t.lost:
					cancel()
				case <-ctx.Done():
				}
			}()
			var req *http.Request
			if req, err = http.NewRequestWithContext(late, http.MethodGet, "http://tailcat"+shelfWaitPath+"?"+q.Encode(), nil); err == nil {
				resp, err = t.hc.Do(req)
				// Ended from here (out gone, the road given up by another
				// request) is not the primary's silence.
				if err != nil && ctx.Err() == nil {
					t.silent()
				}
			}
		} else {
			resp, err = road.history(late, http.MethodGet, shelfWaitPath, q, nil, 0)
		}
		if err != nil {
			fail("unreachable")
			return
		}
		if resp.StatusCode != http.StatusOK {
			code := harchRefusal(resp)
			resp.Body.Close()
			fail(code)
			return
		}
		a = harchAnswer{size: resp.ContentLength, body: resp.Body}
	}
	if a.code != "" {
		fail(a.code)
		return
	}
	defer a.body.Close()
	b, err := io.ReadAll(io.LimitReader(a.body, 4<<10))
	if err != nil || int64(len(b)) != a.size {
		fail("failed")
		return
	}
	if putAnswer(c, map[string]any{"ok": true, "size": len(b)}) != nil {
		return
	}
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	c.Write(b)
}
