package main

// shelf_put.go — what one of the owner's own devices adds to out's Shelf
// (user 2026-12-26: what is put on the Shelf in a browser is on the Shelf of
// every Mac, as what is dragged onto out is).
//
// The door of shelf_door.go was for reading. These are its writes, by the
// same gate (a key on the allowlist) and on the primary alone:
//
//	POST /v1/shelf/file?id=&o=&size=   a piece of an image's or a file's own bytes, in order from 0:
//	                                   {"have":N}; 409 with have when o is not where the part ends
//	POST /v1/shelf/add?id=&kind=&name=&origin=&keep=
//	                                   the item. A text ("text"): the body is its bytes. An image or a
//	                                   file ("image", "file"): its pieces are all here, and the body is
//	                                   its small picture, or empty. keep: seconds on the Shelf, 0 for
//	                                   until it is removed. 409 "exists" for one that is there already
//	POST /v1/shelf/remove              {"ids":[…]}: taken off the Shelf, and its bytes taken down; 409
//	                                   "locked" when one of them is locked, and none is taken off
//	POST /v1/shelf/lock                {"id","on","why"}: locked, so that it stays until it is unlocked, or
//	                                   unlocked. why "background": the Dashboard's background was chosen from
//	                                   it; the one locked for that before is unlocked
//
// The helper writes the card as out writes one (ShelfItem in out, in
// JSONEncoder's own form: dates in seconds since 2001), so a Mac going over
// the list takes the item as one another Mac put there (ShelfArchive.bring
// in out): a text whole, an image or a file as a card, its bytes fetched
// from the primary when they are asked for. Nothing in out had to change.
//
// The gate is the one the reads have. The road itself says which key a
// request is from (the tunnel, or the sealed session of the tailnet road),
// so a key on the allowlist is a browser or an app the owner approved; what
// it writes is the Shelf of out, kept in the helper's own folder within
// what the primary keeps (hostMaxBytes, shelfItemsMax), not the machine's
// files.
//
// The pieces of an image or a file wait beside the list (shelf-list/door/)
// until the item is added, then go under hosted/ by the item's id, where
// the Macs' own are. A part nobody added is let go after shelfPutIdle, and
// all of them when the helper starts.

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	shelfDoorAdd    = shelfDoorPrefix + "add"
	shelfDoorRemove = shelfDoorPrefix + "remove"
	shelfDoorLock   = shelfDoorPrefix + "lock"
	shelfPutDirName = "door"
	// Parts waiting to be added, at most, and how long one waits untouched.
	shelfPutPartsMax = 8
	shelfPutIdle     = 30 * time.Minute
	shelfPutNameMax  = 255
	shelfPutFromMax  = 64
	shelfPutRemoveN  = 500
	// The longest an item may be asked to stay, short of until it is removed.
	shelfPutKeepMax = 10 * 366 * 24 * 3600
	shelfPutKeepMin = 60
	// Swift's dates count from 2001; Date.distantFuture in them.
	shelfApple   = 978307200
	shelfForever = 63113904000
	// What the list's record says put it there.
	shelfPutFrom = "page"
	// What a lock says when the Dashboard's background was chosen from the item.
	shelfForPage = "background"
)

type shelfPart struct {
	sync.Mutex
	size, have int64
	at         time.Time
	path       string
	gone       bool
}

var shelfParts struct {
	sync.Mutex
	dir string
	m   map[string]*shelfPart
	// A sweep is set to run (shelfPartsSweepLocked).
	timed bool
}

// shelfDoorCard is ShelfItem as out's JSONEncoder writes it.
type shelfDoorCard struct {
	ID       string  `json:"id"`
	Kind     string  `json:"kind"`
	Name     string  `json:"name"`
	Size     int64   `json:"size"`
	Date     float64 `json:"date"`
	Origin   string  `json:"origin"`
	Card     *bool   `json:"card,omitempty"`
	RemoveAt float64 `json:"removeAt"`
}

// shelfPartsLocked is where the parts are kept; "" when there is nowhere.
// What a helper that stopped left there is removed the first time.
func shelfPartsLocked() string {
	base := shelfDir()
	if base == "" {
		return ""
	}
	dir := filepath.Join(base, shelfPutDirName)
	if shelfParts.dir != dir || shelfParts.m == nil {
		os.RemoveAll(dir)
		shelfParts.dir, shelfParts.m = dir, map[string]*shelfPart{}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ""
	}
	return dir
}

// shelfPartsSweep lets go the parts nobody touched for shelfPutIdle, and
// looks again while any is left.
func shelfPartsSweep() {
	shelfParts.Lock()
	defer shelfParts.Unlock()
	shelfPartsSweepLocked(time.Now())
}

func shelfPartsSweepLocked(now time.Time) {
	for k, p := range shelfParts.m {
		if p.TryLock() {
			idle := now.Sub(p.at) > shelfPutIdle
			p.Unlock()
			if idle {
				shelfPartDropLocked(k)
			}
		}
	}
	if len(shelfParts.m) > 0 && !shelfParts.timed {
		shelfParts.timed = true
		time.AfterFunc(shelfPutIdle/2, func() {
			shelfParts.Lock()
			shelfParts.timed = false
			shelfPartsSweepLocked(time.Now())
			shelfParts.Unlock()
		})
	}
}

// shelfPartsForget lets every part go: the list they waited beside was
// removed (shelfWipe), and a piece is not written after what is not there.
func shelfPartsForget() {
	shelfParts.Lock()
	defer shelfParts.Unlock()
	for _, p := range shelfParts.m {
		// One being written now is told so when it is next looked at.
		go func(p *shelfPart) {
			p.Lock()
			p.gone = true
			os.Remove(p.path)
			p.Unlock()
		}(p)
	}
	shelfParts.m = nil
}

// shelfPartDropLocked lets a part go, unless a piece of it is being written
// now: whether it went.
func shelfPartDropLocked(id string) bool {
	p := shelfParts.m[id]
	if p == nil {
		return true
	}
	if !p.TryLock() {
		return false
	}
	p.gone = true
	os.Remove(p.path)
	p.Unlock()
	delete(shelfParts.m, id)
	return true
}

// shelfPartFor is the part a piece at off belongs to, begun by a piece at 0.
func shelfPartFor(id string, size, off int64) (*shelfPart, string) {
	shelfParts.Lock()
	defer shelfParts.Unlock()
	dir := shelfPartsLocked()
	if dir == "" {
		return nil, "failed"
	}
	now := time.Now()
	shelfPartsSweepLocked(now)
	if p := shelfParts.m[id]; p != nil {
		if p.size == size {
			return p, ""
		}
		// Another file under the same id: only from its start.
		if off != 0 {
			return nil, "bad-args"
		}
		if !shelfPartDropLocked(id) {
			return nil, "busy"
		}
	}
	if off != 0 {
		return nil, "no-put"
	}
	var waiting int64
	for _, p := range shelfParts.m {
		waiting += p.size
	}
	if len(shelfParts.m) >= shelfPutPartsMax {
		return nil, "busy"
	}
	if size > hostMaxBytes()-waiting {
		return nil, "full"
	}
	p := &shelfPart{size: size, at: now, path: filepath.Join(dir, id)}
	os.Remove(p.path)
	shelfParts.m[id] = p
	shelfPartsSweepLocked(now)
	return p, ""
}

// shelfPutGate: the primary, to a key on the allowlist (the door checked the key).
func (h *directHandler) shelfPutGate(w http.ResponseWriter, r *http.Request) bool {
	if hostOff() || !primaryIsPrimary() {
		filesPutDrain(w, r)
		h.refuse(w, http.StatusForbidden, "not-primary")
		return false
	}
	return true
}

func shelfPutOK(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

// shelfPutStatus is the status of a refusal; the codes of the list and of
// what is hosted, and this file's own.
func shelfPutStatus(code string) int {
	switch code {
	case "exists", "no-file", "locked":
		return http.StatusConflict
	case "no-put":
		return http.StatusNotFound
	case "busy":
		return http.StatusServiceUnavailable
	case "dropped":
		return http.StatusGone
	}
	return harchStatus(code)
}

// shelfPutPiece is POST /v1/shelf/file: one piece of an image's or a file's bytes.
func (h *directHandler) shelfPutPiece(w http.ResponseWriter, r *http.Request) {
	if !h.shelfPutGate(w, r) {
		return
	}
	if r.ContentLength > filesPutMax {
		h.refuse(w, http.StatusRequestEntityTooLarge, "too-large")
		return
	}
	q := r.URL.Query()
	id := strings.ToLower(q.Get("id"))
	size, err := strconv.ParseInt(q.Get("size"), 10, 64)
	off, err2 := strconv.ParseInt(q.Get("o"), 10, 64)
	if !harchIDRE.MatchString(id) || err != nil || err2 != nil || size <= 0 || off < 0 || off >= size ||
		(r.ContentLength >= 0 && off+r.ContentLength > size) {
		filesPutDrain(w, r)
		h.refuse(w, http.StatusBadRequest, "bad-args")
		return
	}
	if code := shelfPutFree(id); code != "" {
		filesPutDrain(w, r)
		h.refuse(w, shelfPutStatus(code), code)
		return
	}
	p, code := shelfPartFor(id, size, off)
	if code != "" {
		filesPutDrain(w, r)
		h.refuse(w, shelfPutStatus(code), code)
		return
	}
	p.Lock()
	defer p.Unlock()
	if p.gone {
		filesPutDrain(w, r)
		h.refuse(w, http.StatusNotFound, "no-put")
		return
	}
	if off != p.have {
		filesPutDrain(w, r)
		filesPutOffset(w, p.have)
		return
	}
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(filesPutRead))
	body, rerr := io.ReadAll(io.LimitReader(r.Body, filesPutMax+1))
	if rerr != nil {
		h.refuse(w, http.StatusBadRequest, "cut-off")
		return
	}
	if len(body) > filesPutMax {
		h.refuse(w, http.StatusRequestEntityTooLarge, "too-large")
		return
	}
	if len(body) == 0 || off+int64(len(body)) > size {
		h.refuse(w, http.StatusBadRequest, "bad-args")
		return
	}
	f, ferr := os.OpenFile(p.path, os.O_WRONLY|os.O_CREATE, 0o600)
	if ferr == nil {
		// From where the part ends: what a write that failed left past it is written over.
		_, ferr = f.WriteAt(body, p.have)
		if cerr := f.Close(); ferr == nil {
			ferr = cerr
		}
	}
	if ferr != nil {
		warnf("shelf door: could not keep a piece: %v", ferr)
		h.refuse(w, http.StatusInsufficientStorage, "full")
		return
	}
	p.have += int64(len(body))
	p.at = time.Now()
	shelfPutOK(w, map[string]int64{"have": p.have})
}

// shelfPutFree says why an id is not one to add under: "exists" on the
// Shelf now, "gone" removed from it, and "exists" too for one the primary
// hosts already. What is hosted for another reason (a link to a file that
// was never on the Shelf) is not given or taken down by the Shelf's door,
// so no card is put beside it.
func shelfPutFree(id string) string {
	if code := shelfKnown(id); code != "" {
		return code
	}
	if _, ok := hostFind(id); ok {
		return "exists"
	}
	return ""
}

// shelfPutClean is a name or a place as a card may say it: no control
// characters, no path, at most most bytes, cut between characters.
func shelfPutClean(s string, most int) string {
	if !utf8.ValidString(s) {
		return ""
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '/' || r == '\\' || r == ':' || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	for len(s) > most {
		_, n := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-n]
	}
	s = strings.TrimSpace(s)
	if s == "." || s == ".." {
		return ""
	}
	return s
}

// shelfPutAdd is POST /v1/shelf/add: the item, with its text or its small picture.
func (h *directHandler) shelfPutAdd(w http.ResponseWriter, r *http.Request) {
	if !h.shelfPutGate(w, r) {
		return
	}
	q := r.URL.Query()
	id, kind := strings.ToLower(q.Get("id")), q.Get("kind")
	name, origin := shelfPutClean(q.Get("name"), shelfPutNameMax), shelfPutClean(q.Get("origin"), shelfPutFromMax)
	keep, err := strconv.ParseInt(q.Get("keep"), 10, 64)
	most, what := int64(shelfThumbMax), "thumb"
	if kind == "text" {
		most, what = shelfBodyMax, "body"
	}
	if !harchIDRE.MatchString(id) || (kind != "text" && kind != "image" && kind != "file") || name == "" || origin == "" ||
		err != nil || (keep != 0 && (keep < shelfPutKeepMin || keep > shelfPutKeepMax)) {
		filesPutDrain(w, r)
		h.refuse(w, http.StatusBadRequest, "bad-args")
		return
	}
	if r.ContentLength > most {
		h.refuse(w, http.StatusRequestEntityTooLarge, "too-large")
		return
	}
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(filesPutRead))
	blob, rerr := io.ReadAll(io.LimitReader(r.Body, most+1))
	if rerr != nil {
		h.refuse(w, http.StatusBadRequest, "cut-off")
		return
	}
	if int64(len(blob)) > most {
		h.refuse(w, http.StatusRequestEntityTooLarge, "too-large")
		return
	}
	if kind == "text" && len(blob) == 0 {
		h.refuse(w, http.StatusBadRequest, "bad-args")
		return
	}
	if code := shelfPutFree(id); code != "" {
		h.refuse(w, shelfPutStatus(code), code)
		return
	}
	size := int64(len(blob))
	hosted := false
	if kind != "text" {
		var code string
		if size, code = shelfPutHost(id, name); code != "" {
			// The same request sent twice (a road that asks again when its
			// session was opened anew): the first one added it meanwhile.
			if code == "no-file" && shelfKnown(id) == "exists" {
				code = "exists"
			}
			h.refuse(w, shelfPutStatus(code), code)
			return
		}
		hosted = true
	}
	now := time.Now()
	date := float64(now.UnixMilli())/1000 - shelfApple
	card := shelfDoorCard{ID: strings.ToUpper(id), Kind: kind, Name: name, Size: size, Date: date, Origin: origin, RemoveAt: shelfForever}
	if keep > 0 {
		card.RemoveAt = date + float64(keep)
	}
	if kind != "text" {
		yes := true
		card.Card = &yes
	}
	raw, _ := json.Marshal(card)
	if code := shelfAdd(id, card.RemoveAt+shelfApple, raw, what, blob, shelfPutFrom); code != "" {
		// One that is there is there with these bytes.
		if hosted && code != "exists" {
			hostDrop(id)
		}
		h.refuse(w, shelfPutStatus(code), code)
		return
	}
	shelfPutOK(w, map[string]any{"ok": true, "size": size})
}

// shelfPutHost keeps a part that is whole among what the primary hosts, by
// the item's id, and says its size.
func shelfPutHost(id, name string) (int64, string) {
	shelfParts.Lock()
	var p *shelfPart
	if shelfPartsLocked() != "" {
		p = shelfParts.m[id]
	}
	shelfParts.Unlock()
	if p == nil {
		return 0, "no-file"
	}
	p.Lock()
	defer p.Unlock()
	// One left untouched for longer than a part waits is let go, not added.
	if p.gone || p.have != p.size || time.Since(p.at) > shelfPutIdle {
		return 0, "no-file"
	}
	f, err := os.Open(p.path)
	if err != nil {
		return 0, "failed"
	}
	it, code := hostAccept(id, name, p.size, shelfPutFrom, f, nil)
	f.Close()
	if code != "" {
		return 0, code
	}
	// hostAccept answers an item that is there already as it is, without
	// reading these bytes: one that landed under this id from elsewhere
	// meanwhile is not this item's.
	if it.From != shelfPutFrom || it.Size != p.size {
		return 0, "exists"
	}
	p.gone = true
	os.Remove(p.path)
	// Nobody waits for a part with the list of them held (they only try),
	// so the list is taken here with this part held.
	shelfParts.Lock()
	if shelfParts.m[id] == p {
		delete(shelfParts.m, id)
	}
	shelfParts.Unlock()
	return p.size, ""
}

// shelfPutRemove is POST /v1/shelf/remove: items taken off the Shelf, as a
// Mac takes them off: remembered, so that no Mac brings one back, and their
// bytes taken down.
func (h *directHandler) shelfPutRemove(w http.ResponseWriter, r *http.Request) {
	if !h.shelfPutGate(w, r) {
		return
	}
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(filesPutRead))
	b, err := io.ReadAll(io.LimitReader(r.Body, 64*shelfPutRemoveN+1))
	var ask struct {
		IDs []string `json:"ids"`
	}
	if err != nil || len(b) > 64*shelfPutRemoveN || json.Unmarshal(b, &ask) != nil || len(ask.IDs) == 0 || len(ask.IDs) > shelfPutRemoveN {
		h.refuse(w, http.StatusBadRequest, "bad-args")
		return
	}
	for i, id := range ask.IDs {
		ask.IDs[i] = strings.ToLower(id)
		if !harchIDRE.MatchString(ask.IDs[i]) {
			h.refuse(w, http.StatusBadRequest, "bad-args")
			return
		}
	}
	// Only what is on the Shelf: an id nobody put there is not remembered as removed.
	ids := shelfOnList(ask.IDs)
	if len(shelfLockedOf(ids)) > 0 {
		h.refuse(w, shelfPutStatus("locked"), "locked")
		return
	}
	if len(ids) > 0 {
		// An item whose bytes could not be taken down stays on the list, so the
		// same request asked again finds it and tries again.
		kept, left, code := shelfTakeOff(ids)
		switch {
		case code == "" && len(kept) > 0:
			// Locked just now.
			code = "locked"
		case code == "" && len(left) > 0:
			code = "failed"
		}
		if code != "" {
			h.refuse(w, shelfPutStatus(code), code)
			return
		}
	}
	shelfPutOK(w, map[string]any{"ok": true, "removed": len(ids)})
}

// shelfPutLock is POST /v1/shelf/lock: one item locked or unlocked by a
// device, now, by this machine's clock.
func (h *directHandler) shelfPutLock(w http.ResponseWriter, r *http.Request) {
	if !h.shelfPutGate(w, r) {
		return
	}
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(filesPutRead))
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<10+1))
	var ask shelfLockAsk
	if err == nil && len(b) <= 1<<10 {
		err = json.Unmarshal(b, &ask)
	}
	ask.ID, ask.At = strings.ToLower(ask.ID), 0
	if err != nil || len(b) > 1<<10 || !ask.ok() || (ask.Why != "" && ask.Why != shelfForPage) {
		h.refuse(w, http.StatusBadRequest, "bad-args")
		return
	}
	if !shelfHas(ask.ID) {
		h.refuse(w, http.StatusNotFound, "missing")
		return
	}
	locks := []shelfLockAsk{ask}
	if ask.On && ask.Why == shelfForPage {
		locks = shelfLocksForPage(ask)
	}
	if code := shelfLock(locks); code != "" {
		h.refuse(w, shelfPutStatus(code), code)
		return
	}
	shelfPutOK(w, map[string]bool{"ok": true})
}

// shelfLocksForPage is the background's lock and the end of the one it had: a
// picture that was locked only because it was the background is let go again.
// One a person locked keeps the lock it has.
func shelfLocksForPage(ask shelfLockAsk) []shelfLockAsk {
	shelfState.Lock()
	defer shelfState.Unlock()
	var out []shelfLockAsk
	if !shelfLoadLocked() {
		return []shelfLockAsk{ask}
	}
	if m := shelfState.items[ask.ID]; m == nil || !m.Locked {
		out = append(out, ask)
	}
	for id, m := range shelfState.items {
		if id != ask.ID && m.Locked && m.LockWhy == shelfForPage {
			out = append(out, shelfLockAsk{ID: id})
		}
	}
	return out
}
