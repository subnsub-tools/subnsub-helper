package main

// shelf_door.go — out's Shelf read by the owner's own devices (user
// 2026-12-15: a phone has no Mac to ask, so the main helper is where it
// reads the Shelf).
//
// The list the primary keeps (shelf_list.go) was reached by its members
// alone, helper to helper. This opens it for reading to a key on the
// allowlist: a browser or an app the owner approved, over the same roads and
// by the same gate as the rest of what such a key is shown. What such a
// device adds to the Shelf or takes off it comes by the same door, as POSTs
// (shelf_put.go).
//
//	GET /v1/shelf/list            every item: [id, when it leaves, picture kept, text kept, when its card last changed, its lock]; the removals
//	GET /v1/shelf/item?id=        one item, its card as out wrote it
//	GET /v1/shelf/blob?id=&what=  its small picture ("thumb") or a text's bytes ("body")
//	GET /v1/shelf/file?id=        an image's or a file's own bytes, kept under hosted/ by the same id; ranges are answered,
//	                              and &from=&n= asks for n bytes from an offset, for a reader that cannot send a Range
//
// Only on the primary, and only what is on the Shelf: a file the primary
// hosts for another reason is not given by its id here.

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	shelfDoorPrefix = "/v1/shelf/"
	shelfDoorList   = shelfDoorPrefix + "list"
	shelfDoorItem   = shelfDoorPrefix + "item"
	shelfDoorBlob   = shelfDoorPrefix + "blob"
	shelfDoorFile   = shelfDoorPrefix + "file"
)

// shelfHas says whether an item is on the Shelf now.
func shelfHas(id string) bool {
	shelfState.Lock()
	defer shelfState.Unlock()
	if !shelfLoadLocked() {
		return false
	}
	shelfSweepLocked()
	_, ok := shelfState.items[id]
	return ok
}

func (h *directHandler) shelfDoor(w http.ResponseWriter, r *http.Request) {
	if !peerListed(r) {
		h.refuse(w, http.StatusForbidden, "not-allowed")
		return
	}
	if r.Method == http.MethodPost {
		switch r.URL.Path {
		case shelfDoorFile:
			h.shelfPutPiece(w, r)
		case shelfDoorAdd:
			h.shelfPutAdd(w, r)
		case shelfDoorRemove:
			h.shelfPutRemove(w, r)
		case shelfDoorLock:
			h.shelfPutLock(w, r)
		default:
			h.refuse(w, http.StatusMethodNotAllowed, "unknown-frame")
		}
		return
	}
	if r.Method != http.MethodGet {
		h.refuse(w, http.StatusMethodNotAllowed, "unknown-frame")
		return
	}
	var path string
	switch r.URL.Path {
	case shelfDoorList:
		path = shelfListPath
	case shelfDoorItem:
		path = shelfItemPath
	case shelfDoorBlob:
		path = shelfBlobPath
	case shelfDoorFile:
		h.shelfDoorServeFile(w, r)
		return
	default:
		h.refuse(w, http.StatusNotFound, "unknown-frame")
		return
	}
	a := shelfServeAsk(http.MethodGet, path, r.URL.Query(), http.NoBody, 0, "", nil)
	if a.code != "" {
		h.refuse(w, harchStatus(a.code), a.code)
		return
	}
	defer a.body.Close()
	if path == shelfBlobPath {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Content-Type-Options", "nosniff")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.FormatInt(a.size, 10))
	rc := http.NewResponseController(w)
	rc.SetWriteDeadline(time.Now().Add(hostIdle))
	hostCopy(&hostWriter{ResponseWriter: w, rc: rc}, a.body, a.size, nil)
}

// shelfDoorServeFile gives the bytes of an image or a file on the Shelf.
func (h *directHandler) shelfDoorServeFile(w http.ResponseWriter, r *http.Request) {
	if hostOff() || !primaryIsPrimary() {
		h.refuse(w, http.StatusForbidden, "not-primary")
		return
	}
	id := strings.ToLower(r.URL.Query().Get("id"))
	if !harchIDRE.MatchString(id) {
		h.refuse(w, http.StatusBadRequest, "bad-args")
		return
	}
	// A piece asked for in the address is a range like any other.
	if s := r.URL.Query().Get("from"); s != "" {
		from, err := strconv.ParseInt(s, 10, 64)
		n, err2 := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
		if err != nil || err2 != nil || from < 0 || n <= 0 || n > 64<<20 {
			h.refuse(w, http.StatusBadRequest, "bad-args")
			return
		}
		r.Header.Set("Range", "bytes="+strconv.FormatInt(from, 10)+"-"+strconv.FormatInt(from+n-1, 10))
	}
	if !shelfHas(id) {
		h.refuse(w, http.StatusNotFound, "missing")
		return
	}
	// A text has no file; an image or a file whose bytes no Mac has sent yet has none here either.
	it, ok := hostFind(id)
	if !ok {
		h.refuse(w, http.StatusNotFound, "missing")
		return
	}
	select {
	case hostReaders <- struct{}{}:
		defer func() { <-hostReaders }()
	default:
		w.Header().Set("Retry-After", "5")
		h.refuse(w, http.StatusServiceUnavailable, "busy")
		return
	}
	f, err := os.Open(filepath.Join(hostDir(), it.Token))
	if err != nil {
		h.refuse(w, http.StatusNotFound, "missing")
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		h.refuse(w, http.StatusNotFound, "missing")
		return
	}
	// Bytes for the app to keep or show by what the card says they are: never a page of their own.
	hd := w.Header()
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Content-Type", "application/octet-stream")
	hd.Set("Content-Disposition", "attachment; filename*=UTF-8''"+hostEscape(it.Name))
	http.ServeContent(&hostWriter{ResponseWriter: w, rc: http.NewResponseController(w)}, r, "", fi.ModTime(), f)
}
