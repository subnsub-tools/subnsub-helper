package main

// settings_sync.go — out's settings on the primary helper (user 2026-12-15:
// everything but the API keys is kept in step: on the helper where there is
// one, with the account where there is none, and with both where both are).
//
// out on each Mac keeps what it is set to — the personal dictionary, the
// styles, the settings that are not this Mac's own — as entries, each with
// the time it was last changed there. This keeps the newest of every entry
// and hands a Mac what it has not seen: one file, one exchange.
//
//	POST /v1/host/settings   {"id","since","entries":{key:{"t","v"}}}
//	                      →  {"id","rev","entries":{key:{"t","v"}}}
//
// An entry sent replaces the one kept when it was changed later ("t", Unix
// milliseconds); a value of null is an entry removed, and is kept as one.
// Each entry taken gets the next number ("rev"); the answer is every entry
// numbered after since, and the number to ask from next time. id names this
// copy: a Mac that knew another one (a new primary, a copy removed) is given
// all of it, and sends all of its own.
//
// The site keeps the same for an account, by the same rule
// (functions/api/out/settings.js), and out asks both.
//
// File (in the 0700 config dir, on the primary): out-settings.json. It is
// removed when the primary role ends: every Mac has all of it and brings it
// to the next primary.
//
// out on a Mac reaches it through the helper there, on put.sock:
// {"op":"settings-sync","size":N}, then, after {"ok":true,"send":true}, the
// N bytes; {"ok":true,"size":M} and the answer's M bytes come back.

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

const (
	settingsFileName = "out-settings.json"
	settingsPath     = "/v1/host/settings"
	// One exchange, either way; the entries kept; a key; a value.
	settingsBodyMax  = 4 << 20
	settingsKeysMax  = 20000
	settingsKeyMax   = 300
	settingsValueMax = 64 << 10
)

type settingsEntry struct {
	T float64         `json:"t"`
	V json.RawMessage `json:"v"`
	R int64           `json:"r,omitempty"`
}

type settingsDoc struct {
	ID      string                   `json:"id"`
	Rev     int64                    `json:"rev"`
	Entries map[string]settingsEntry `json:"entries"`
}

var settingsState struct {
	sync.Mutex
	path string
	doc  settingsDoc
}

func settingsFile() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, settingsFileName)
}

// settingsLoadLocked reads the copy once, and again when the config dir is
// another (a test's home). A copy that is not there yet is a new one.
func settingsLoadLocked() bool {
	path := settingsFile()
	if path == "" {
		return false
	}
	if settingsState.path == path && settingsState.doc.ID != "" {
		return true
	}
	var doc settingsDoc
	if err := readJSONFile(path, &doc); err != nil && !os.IsNotExist(err) {
		// Kept as it is, unread, rather than written over.
		warnf("settings: %s is unreadable", path)
		return false
	}
	if doc.ID == "" || doc.Entries == nil {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return false
		}
		doc = settingsDoc{ID: hex.EncodeToString(b[:]), Entries: map[string]settingsEntry{}}
	}
	settingsState.path, settingsState.doc = path, doc
	return true
}

// settingsExchange takes what a Mac sends and answers what it has not seen.
func settingsExchange(raw []byte) harchAnswer {
	var ask struct {
		ID      string                   `json:"id"`
		Since   int64                    `json:"since"`
		Entries map[string]settingsEntry `json:"entries"`
	}
	if json.Unmarshal(raw, &ask) != nil || len(ask.Entries) > settingsKeysMax {
		return harchAnswer{code: "bad-args"}
	}
	for k, e := range ask.Entries {
		if k == "" || len(k) > settingsKeyMax || len(e.V) == 0 || len(e.V) > settingsValueMax ||
			math.IsNaN(e.T) || math.IsInf(e.T, 0) || e.T <= 0 {
			return harchAnswer{code: "bad-args"}
		}
	}
	settingsState.Lock()
	defer settingsState.Unlock()
	if !settingsLoadLocked() {
		return harchAnswer{code: "failed"}
	}
	doc := &settingsState.doc
	// A Mac has only so far ahead a clock: a time past it would hold its
	// entry against every later change.
	latest := float64(time.Now().Add(24*time.Hour).UnixNano() / int64(time.Millisecond))
	type put struct {
		k   string
		was settingsEntry
		had bool
	}
	var taken []put
	for k, e := range ask.Entries {
		if e.T > latest {
			e.T = latest
		}
		was, had := doc.Entries[k]
		if had && e.T <= was.T {
			continue
		}
		if !had && len(doc.Entries) >= settingsKeysMax {
			continue
		}
		taken = append(taken, put{k, was, had})
		doc.Rev++
		doc.Entries[k] = settingsEntry{T: e.T, V: e.V, R: doc.Rev}
	}
	if len(taken) > 0 || !settingsOnDisk() {
		if err := writeJSONFile(settingsState.path, doc); err != nil {
			// Not kept: as if it had not been sent, and sent again later.
			for i := len(taken) - 1; i >= 0; i-- {
				if taken[i].had {
					doc.Entries[taken[i].k] = taken[i].was
				} else {
					delete(doc.Entries, taken[i].k)
				}
				doc.Rev--
			}
			warnf("settings: could not save: %v", err)
			return harchAnswer{code: "failed"}
		}
	}
	since := ask.Since
	if ask.ID != doc.ID || since < 0 || since > doc.Rev {
		since = 0
	}
	out := map[string]settingsEntry{}
	for k, e := range doc.Entries {
		if e.R > since {
			out[k] = settingsEntry{T: e.T, V: e.V}
		}
	}
	return harchJSON(map[string]any{"id": doc.ID, "rev": doc.Rev, "entries": out})
}

func settingsOnDisk() bool {
	_, err := os.Stat(settingsState.path)
	return err == nil
}

// settingsServeAsk answers the exchange: from a member through the host
// door, or from out on this machine when it is the primary.
func settingsServeAsk(method, path string, q url.Values, body io.Reader, size int64, from string, tick func()) harchAnswer {
	if hostOff() {
		return harchAnswer{code: "off"}
	}
	if !primaryIsPrimary() {
		return harchAnswer{code: "not-primary"}
	}
	if method != http.MethodPost || path != settingsPath {
		return harchAnswer{code: "not-allowed"}
	}
	if size <= 0 || size > settingsBodyMax {
		return harchAnswer{code: "bad-args"}
	}
	if tick != nil {
		tick()
	}
	b, err := io.ReadAll(io.LimitReader(body, size))
	if err != nil || int64(len(b)) != size {
		return harchAnswer{code: "bad-size"}
	}
	return settingsExchange(b)
}

func (h *directHandler) settingsServe(w http.ResponseWriter, r *http.Request, agent string) {
	if r.Method != http.MethodPost || r.ContentLength < 0 {
		h.refuse(w, http.StatusBadRequest, "bad-args")
		return
	}
	rc := http.NewResponseController(w)
	a := settingsServeAsk(r.Method, r.URL.Path, r.URL.Query(), r.Body, r.ContentLength, agent, func() {
		rc.SetReadDeadline(time.Now().Add(hostIdle))
	})
	if a.code != "" {
		status := harchStatus(a.code)
		if a.code == "not-allowed" {
			status = http.StatusForbidden
		}
		h.refuse(w, status, a.code)
		return
	}
	defer a.body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.FormatInt(a.size, 10))
	rc.SetWriteDeadline(time.Now().Add(hostIdle))
	hostCopy(&hostWriter{ResponseWriter: w, rc: rc}, a.body, a.size, nil)
}

// settingsLocal answers out's {"op":"settings-sync","size":N}. Refusals:
// no-primary, unreachable, off, bad-args, not-primary, failed; and from a
// primary older than this, bad-args or not-allowed.
func settingsLocal(c net.Conn, r *bufio.Reader, ask putAsk) {
	defer c.Close()
	if hostOff() {
		putAnswer(c, map[string]any{"ok": false, "error": "off"})
		return
	}
	if ask.Size <= 0 || ask.Size > settingsBodyMax {
		putAnswer(c, map[string]any{"ok": false, "error": "bad-args"})
		return
	}
	hostDoorLocal(c, r, ask.Size, http.MethodPost, settingsPath, url.Values{}, true, settingsServeAsk)
}

// settingsWipe removes the copy: the primary role ended here.
func settingsWipe() {
	settingsState.Lock()
	defer settingsState.Unlock()
	if path := settingsFile(); path != "" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			warnf("settings: could not remove %s: %v", path, err)
		}
	}
	settingsState.path, settingsState.doc = "", settingsDoc{}
}
