package main

// history_archive.go — a copy of out's History on the primary helper (user
// 2026-12-06: everything in History is in step on every Mac, and kept on the
// primary; 2026-12-11: 20 GB of its own, the oldest recordings and files let
// go first, removals remembered for good, moved with the role, and read by
// the Clipboard tab).
//
// out on each Mac keeps History in step with the others over put's links
// (HistorySync.swift); this is the copy that outlives any one of them. Each
// record is kept as out wrote it (its entry, opaque here) with its parts: a
// dictation's or a voice memo's recording ("audio", and a memo's "levels"),
// a copy's formats ("formats": text and images, read back whole), and the
// files a copy named ("file", one part each, as the Mac that copied them
// read them). A Mac without a record's recording or file asks for it here
// when it is wanted, and keeps it for a while (its own cache, in out).
//
// The parts of all records together are held to MON_HOST_HISTORY_MAX_GB (20):
// past it, the recordings and files of the oldest records that are not pinned
// go, oldest first, and their records stay; a copy's formats are never let
// go to make room, and a part that fits no other way is refused ("full").
//
// A record removed on any Mac, or cleared there, is remembered here without
// end (gone.jsonl, cleared.json), and never taken back: a Mac away for longer
// than the 60 days out remembers a removal for is told when it comes back.
//
// Files (in the 0700 config dir, on the primary):
//
//	history-archive/items/<id>.json   a record: {"id","kind","changed","date",
//	                                  "pinned","entry","parts","at","from"}
//	history-archive/parts/<id>.<n>    one part's bytes, 0600
//	history-archive/gone.jsonl        {"id","at"} a line, each removal
//	history-archive/cleared.json      {"voice","copies"}: up to when each was cleared
//
// The members reach it through the primary's host door (host.go), on these
// paths and with the same keys:
//
//	GET  /v1/host/history/list                 every record's id, when it changed, its parts; the removals; the clears
//	GET  /v1/host/history/entry?id=            one record, its entry included
//	POST /v1/host/history/entry?id=(&moved=1)  a record put or changed: answers the parts wanted
//	GET  /v1/host/history/part?id=&n=          one part's bytes
//	POST /v1/host/history/part?id=&n=&size=    one part's bytes, exactly size of them
//	POST /v1/host/history/remove               {"ids":[…]}
//	POST /v1/host/history/clear?what=&at=      voice or copies, up to then
//
// and out on a Mac reaches it through the helper there, on put.sock
// (harchLocal): {"op":"history-archive","do":…}, answered as the primary
// answered, whichever machine that is. The Clipboard tab reads a part with
// the files command history-open (and history-parts lists them), on the
// primary alone.
//
// The primary role ending: with another machine taking it (primary-off
// {"keep":true}), the archive goes there (harchMoveRound, beside the hosted
// files' move in host_move.go); with none after it, the archive is removed.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"subnsubmonitor/transport"

	"tailscale.com/types/key"
)

const (
	harchDirName     = "history-archive"
	harchItemsDir    = "items"
	harchPartsDir    = "parts"
	harchGoneName    = "gone.jsonl"
	harchClearedName = "cleared.json"
	// A record's entry, as out wrote it: a long transcript's text included.
	harchEntryMax = 4 << 20
	// One part: a recording of hours, a large file.
	harchPartMax = 2 << 30
	// Parts a record has at most: a copy of this many files.
	harchPartsMax = 200
	// Records kept at most; past it a new one is refused.
	harchItemsMax = 250000
	// Removals asked for at once.
	harchRemoveMax = 5000
	harchPrefix    = "/v1/host/history/"
	harchListPath  = harchPrefix + "list"
	harchEntryPath = harchPrefix + "entry"
	harchPartPath  = harchPrefix + "part"
	harchRemovePth = harchPrefix + "remove"
	harchClearPath = harchPrefix + "clear"
)

var (
	// The most the parts take, all records together, unless
	// MON_HOST_HISTORY_MAX_GB says otherwise.
	harchMaxDefault int64 = 20 << 30
	harchIDRE             = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// A recording, a memo's loudness, a copy's formats, a copied file, and
	// a copied folder (zipped by the Mac that copied it).
	harchPartKinds = map[string]bool{"audio": true, "levels": true, "formats": true, "file": true, "folder": true}
)

func harchMaxBytes() int64 {
	if v := strings.TrimSpace(os.Getenv("MON_HOST_HISTORY_MAX_GB")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 && n <= 4096 {
			return n << 30
		}
	}
	return harchMaxDefault
}

type harchPart struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Kind string `json:"kind"`
	Have bool   `json:"have,omitempty"`
	// Stamp: when the Mac last changed the file (Unix milliseconds), so that
	// one changed in place to the same length is taken again.
	Stamp float64 `json:"stamp,omitempty"`
	// Let go for room, or never taken for want of it: not asked for again
	// (a Mac sending it on every pass would only push out another).
	Dropped bool `json:"dropped,omitempty"`
}

// harchItem is a record as kept. Entry is out's own, read back as it was
// put; the rest is what the archive orders and keeps it by.
type harchItem struct {
	ID      string  `json:"id"`
	Kind    string  `json:"kind"`
	Changed float64 `json:"changed"`
	Date    float64 `json:"date"`
	Pinned  bool    `json:"pinned,omitempty"`
	// When it was put back from a daily backup (history_backup_back.go), in
	// Unix seconds; the entry says it, and a Mac that keeps copies for some
	// days counts them from here.
	Back  float64         `json:"back,omitempty"`
	Entry json.RawMessage `json:"entry,omitempty"`
	Parts []harchPart     `json:"parts"`
	// Whether a Mac that has the parts said what they are: a record put by
	// a Mac that has only its entry has none yet.
	Listed bool   `json:"listed,omitempty"`
	At     int64  `json:"at"`
	From   string `json:"from,omitempty"`
}

// harchMeta is a record in memory: all but its entry, which stays on disk.
type harchMeta struct {
	harchItem
	used int64
	// gen counts the parts lists the record has had: bytes that set out
	// under one are not kept under the next.
	gen int64
}

type harchCleared struct {
	Voice  float64 `json:"voice"`
	Copies float64 `json:"copies"`
	// Adjusted: clear times that came from a clock ahead of this one, each
	// with what it was taken as (harchClearTime), the latest last.
	Adjusted [][2]float64 `json:"adjusted,omitempty"`
}

const (
	// Two clocks this close are one.
	harchClockSlack = 5.0
	// So many clear times brought back are remembered.
	harchAdjustedMax = 64
)

// harchClearTime: a clear time as a Mac says it, in this machine's clock.
// Records are told from cleared ones by when they last changed, so a clear
// from a Mac whose clock is ahead (the date set forward) reached past now:
// until 2026-12-31 every record made until that time came was answered
// "gone", and out removed it on every Mac. It never reaches past now here,
// and where the Mac says what its clock shows (theirNow, 0 for none), the
// time is brought back by as much as that clock is ahead. memo: the times
// brought back before; one said again does nothing (the Mac that made it
// says it at every pass), also after its time has come, unless the one
// saying it shows a clock like this one. ok false: nothing to do.
func harchClearTime(raw, theirNow, now float64, memo [][2]float64) (at float64, ok bool, out [][2]float64) {
	out = append([][2]float64(nil), memo...)
	known := theirNow > 0 && !math.IsNaN(theirNow) && !math.IsInf(theirNow, 0)
	at = raw
	if known && theirNow-now > harchClockSlack {
		at -= theirNow - now
	}
	if at > now {
		at = now
	}
	if known && at == raw {
		return raw, true, out
	}
	for i, m := range out {
		if math.Abs(m[0]-raw) < 0.0005 {
			out = append(append(out[:i:i], out[i+1:]...), m)
			return 0, false, out
		}
	}
	if at == raw {
		return raw, true, out
	}
	out = append(out, [2]float64{raw, at})
	if len(out) > harchAdjustedMax {
		out = out[len(out)-harchAdjustedMax:]
	}
	return at, true, out
}

var harchState struct {
	sync.Mutex
	loaded  bool
	dir     string
	items   map[string]*harchMeta
	gone    map[string]int64
	cleared harchCleared
	// The bytes of the parts kept, and those on their way in (counted
	// before they are written, so two at once cannot both take the room).
	total    int64
	arriving int64
}

func harchDir() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, harchDirName)
}

func harchPartFile(dir, id string, n int) string {
	return filepath.Join(dir, harchPartsDir, id+"."+strconv.Itoa(n))
}

// harchLoadLocked reads the archive once, and again when the config dir is
// another (a test's home).
func harchLoadLocked() bool {
	dir := harchDir()
	if dir == "" {
		return false
	}
	if harchState.loaded && harchState.dir == dir {
		return true
	}
	harchState.loaded, harchState.dir = true, dir
	harchState.items = map[string]*harchMeta{}
	harchState.gone = map[string]int64{}
	harchState.cleared = harchCleared{}
	harchState.total, harchState.arriving = 0, 0
	if f, err := os.Open(filepath.Join(dir, harchGoneName)); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 4096), 1<<16)
		for sc.Scan() {
			var g struct {
				ID string `json:"id"`
				At int64  `json:"at"`
			}
			if json.Unmarshal(sc.Bytes(), &g) == nil && harchIDRE.MatchString(g.ID) {
				harchState.gone[g.ID] = g.At
			}
		}
		f.Close()
	}
	readJSONFile(filepath.Join(dir, harchClearedName), &harchState.cleared)
	entries, _ := os.ReadDir(filepath.Join(dir, harchItemsDir))
	for _, e := range entries {
		name := e.Name()
		id := strings.TrimSuffix(name, ".json")
		if id == name || !harchIDRE.MatchString(id) {
			continue
		}
		var it harchItem
		if readJSONFile(filepath.Join(dir, harchItemsDir, name), &it) != nil || it.ID != id {
			continue
		}
		it.Entry = nil
		// Removed or cleared before it could be deleted (the helper stopped
		// between the two): the removal is what holds.
		if _, gone := harchState.gone[id]; gone || harchCoveredLocked(it.Kind, it.Changed, it.Pinned) {
			for n := range it.Parts {
				os.Remove(harchPartFile(dir, id, n))
			}
			os.Remove(filepath.Join(dir, harchItemsDir, name))
			continue
		}
		m := &harchMeta{harchItem: it}
		for n := range m.Parts {
			if !m.Parts[n].Have {
				continue
			}
			fi, err := os.Stat(harchPartFile(dir, id, n))
			if err != nil || fi.Size() != m.Parts[n].Size {
				m.Parts[n].Have = false
				continue
			}
			harchState.total += m.Parts[n].Size
		}
		harchState.items[id] = m
	}
	// Pieces of parts that never arrived.
	parts, _ := os.ReadDir(filepath.Join(dir, harchPartsDir))
	for _, e := range parts {
		if strings.HasPrefix(e.Name(), ".part-") {
			os.Remove(filepath.Join(dir, harchPartsDir, e.Name()))
		}
	}
	return true
}

// harchSaveLocked writes a record, its entry read back from disk where the
// one in hand has none.
func harchSaveLocked(m *harchMeta, entry json.RawMessage) error {
	dir := harchState.dir
	path := filepath.Join(dir, harchItemsDir, m.ID+".json")
	it := m.harchItem
	it.Entry = entry
	if it.Entry == nil {
		var old harchItem
		if readJSONFile(path, &old) == nil {
			it.Entry = old.Entry
		}
	}
	return writeJSONFile(path, it)
}

func harchDeleteLocked(id string) {
	m, ok := harchState.items[id]
	if !ok {
		return
	}
	dir := harchState.dir
	for n, p := range m.Parts {
		if p.Have {
			harchState.total -= p.Size
		}
		os.Remove(harchPartFile(dir, id, n))
	}
	os.Remove(filepath.Join(dir, harchItemsDir, id+".json"))
	delete(harchState.items, id)
}

// harchCoveredLocked: a record of this kind, last changed then, was cleared
// (pinned copies outlive a clear, as in out).
func harchCoveredLocked(kind string, changed float64, pinned bool) bool {
	switch kind {
	case "voice":
		return harchState.cleared.Voice > 0 && changed <= harchState.cleared.Voice
	case "copy":
		return !pinned && harchState.cleared.Copies > 0 && changed <= harchState.cleared.Copies
	}
	return false
}

func harchGoneLocked(ids []string) error {
	dir := harchState.dir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, harchGoneName), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	now := time.Now().Unix()
	w := bufio.NewWriter(f)
	var fresh []string
	seen := map[string]bool{}
	for _, id := range ids {
		if _, ok := harchState.gone[id]; ok || seen[id] {
			continue
		}
		seen[id] = true
		b, _ := json.Marshal(map[string]any{"id": id, "at": now})
		w.Write(append(b, '\n'))
		fresh = append(fresh, id)
	}
	// Remembered only once written: a removal that did not reach the disk is
	// asked for again, not taken as done.
	if err := w.Flush(); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	for _, id := range fresh {
		harchState.gone[id] = now
	}
	return nil
}

// ── what the primary does ────────────────────────────────────────────────

// harchAnswer is one request's answer: a JSON body or a part's bytes, or the
// code it was refused with.
type harchAnswer struct {
	size int64
	body io.ReadCloser
	code string
}

func harchJSON(v any) harchAnswer {
	b, err := json.Marshal(v)
	if err != nil {
		return harchAnswer{code: "failed"}
	}
	return harchAnswer{size: int64(len(b)), body: io.NopCloser(strings.NewReader(string(b)))}
}

func harchStatus(code string) int {
	switch code {
	case "":
		return http.StatusOK
	case "bad-args", "bad-size":
		return http.StatusBadRequest
	case "missing":
		return http.StatusNotFound
	case "gone":
		return http.StatusGone
	case "busy":
		return http.StatusConflict
	case "full":
		return http.StatusInsufficientStorage
	case "off", "not-primary":
		return http.StatusForbidden
	}
	return http.StatusInternalServerError
}

// harchServeAsk answers one request on the archive: from a member through
// the host door, or from out on this machine when it is the primary. body is
// what was sent (size bytes), tick says that it still moves.
func harchServeAsk(method, path string, q url.Values, body io.Reader, size int64, from string, tick func()) harchAnswer {
	if hostOff() {
		return harchAnswer{code: "off"}
	}
	if !primaryIsPrimary() {
		return harchAnswer{code: "not-primary"}
	}
	id := strings.ToLower(q.Get("id"))
	switch {
	case method == http.MethodGet && path == harchListPath:
		return harchList()
	case method == http.MethodGet && path == harchEntryPath:
		return harchEntry(id)
	case method == http.MethodPost && path == harchEntryPath:
		if size <= 0 || size > harchEntryMax+(64<<10) {
			return harchAnswer{code: "bad-args"}
		}
		b, err := io.ReadAll(io.LimitReader(body, size))
		if err != nil || int64(len(b)) != size {
			return harchAnswer{code: "bad-size"}
		}
		want, code := harchPutEntry(id, b, from, q.Get("moved") == "1")
		if code != "" {
			return harchAnswer{code: code}
		}
		return harchJSON(map[string]any{"want": want})
	case method == http.MethodGet && path == harchPartPath:
		n, err := strconv.Atoi(q.Get("n"))
		if err != nil {
			return harchAnswer{code: "bad-args"}
		}
		f, psize, code := harchOpenPart(id, n)
		if code != "" {
			return harchAnswer{code: code}
		}
		return harchAnswer{size: psize, body: f}
	case method == http.MethodPost && path == harchPartPath:
		n, err1 := strconv.Atoi(q.Get("n"))
		psize, err2 := strconv.ParseInt(q.Get("size"), 10, 64)
		if err1 != nil || err2 != nil || psize != size {
			return harchAnswer{code: "bad-args"}
		}
		if code := harchPutPart(id, n, psize, body, tick); code != "" {
			return harchAnswer{code: code}
		}
		return harchJSON(map[string]bool{"ok": true})
	case method == http.MethodPost && path == harchRemovePth:
		if size <= 0 || size > 128*harchRemoveMax {
			return harchAnswer{code: "bad-args"}
		}
		var ask struct {
			IDs []string `json:"ids"`
			// Of a clear: when each had last changed, by its id.
			Changed map[string]float64 `json:"changed"`
		}
		if json.NewDecoder(io.LimitReader(body, size)).Decode(&ask) != nil || len(ask.IDs) > harchRemoveMax {
			return harchAnswer{code: "bad-args"}
		}
		kept, code := harchRemoveAsOf(ask.IDs, ask.Changed)
		if code != "" {
			return harchAnswer{code: code}
		}
		return harchJSON(map[string]any{"ok": true, "kept": kept})
	case method == http.MethodPost && path == harchClearPath:
		at, err := strconv.ParseFloat(q.Get("at"), 64)
		if err != nil {
			return harchAnswer{code: "bad-args"}
		}
		// The clock of the Mac that asks, when it says it.
		theirNow, _ := strconv.ParseFloat(q.Get("now"), 64)
		if code := harchClearAsOf(q.Get("what"), at, theirNow); code != "" {
			return harchAnswer{code: code}
		}
		return harchJSON(map[string]bool{"ok": true})
	case path == hbackPath:
		// Saved to Telegram a day at a time (history_backup.go).
		return hbackServe(method, q, body, size)
	}
	return harchAnswer{code: "not-allowed"}
}

// harchList is every record by its id: [id, changed, kind ("v" or "c"),
// parts, parts kept, pinned (1 or 0), date, parts let go, listed (1 or 0)];
// the removals; and the clears.
func harchList() harchAnswer {
	harchState.Lock()
	if !harchLoadLocked() {
		harchState.Unlock()
		return harchAnswer{code: "failed"}
	}
	items := make([][]any, 0, len(harchState.items))
	for id, m := range harchState.items {
		have, dropped := 0, 0
		for _, p := range m.Parts {
			if p.Have {
				have++
			} else if p.Dropped {
				dropped++
			}
		}
		kind, pinned, listed := "c", 0, 0
		if m.Listed {
			listed = 1
		}
		if m.Kind == "voice" {
			kind = "v"
		}
		if m.Pinned {
			pinned = 1
		}
		row := []any{id, m.Changed, kind, len(m.Parts), have, pinned, m.Date, dropped, listed}
		if m.Back > 0 {
			row = append(row, m.Back)
		}
		items = append(items, row)
	}
	gone := make([]string, 0, len(harchState.gone))
	for id := range harchState.gone {
		gone = append(gone, id)
	}
	cleared := harchState.cleared
	total := harchState.total
	harchState.Unlock()
	sort.Strings(gone)
	return harchJSON(map[string]any{"items": items, "gone": gone, "cleared": map[string]float64{"voice": cleared.Voice, "copies": cleared.Copies},
		"used": total, "max": harchMaxBytes()})
}

func harchEntry(id string) harchAnswer {
	if !harchIDRE.MatchString(id) {
		return harchAnswer{code: "bad-args"}
	}
	harchState.Lock()
	defer harchState.Unlock()
	if !harchLoadLocked() {
		return harchAnswer{code: "failed"}
	}
	m, ok := harchState.items[id]
	if !ok {
		if _, g := harchState.gone[id]; g {
			return harchAnswer{code: "gone"}
		}
		return harchAnswer{code: "missing"}
	}
	var it harchItem
	if readJSONFile(filepath.Join(harchState.dir, harchItemsDir, id+".json"), &it) != nil {
		return harchAnswer{code: "failed"}
	}
	it.Parts = append([]harchPart(nil), m.Parts...)
	return harchJSON(it)
}

// harchPutEntry takes a record, new or changed, and says which of its parts
// it still wants. A record put with no parts list keeps the parts it has
// (another Mac changed it: a pin, the text); one put with a list that
// differs starts over with that list.
func harchPutEntry(id string, raw []byte, from string, moved bool) ([]int, string) {
	if !harchIDRE.MatchString(id) {
		return nil, "bad-args"
	}
	var in struct {
		Kind    string          `json:"kind"`
		Changed float64         `json:"changed"`
		Date    float64         `json:"date"`
		Pinned  bool            `json:"pinned"`
		Entry   json.RawMessage `json:"entry"`
		Parts   *[]harchPart    `json:"parts"`
	}
	if json.Unmarshal(raw, &in) != nil || (in.Kind != "voice" && in.Kind != "copy") ||
		math.IsNaN(in.Changed) || math.IsInf(in.Changed, 0) || math.IsNaN(in.Date) || math.IsInf(in.Date, 0) ||
		len(in.Entry) == 0 || len(in.Entry) > harchEntryMax || in.Entry[0] != '{' {
		return nil, "bad-args"
	}
	var parts []harchPart
	if in.Parts != nil {
		if len(*in.Parts) > harchPartsMax {
			return nil, "bad-args"
		}
		for _, p := range *in.Parts {
			if !harchPartKinds[p.Kind] || p.Size < 0 || p.Size > harchPartMax || math.IsNaN(p.Stamp) || math.IsInf(p.Stamp, 0) {
				return nil, "bad-args"
			}
			// What the old primary had let go stays let go here (a move).
			parts = append(parts, harchPart{Name: hostName(p.Name), Size: p.Size, Kind: p.Kind, Stamp: p.Stamp, Dropped: moved && p.Dropped})
		}
	}
	harchState.Lock()
	defer harchState.Unlock()
	if !harchLoadLocked() {
		return nil, "failed"
	}
	if _, g := harchState.gone[id]; g || harchCoveredLocked(in.Kind, in.Changed, in.Pinned) {
		return nil, "gone"
	}
	m, ok := harchState.items[id]
	if !ok {
		if len(harchState.items) >= harchItemsMax {
			return nil, "full"
		}
		if err := os.MkdirAll(filepath.Join(harchState.dir, harchPartsDir), 0o700); err != nil {
			return nil, "failed"
		}
		m = &harchMeta{harchItem: harchItem{ID: id, Kind: in.Kind, Parts: []harchPart{}, At: time.Now().Unix(), From: from}}
		m.Changed = math.Inf(-1)
	}
	entry := json.RawMessage(nil)
	if in.Changed >= m.Changed {
		m.Changed, m.Date, m.Pinned, m.Kind = in.Changed, in.Date, in.Pinned, in.Kind
		var back struct {
			Restored float64 `json:"restored"`
		}
		if m.Back = 0; json.Unmarshal(in.Entry, &back) == nil && back.Restored > 0 && back.Restored < 1e11 {
			m.Back = back.Restored + hbackApple
		}
		entry = in.Entry
	}
	// An empty list for a record that has parts is a Mac that cannot read
	// them now (a disk taken out), not a record without any: it changes
	// nothing.
	if in.Parts != nil && len(parts) == 0 && len(m.Parts) > 0 {
		in.Parts = nil
	}
	if in.Parts != nil && !harchSameParts(m.Parts, parts) && (in.Changed >= m.Changed || !m.Listed) {
		for n, p := range m.Parts {
			if p.Have {
				harchState.total -= p.Size
			}
			os.Remove(harchPartFile(harchState.dir, id, n))
		}
		m.Parts = parts
		m.gen++
	}
	if in.Parts != nil {
		m.Listed = true
	}
	// An empty file has nothing to send: it is kept as it is listed.
	for n, p := range m.Parts {
		if p.Size == 0 && !p.Have {
			// A stale name may still share a hosted file. Never truncate it.
			path := harchPartFile(harchState.dir, id, n)
			os.Remove(path)
			if f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
				f.Close()
				m.Parts[n].Have = true
			}
		}
	}
	// What is wanted: what is not here, and fits (what does not is let go
	// at once, not asked for).
	want := []int{}
	var wanted int64
	for n, p := range m.Parts {
		if p.Have || p.Dropped {
			continue
		}
		if !harchFitsLocked(wanted+p.Size, id, m.Date) {
			m.Parts[n].Dropped = true
			continue
		}
		wanted += p.Size
		want = append(want, n)
	}
	if err := harchSaveLocked(m, entry); err != nil {
		if !ok {
			return nil, "failed"
		}
		warnf("history archive: could not save a record: %v", err)
		return nil, "failed"
	}
	harchState.items[id] = m
	return want, ""
}

func harchSameParts(a, b []harchPart) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].Size != b[i].Size || a[i].Kind != b[i].Kind || a[i].Stamp != b[i].Stamp {
			return false
		}
	}
	return true
}

// harchLettable is what may go to make room for a record of this date:
// the recordings and files of records older than it, not pinned, oldest
// first (never a copy's formats, nor the record's own).
func harchLettableLocked(keep string, date float64) []*harchMeta {
	var out []*harchMeta
	for id, m := range harchState.items {
		if id == keep || m.Pinned || m.Date >= date {
			continue
		}
		for _, p := range m.Parts {
			if p.Have && p.Kind != "formats" {
				out = append(out, m)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Date < out[j].Date })
	return out
}

// harchFitsLocked: size more bytes fit, once what may go for a record of
// this date has gone.
func harchFitsLocked(size int64, keep string, date float64) bool {
	free := harchMaxBytes() - harchState.total - harchState.arriving
	if size <= free {
		return true
	}
	for _, m := range harchLettableLocked(keep, date) {
		for _, p := range m.Parts {
			if p.Have && p.Kind != "formats" {
				free += p.Size
			}
		}
		if size <= free {
			return true
		}
	}
	return false
}

// harchRoomLocked makes room for size more bytes of a record of this date,
// and says whether there is.
func harchRoomLocked(size int64, keep string, date float64) bool {
	if !harchFitsLocked(size, keep, date) {
		return false
	}
	max := harchMaxBytes()
	for _, m := range harchLettableLocked(keep, date) {
		if harchState.total+harchState.arriving+size <= max {
			break
		}
		for n := range m.Parts {
			if m.Parts[n].Have && m.Parts[n].Kind != "formats" {
				os.Remove(harchPartFile(harchState.dir, m.ID, n))
				harchState.total -= m.Parts[n].Size
				m.Parts[n].Have, m.Parts[n].Dropped = false, true
			}
		}
		harchSaveLocked(m, nil)
	}
	return harchState.total+harchState.arriving+size <= max
}

// harchPutPart keeps one part's bytes, exactly size of them. A part kept
// already is not read again. Room is only reserved while the bytes come: what
// is let go for it goes once they are all here, so a transfer cut short costs
// nothing kept.
func harchPutPart(id string, n int, size int64, body io.Reader, tick func()) string {
	if !harchIDRE.MatchString(id) || n < 0 || size <= 0 || size > harchPartMax {
		return "bad-args"
	}
	harchState.Lock()
	if !harchLoadLocked() {
		harchState.Unlock()
		return "failed"
	}
	m, ok := harchState.items[id]
	if !ok {
		_, g := harchState.gone[id]
		harchState.Unlock()
		if g {
			return "gone"
		}
		return "missing"
	}
	if n >= len(m.Parts) || m.Parts[n].Size != size {
		harchState.Unlock()
		return "bad-args"
	}
	if m.Parts[n].Have {
		harchState.Unlock()
		return ""
	}
	if m.Parts[n].Dropped || !harchFitsLocked(size, id, m.Date) {
		if !m.Parts[n].Dropped {
			m.Parts[n].Dropped = true
			harchSaveLocked(m, nil)
		}
		harchState.Unlock()
		return "full"
	}
	harchState.arriving += size
	dir, gen := harchState.dir, m.gen
	harchState.Unlock()
	release := func() {
		harchState.Lock()
		harchState.arriving -= size
		harchState.Unlock()
	}
	tmp, err := os.CreateTemp(filepath.Join(dir, harchPartsDir), ".part-")
	if err != nil {
		release()
		return "failed"
	}
	tmpName := tmp.Name()
	got, code := hostCopy(tmp, body, size, tick)
	if code == "" && got != size {
		code = "bad-size"
	}
	if code == "" {
		if err := tmp.Sync(); err != nil {
			code = "failed"
		}
	}
	tmp.Close()
	if code != "" {
		os.Remove(tmpName)
		release()
		return code
	}
	os.Chmod(tmpName, 0o600)
	harchState.Lock()
	defer harchState.Unlock()
	harchState.arriving -= size
	// Removed, or changed to other parts, while it was on its way.
	m, ok = harchState.items[id]
	if !ok || harchState.dir != dir || m.gen != gen || n >= len(m.Parts) || m.Parts[n].Size != size {
		os.Remove(tmpName)
		if _, g := harchState.gone[id]; g {
			return "gone"
		}
		return "missing"
	}
	if m.Parts[n].Have {
		os.Remove(tmpName)
		return ""
	}
	if !harchRoomLocked(size, id, m.Date) {
		os.Remove(tmpName)
		m.Parts[n].Dropped = true
		harchSaveLocked(m, nil)
		return "full"
	}
	final := harchPartFile(dir, id, n)
	if err := os.Rename(tmpName, final); err != nil {
		os.Remove(tmpName)
		return "failed"
	}
	m.Parts[n].Have = true
	harchState.total += size
	// Kept only once the record says so: otherwise the sender would let go
	// of bytes this primary cannot read back after a restart.
	if err := harchSaveLocked(m, nil); err != nil {
		warnf("history archive: could not save a record: %v", err)
		os.Remove(final)
		m.Parts[n].Have = false
		harchState.total -= size
		return "failed"
	}
	if m.Parts[n].Kind == "file" {
		hostShareKick(size)
	}
	return ""
}

// harchLetGo notes that a part will not come: no Mac is asked for it.
func harchLetGo(id string, n int) {
	harchState.Lock()
	defer harchState.Unlock()
	if !harchLoadLocked() {
		return
	}
	if m := harchState.items[id]; m != nil && n < len(m.Parts) && !m.Parts[n].Have {
		m.Parts[n].Dropped = true
		if err := harchSaveLocked(m, nil); err != nil {
			warnf("history archive: could not save a record: %v", err)
		}
	}
}

// harchOpenPart opens a part kept here, for reading.
func harchOpenPart(id string, n int) (*os.File, int64, string) {
	if !harchIDRE.MatchString(id) || n < 0 {
		return nil, 0, "bad-args"
	}
	harchState.Lock()
	defer harchState.Unlock()
	if !harchLoadLocked() {
		return nil, 0, "failed"
	}
	m, ok := harchState.items[id]
	if !ok || n >= len(m.Parts) || !m.Parts[n].Have {
		if _, g := harchState.gone[id]; g {
			return nil, 0, "gone"
		}
		return nil, 0, "missing"
	}
	f, err := os.Open(harchPartFile(harchState.dir, id, n))
	if err != nil {
		return nil, 0, "missing"
	}
	m.used = time.Now().Unix()
	return f, m.Parts[n].Size, ""
}

// harchRemove takes records down for good, remembered so that none comes back.
func harchRemove(ids []string) string {
	_, code := harchRemoveAsOf(ids, nil)
	return code
}

// harchRemoveAsOf does it for a clear, which chose the records as they were:
// by says when each had last changed then. One changed or pinned since, on
// another Mac, stays, and is named.
func harchRemoveAsOf(ids []string, by map[string]float64) (kept []string, code string) {
	kept = []string{}
	clean := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.ToLower(id)
		if !harchIDRE.MatchString(id) {
			return kept, "bad-args"
		}
		clean = append(clean, id)
	}
	harchState.Lock()
	defer harchState.Unlock()
	if !harchLoadLocked() {
		return kept, "failed"
	}
	off := clean[:0]
	for _, id := range clean {
		at, asked := by[id]
		if m := harchState.items[id]; asked && m != nil && (m.Pinned || m.Changed > at+0.0005) {
			kept = append(kept, id)
			continue
		}
		off = append(off, id)
	}
	if err := harchGoneLocked(off); err != nil {
		warnf("history archive: could not note a removal: %v", err)
		return kept, "failed"
	}
	for _, id := range off {
		harchDeleteLocked(id)
	}
	return kept, ""
}

// harchClear: the voice records or the copies, up to then, as out clears them.
func harchClear(what string, at float64) string { return harchClearAsOf(what, at, 0) }

// harchClearAsOf does it for a Mac that says what its clock shows (theirNow,
// 0 for none): see harchClearTime.
func harchClearAsOf(what string, raw, theirNow float64) string {
	if (what != "voice" && what != "copies") || math.IsNaN(raw) || math.IsInf(raw, 0) {
		return "bad-args"
	}
	harchState.Lock()
	defer harchState.Unlock()
	if !harchLoadLocked() {
		return "failed"
	}
	c := harchState.cleared
	at, ok, memo := harchClearTime(raw, theirNow, float64(time.Now().UnixNano())/1e9, c.Adjusted)
	if !ok {
		harchState.cleared.Adjusted = memo
		return ""
	}
	if at != raw {
		warnf("history archive: a clear of the %s up to %.0f came from a clock ahead of this one: taken as up to %.0f", what, raw, at)
	}
	c.Adjusted = memo
	raised := false
	if what == "voice" && at > c.Voice {
		c.Voice, raised = at, true
	} else if what == "copies" && at > c.Copies {
		c.Copies, raised = at, true
	}
	if !raised && at == raw {
		return ""
	}
	if err := writeJSONFile(filepath.Join(harchState.dir, harchClearedName), c); err != nil {
		return "failed"
	}
	harchState.cleared = c
	if !raised {
		return ""
	}
	for id, m := range harchState.items {
		if harchCoveredLocked(m.Kind, m.Changed, m.Pinned) {
			harchDeleteLocked(id)
		}
	}
	return ""
}

// harchWipe removes the archive: the primary role ended with no machine
// taking it.
func harchWipe() {
	harchState.Lock()
	defer harchState.Unlock()
	if dir := harchDir(); dir != "" {
		if err := os.RemoveAll(dir); err != nil {
			warnf("history archive: could not remove %s: %v", dir, err)
		}
	}
	harchState.loaded = false
}

// harchHolding: records are kept here, and this machine is no primary.
func harchHolding() bool {
	if hostOff() || primaryIsPrimary() {
		return false
	}
	harchState.Lock()
	defer harchState.Unlock()
	if !harchLoadLocked() {
		return false
	}
	return len(harchState.items) > 0 || len(harchState.gone) > 0 ||
		harchState.cleared.Voice > 0 || harchState.cleared.Copies > 0
}

// ── the host door, on the primary ────────────────────────────────────────

func (h *directHandler) harchServe(w http.ResponseWriter, r *http.Request, agent string) {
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
	a := harchServeAsk(r.Method, r.URL.Path, r.URL.Query(), body, size, agent, func() {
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
	if r.URL.Path == harchPartPath {
		w.Header().Set("Content-Type", "application/octet-stream")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.FormatInt(a.size, 10))
	rc.SetWriteDeadline(time.Now().Add(hostIdle))
	hostCopy(&hostWriter{ResponseWriter: w, rc: rc}, a.body, a.size, nil)
}

// ── a member's road to it ────────────────────────────────────────────────

// history is one request to the primary's archive, its answer to be read
// (and closed) by the caller.
func (t *hostTunnel) history(ctx context.Context, method, path string, q url.Values, body io.Reader, size int64) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		rd = io.NopCloser(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://tailcat"+path+"?"+q.Encode(), rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.ContentLength = size
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := t.hc.Do(req)
	if err != nil {
		t.silent()
		return nil, err
	}
	return resp, nil
}

// harchRefusal is the code in a refusal the primary answered.
func harchRefusal(resp *http.Response) string {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	if f, err := transport.Decode(b); err == nil && f.Type == transport.TypeError {
		var e transport.Error
		if json.Unmarshal(f.Body, &e) == nil && e.Code != "" {
			return e.Code
		}
	}
	return "refused"
}

// ── out on this Mac, on put.sock ─────────────────────────────────────────

// harchLocal answers out's {"op":"history-archive","do":…}:
//
//	list                     → {"ok":true,"size":N} and the list's N bytes
//	entry      id            → the record, the same way
//	entry-put  id size       → {"ok":true,"send":true}, size bytes of the
//	                           record from out, then the answer ({"want":[…]})
//	part       id n          → the part's bytes
//	part-put   id n size     → send, the bytes, then {"ok":true,"size":…} and {"ok":true}
//	remove     size          → send, {"ids":[…]}, then the answer
//	clear      what at       → the answer
//	backup     what          → how the backup to Telegram stands, or what=records, copy (history_backup.go)
//	backup-set, backup-restore, backup-delete, backup-take  size → send, then the answer
//
// Refusals: no-primary, unreachable, off, bad-args, not-primary, gone,
// missing, full, failed; and the backup's own.
func harchLocal(c net.Conn, r *bufio.Reader, ask putAsk) {
	defer c.Close()
	fail := func(code string) { putAnswer(c, map[string]any{"ok": false, "error": code}) }
	if hostOff() {
		fail("off")
		return
	}
	id := strings.ToLower(ask.ID)
	q := url.Values{}
	method, path, upload := http.MethodGet, "", false
	switch ask.Do {
	case "list":
		path = harchListPath
	case "entry", "entry-put":
		path, q["id"] = harchEntryPath, []string{id}
		if ask.Do == "entry-put" {
			method, upload = http.MethodPost, true
		}
	case "part", "part-put":
		path, q["id"], q["n"] = harchPartPath, []string{id}, []string{strconv.Itoa(ask.N)}
		if ask.Do == "part-put" {
			method, upload = http.MethodPost, true
			q["size"] = []string{strconv.FormatInt(ask.Size, 10)}
		}
	case "remove":
		path, method, upload = harchRemovePth, http.MethodPost, true
	case "clear":
		path, method = harchClearPath, http.MethodPost
		q["what"] = []string{ask.What}
		q["at"] = []string{strconv.FormatFloat(ask.At, 'f', -1, 64)}
		if ask.Now > 0 {
			q["now"] = []string{strconv.FormatFloat(ask.Now, 'f', -1, 64)}
		}
	case "backup":
		path, q["what"] = hbackPath, []string{ask.What}
	case "backup-set", "backup-restore", "backup-delete", "backup-take":
		path, method, upload = hbackPath, http.MethodPost, true
		q["do"] = []string{strings.TrimPrefix(ask.Do, "backup-")}
	default:
		fail("bad-args")
		return
	}
	if (path == harchEntryPath || path == harchPartPath) && !harchIDRE.MatchString(id) {
		fail("bad-args")
		return
	}
	if upload && (ask.Size <= 0 || ask.Size > harchPartMax) {
		fail("bad-args")
		return
	}
	hostDoorLocal(c, r, ask.Size, method, path, q, upload, harchServeAsk)
}

// hostDoorLocal carries one of out's asks on put.sock to the primary's host
// door, or answers it here where this machine is the primary: after the
// helper says send, size bytes from out where the ask has a body; then
// {"ok":true,"size":N} and the answer's N bytes. The caller closes c.
func hostDoorLocal(c net.Conn, r *bufio.Reader, size int64, method, path string, q url.Values, upload bool,
	serve func(method, path string, q url.Values, body io.Reader, size int64, from string, tick func()) harchAnswer) {
	fail := func(code string) { putAnswer(c, map[string]any{"ok": false, "error": code}) }
	primary := primaryIsPrimary()
	var road hostRoad
	if !primary {
		addr := hostAtRead()
		if addr == "" {
			fail("no-primary")
			return
		}
		var err error
		if road, err = hostRoadFor(addr); err != nil {
			fail("unavailable")
			return
		}
		defer road.Close()
	}
	// No deadline over a whole transfer, which may be long; one over its
	// silences, on either side.
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if time.Since(time.Unix(0, last.Load())) > 2*hostIdle {
					cancel()
					c.Close()
					return
				}
			}
		}
	}()
	var body io.Reader
	if upload {
		if putAnswer(c, map[string]any{"ok": true, "send": true}) != nil {
			return
		}
		body = &hostFeed{r: io.LimitReader(r, size), c: c, last: &last}
	}
	moved := func() { last.Store(time.Now().UnixNano()) }
	var a harchAnswer
	if primary {
		a = serve(method, path, q, body, size, agentID(), moved)
	} else {
		resp, err := road.history(ctx, method, path, q, body, size)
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
		if resp.ContentLength < 0 {
			resp.Body.Close()
			fail("failed")
			return
		}
		a = harchAnswer{size: resp.ContentLength, body: resp.Body}
	}
	c.SetReadDeadline(time.Time{})
	if a.code != "" {
		fail(a.code)
		return
	}
	defer a.body.Close()
	if putAnswer(c, map[string]any{"ok": true, "size": a.size}) != nil {
		return
	}
	hostCopy(&harchSocketWriter{c: c, moved: moved}, a.body, a.size, moved)
}

type harchSocketWriter struct {
	c     net.Conn
	moved func()
}

func (w *harchSocketWriter) Write(p []byte) (int, error) {
	w.c.SetWriteDeadline(time.Now().Add(hostIdle))
	n, err := w.c.Write(p)
	w.moved()
	return n, err
}

// ── the move, to the machine that takes the role ─────────────────────────

// harchMoveRound takes what is kept here to the new primary, over the road a
// member has to it, and says whether anything is left. What is there goes
// from here; a record the primary will not take (removed or cleared there)
// is let go.
func harchMoveRound(ctx context.Context) bool {
	if !harchHolding() {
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
	call := func(method, path string, q url.Values, body []byte) ([]byte, string, error) {
		var rd io.Reader
		if body != nil {
			rd = strings.NewReader(string(body))
		}
		cctx, cancel := context.WithTimeout(ctx, hostDialWait)
		defer cancel()
		resp, err := road.history(cctx, method, path, q, rd, int64(len(body)))
		if err != nil {
			return nil, "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, harchRefusal(resp), nil
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return b, "", err
	}
	harchState.Lock()
	gone := make([]string, 0, len(harchState.gone))
	for id := range harchState.gone {
		gone = append(gone, id)
	}
	cleared := harchState.cleared
	ids := make([]string, 0, len(harchState.items))
	for id := range harchState.items {
		ids = append(ids, id)
	}
	dir := harchState.dir
	harchState.Unlock()
	sort.Strings(gone)
	// The removals and the clears first: nothing they cover goes there.
	for start := 0; start < len(gone); start += harchRemoveMax {
		b, _ := json.Marshal(map[string]any{"ids": gone[start:min(len(gone), start+harchRemoveMax)]})
		if _, code, err := call(http.MethodPost, harchRemovePth, url.Values{}, b); err != nil || code != "" {
			hostMoveSay("the primary does not take the removals")
			return true
		}
	}
	for what, at := range map[string]float64{"voice": cleared.Voice, "copies": cleared.Copies} {
		if at <= 0 {
			continue
		}
		q := url.Values{"what": {what}, "at": {strconv.FormatFloat(at, 'f', -1, 64)}}
		if _, code, err := call(http.MethodPost, harchClearPath, q, nil); err != nil || code != "" {
			hostMoveSay("the primary does not take the clears")
			return true
		}
	}
	left := false
	for _, id := range ids {
		if ctx.Err() != nil || primaryIsPrimary() {
			return true
		}
		var it harchItem
		if err := readJSONFile(filepath.Join(dir, harchItemsDir, id+".json"), &it); err != nil {
			// Kept here until it can be read: a record is never let go
			// unsent.
			hostMoveSay("a record could not be read: " + err.Error())
			left = true
			continue
		}
		harchState.Lock()
		m, ok := harchState.items[id]
		if ok {
			it.Parts = append([]harchPart(nil), m.Parts...)
			it.Listed = m.Listed
		}
		harchState.Unlock()
		if !ok {
			continue
		}
		parts := make([]harchPart, len(it.Parts))
		for n, p := range it.Parts {
			parts[n] = harchPart{Name: p.Name, Size: p.Size, Kind: p.Kind, Stamp: p.Stamp, Dropped: p.Dropped}
		}
		put := map[string]any{"kind": it.Kind, "changed": it.Changed, "date": it.Date, "pinned": it.Pinned, "entry": it.Entry}
		// A record whose parts no Mac has named yet goes without a list,
		// so that the new primary still asks the Mac that has them.
		if it.Listed {
			put["parts"] = parts
		}
		b, _ := json.Marshal(put)
		answer, code, err := call(http.MethodPost, harchEntryPath, url.Values{"id": {id}, "moved": {"1"}}, b)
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
			var w struct {
				Want *[]int `json:"want"`
			}
			if json.Unmarshal(answer, &w) != nil || w.Want == nil {
				hostMoveSay("the primary's answer could not be read")
				left = true
				continue
			}
			for _, n := range *w.Want {
				if n < 0 || n >= len(it.Parts) || !it.Parts[n].Have {
					continue
				}
				f, err := os.Open(harchPartFile(dir, id, n))
				if err != nil {
					// Kept here, and tried again next round.
					hostMoveSay("a part could not be read: " + err.Error())
					sent = false
					break
				}
				pctx, cancel := context.WithTimeout(ctx, hostMoveWait(it.Parts[n].Size))
				resp, err := road.history(pctx, http.MethodPost, harchPartPath,
					url.Values{"id": {id}, "n": {strconv.Itoa(n)}, "size": {strconv.FormatInt(it.Parts[n].Size, 10)}}, f, it.Parts[n].Size)
				f.Close()
				if err != nil {
					cancel()
					hostMoveSay("the primary does not answer")
					return true
				}
				pcode := ""
				if resp.StatusCode != http.StatusOK {
					pcode = harchRefusal(resp)
				}
				resp.Body.Close()
				cancel()
				// Full there: the record goes on without this part.
				if pcode != "" && pcode != "full" && pcode != "gone" && pcode != "missing" {
					hostMoveSay(pcode)
					return true
				}
			}
		}
		if !sent {
			left = true
			continue
		}
		// This machine may have become the primary again meanwhile: what it
		// keeps then is its own.
		harchState.Lock()
		if primaryIsPrimary() {
			harchState.Unlock()
			return true
		}
		harchDeleteLocked(id)
		harchState.Unlock()
	}
	if left {
		return true
	}
	if !harchWipeMoved() {
		return true
	}
	hostMoveSay("")
	return false
}

// harchWipeMoved removes what is left of the archive once all of it has
// moved: not if this machine is the primary again, nor if a record came
// meanwhile.
func harchWipeMoved() bool {
	harchState.Lock()
	defer harchState.Unlock()
	if primaryIsPrimary() || (harchState.loaded && len(harchState.items) > 0) {
		return false
	}
	if dir := harchDir(); dir != "" {
		if err := os.RemoveAll(dir); err != nil {
			warnf("history archive: could not remove %s: %v", dir, err)
		}
	}
	harchState.loaded = false
	return true
}

// ── the Clipboard tab, on the primary ────────────────────────────────────

// harchFilesCommand answers the files commands history-parts ({"id"}: the
// record's parts as kept here) and history-open ({"id","n"}: a token to
// read a part with, as the Files tab reads a file).
func harchFilesCommand(target string, peer key.NodePublic, signer ed25519.PublicKey, id string, n int) (any, string) {
	if hostOff() {
		return nil, "off"
	}
	if !primaryIsPrimary() {
		return nil, "not-primary"
	}
	id = strings.ToLower(id)
	if !harchIDRE.MatchString(id) {
		return nil, "bad-args"
	}
	if target == "history-parts" {
		harchState.Lock()
		defer harchState.Unlock()
		if !harchLoadLocked() {
			return nil, "failed"
		}
		m, ok := harchState.items[id]
		if !ok {
			if _, g := harchState.gone[id]; g {
				return nil, "gone"
			}
			return nil, "missing"
		}
		type part struct {
			N    int    `json:"n"`
			Name string `json:"name"`
			Size int64  `json:"size"`
			Kind string `json:"kind"`
			Have bool   `json:"have"`
		}
		out := []part{}
		for i, p := range m.Parts {
			out = append(out, part{i, p.Name, p.Size, p.Kind, p.Have})
		}
		return map[string]any{"parts": out}, ""
	}
	f, _, code := harchOpenPart(id, n)
	if code != "" {
		return nil, code
	}
	path := f.Name()
	f.Close()
	got, code := filesLookAt(path)
	if code != "" {
		return nil, code
	}
	body, code := filesOpenToken(peer, signer, "", got)
	if code != "" {
		return nil, code
	}
	harchState.Lock()
	if m, ok := harchState.items[id]; ok && n < len(m.Parts) {
		body.N = m.Parts[n].Name
	}
	harchState.Unlock()
	body.Path = ""
	return body, ""
}

// Records a page removes at once, at most.
const harchPageRemove = 200

// harchFilesRemove is the files command history-remove ({"ids":[…]}): records
// removed for good, on every machine, and each one's item taken off the Shelf
// as out does it. One that is locked there stays on the Shelf: {"kept":N}. The
// Shelf comes first: a record whose item could not be taken off stays in
// History as well, so that the same press again finds both ("failed").
func harchFilesRemove(ids []string) (any, string) {
	if hostOff() {
		return nil, "off"
	}
	if !primaryIsPrimary() {
		return nil, "not-primary"
	}
	if len(ids) == 0 || len(ids) > harchPageRemove {
		return nil, "bad-args"
	}
	var items []string
	on := map[string]string{}
	for n, id := range ids {
		id = strings.ToLower(id)
		ids[n] = id
		if !harchIDRE.MatchString(id) {
			return nil, "bad-args"
		}
		if it, ok := hbackRead(id); ok {
			var e hbackEntry
			if json.Unmarshal(it.Entry, &e); e.Shelf != "" {
				on[id] = strings.ToLower(e.Shelf)
				items = append(items, on[id])
			}
		}
	}
	kept, left, code := shelfTakeOff(shelfOnList(items))
	if code != "" {
		return nil, code
	}
	off := slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return on[id] != "" && slices.Contains(left, on[id]) })
	if len(off) > 0 {
		if code := harchRemove(off); code != "" {
			return nil, code
		}
		harchNews()
	}
	if len(left) > 0 {
		return nil, "failed"
	}
	return map[string]any{"removed": len(ids), "kept": len(kept)}, ""
}
