package main

// history_backup.go — out's History, saved to Telegram a day at a time (user
// 2026-12-28).
//
// At three in the morning, by the clock of the owner's Macs, the primary makes
// one file of each day that is over (history_backup_file.go) out of its copy
// of History (history_archive.go), and sends it where the Shelf is backed up:
// the same account, the same chat, and off while that is off or paused. A day
// is a file so that a chat does not fill with thousands of scraps of text; one
// of more than hbackSplit is several. A machine that slept through the hour
// does it once it is awake.
//
// WHAT IS LEFT OUT: a file the Shelf has sent already is named by its message
// and not sent again. A record waits for its recording and its files as long
// as hbackPatience, and then goes without them. One that came after its day was
// sent, or whose text changed since, goes in another file of the same day.
//
// ENCRYPTION is the owner's choice: a key this makes and keeps ("out"), a
// password of their own, or none. The keys stay here, on this machine and in
// the Keychain of the owner's Macs, which hand them to a new primary; no page
// gets them. A change is for the files after it.
//
// BACKED UP means: whole in a file that is in Telegram now, in the account in
// use, and that a key kept here opens. Telegram is asked each time (hbackSaw):
// what was sent once may have been deleted there since. Clearing "what is
// backed up" goes by that alone, so what cannot be asked about is not said to be.
//
// PUTTING BACK: the day's files are fetched and opened, and the records that
// History no longer has are put into it as new ones, under other identifiers —
// the old ones are remembered as removed on every machine, and stay so.
//
// THE ROAD, beside the archive's (member keys and out on this machine, never a
// page):
//
//	GET  /v1/host/history/backup                 how it stands (hbackSays)
//	GET  /v1/host/history/backup?what=records    {"ids":[…],"unsure":"…"}: the records that are backed up;
//	                                             unsure: why Telegram could not be asked, "" when it was
//	GET  /v1/host/history/backup?what=copy       all of it, the keys included, for a Mac to keep
//	POST /v1/host/history/backup?do=set          {"on","mode","password","zone"}, each optional; the zone
//	                                             counts when it is turned on
//	POST /v1/host/history/backup?do=restore      {"day","password"}: put back
//	POST /v1/host/history/backup?do=delete       {"day"}: its files deleted from Telegram
//	POST /v1/host/history/backup?do=take         what=copy of another machine, joined to what is here
//
// What takes long is only begun by its request; the first of these says how
// far it is, and how the last one ended.

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	hbackDirName  = "history-backup"
	hbackSetName  = "settings.json"
	hbackPacksDir = "packs"
	hbackWorkDir  = "work"
	hbackPath     = harchPrefix + "backup"
	// A file's content at most, unless one part alone is more.
	hbackSplit = 512 << 20
	// A part larger than this fits no Telegram file, with what goes around it.
	hbackPartMost = 1900 << 20
	// The hour, by the owner's clock.
	hbackHour = 3
	// How long a record's missing parts are waited for.
	hbackPatience    = 3 * 24 * time.Hour
	hbackPasswordMin = 8
	hbackPasswordMax = 128
	hbackAskMax      = 4 << 10
	hbackCopyMax     = 256 << 20
	// Apple's reference date, 2001, in Unix seconds: dates in out's entries.
	hbackApple = 978307200
	hbackIndex = "index.json"
)

var (
	hbackDayRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	hbackIDRE  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// The waits after a round that could not finish.
	hbackRetry = []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour}
	// What a stop left in the work folder goes once, before anything is there.
	hbackTidy sync.Once
)

// hbackSet is what the owner chose. Set: when, Unix milliseconds.
type hbackSet struct {
	On   bool   `json:"on"`
	Mode string `json:"mode"` // out, password or none
	Zone string `json:"zone,omitempty"`
	Set  int64  `json:"set,omitempty"`
}

// hbackKey opens the files made while it was the one in use.
type hbackKey struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"` // out or password
	Secret string `json:"secret"`
	At     int64  `json:"at"`
}

// hbackItem is a record in a file: when it had last changed then, and a sum of
// what matters in it. Short: something of it was not there to send.
type hbackItem struct {
	Changed float64 `json:"c"`
	Sum     string  `json:"s"`
	Short   bool    `json:"short,omitempty"`
	// The message of the same chat that has its file, sent from the Shelf.
	Message int `json:"m,omitempty"`
}

// hbackPack is one file in Telegram.
type hbackPack struct {
	ID  string `json:"id"`
	Day string `json:"day"`
	N   int    `json:"n"` // Of the day's files, for its name.
	tgPlace
	Message int                  `json:"message"`
	Size    int64                `json:"size"`
	Mode    string               `json:"mode"`
	Key     string               `json:"key,omitempty"`
	At      int64                `json:"at"`
	Items   map[string]hbackItem `json:"items"`
	// 1 since its items say which message has their file.
	V int `json:"v,omitempty"`
	// Deleted by the owner: its records are not sent again, and are no longer
	// backed up. Going: Telegram was asked to delete it, and has not said that
	// it did. Lost: no longer in the chat; its records are sent again.
	Deleted bool `json:"deleted,omitempty"`
	Going   bool `json:"going,omitempty"`
	Lost    bool `json:"lost,omitempty"`
}

// lost notes that the file is not in its chat: deleted, where that was asked.
func (p *hbackPack) lost() {
	if p.Going {
		p.Going, p.Deleted = false, true
		return
	}
	p.Lost = true
}

// hbackCopy is all of it, as another machine takes it.
type hbackCopy struct {
	Set   hbackSet     `json:"set"`
	Keys  []hbackKey   `json:"keys"`
	Packs []*hbackPack `json:"packs"`
}

// hbackJob is what is being done, and hbackSaid how the last one ended.
type hbackJob struct {
	Do       string `json:"do"` // backup, restore or delete
	Day      string `json:"day"`
	N        int    `json:"n,omitempty"`
	Of       int    `json:"of,omitempty"`
	Progress int    `json:"progress"`
	send     string
	cancel   context.CancelFunc
}

type hbackSaid struct {
	N     int    `json:"n"`
	Do    string `json:"do"`
	Day   string `json:"day"`
	Code  string `json:"code,omitempty"`
	Count int    `json:"count,omitempty"`
	At    int64  `json:"at"`
}

var hbackState struct {
	sync.Mutex
	loaded bool
	dir    string
	hbackSaved
	packs map[string]*hbackPack
	job   *hbackJob
	said  *hbackSaid
	// Why the last round could not finish.
	problem string
	kick    chan struct{}
}

type hbackSaved struct {
	hbackSet
	Keys []hbackKey `json:"keys,omitempty"`
	// The day a round last finished on, by the owner's clock.
	Ran string `json:"ran,omitempty"`
}

func init() { hbackState.kick = make(chan struct{}, 1) }

func hbackDir() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, hbackDirName)
}

func hbackLoadLocked() bool {
	dir := hbackDir()
	if dir == "" {
		return false
	}
	if hbackState.loaded && hbackState.dir == dir {
		return true
	}
	var saved hbackSaved
	if err := readJSONFile(filepath.Join(dir, hbackSetName), &saved); err != nil && !errors.Is(err, os.ErrNotExist) {
		// Not taken for none: a new key would be made beside the one it holds.
		warnf("history backup: could not read the settings: %v", err)
		return false
	}
	if saved.Mode == "" {
		saved.Mode = "out"
	}
	packs := map[string]*hbackPack{}
	entries, _ := os.ReadDir(filepath.Join(dir, hbackPacksDir))
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !hbackIDRE.MatchString(id) {
			continue
		}
		p := &hbackPack{}
		if err := readJSONFile(filepath.Join(dir, hbackPacksDir, e.Name()), p); err != nil || p.ID != id || !p.ok() {
			warnf("history backup: could not read what is known of a file: %v", err)
			continue
		}
		packs[id] = p
	}
	hbackState.loaded, hbackState.dir = true, dir
	hbackState.hbackSaved, hbackState.packs = saved, packs
	return true
}

func (p *hbackPack) ok() bool {
	return hbackIDRE.MatchString(p.ID) && hbackDayRE.MatchString(p.Day) && p.Account != "" && p.Message > 0
}

func hbackSaveLocked() error {
	if err := os.MkdirAll(hbackState.dir, 0o700); err != nil {
		return err
	}
	return writeJSONFile(filepath.Join(hbackState.dir, hbackSetName), hbackState.hbackSaved)
}

func hbackKeepLocked(p *hbackPack) error {
	dir := filepath.Join(hbackState.dir, hbackPacksDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeJSONFile(filepath.Join(dir, p.ID+".json"), p); err != nil {
		return err
	}
	hbackState.packs[p.ID] = p
	return nil
}

func hbackKick() {
	select {
	case hbackState.kick <- struct{}{}:
	default:
	}
}

func hbackRandom(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// hbackKeyLocked is the key files are sealed with in a mode, the last there is
// of its kind; "" for none.
func hbackKeyLocked(mode string) *hbackKey {
	var k *hbackKey
	for i := range hbackState.Keys {
		if c := &hbackState.Keys[i]; c.Kind == mode && (k == nil || c.At >= k.At) {
			k = c
		}
	}
	return k
}

// ── what it is asked ─────────────────────────────────────────────────────

// hbackServe answers for the archive's door (harchServeAsk), which has seen
// that this is the primary.
func hbackServe(method string, q url.Values, body io.Reader, size int64) harchAnswer {
	done := func(code string) harchAnswer {
		if code != "" {
			return harchAnswer{code: code}
		}
		return harchJSON(map[string]bool{"ok": true})
	}
	if method == http.MethodGet {
		switch q.Get("what") {
		case "":
			return hbackSays()
		case "records":
			return hbackRecords(context.Background())
		case "copy":
			hbackState.Lock()
			defer hbackState.Unlock()
			if !hbackLoadLocked() {
				return harchAnswer{code: "failed"}
			}
			return harchJSON(hbackCopyLocked())
		}
		return harchAnswer{code: "bad-args"}
	}
	do, most := q.Get("do"), int64(hbackAskMax)
	if do == "take" {
		most = hbackCopyMax
	}
	if method != http.MethodPost || size <= 0 || size > most {
		return harchAnswer{code: "bad-args"}
	}
	b, err := io.ReadAll(io.LimitReader(body, size))
	if err != nil || int64(len(b)) != size {
		return harchAnswer{code: "bad-size"}
	}
	switch do {
	case "set":
		var ask hbackAsk
		if json.Unmarshal(b, &ask) != nil {
			return harchAnswer{code: "bad-args"}
		}
		return done(hbackChoose(ask))
	case "restore", "delete":
		var ask struct {
			Day      string `json:"day"`
			Password string `json:"password"`
		}
		if json.Unmarshal(b, &ask) != nil || !hbackDayRE.MatchString(ask.Day) {
			return harchAnswer{code: "bad-args"}
		}
		return done(hbackBegin(do, ask.Day, ask.Password))
	case "take":
		var in hbackCopy
		if json.Unmarshal(b, &in) != nil {
			return harchAnswer{code: "bad-args"}
		}
		return done(hbackTake(in))
	}
	return harchAnswer{code: "bad-args"}
}

type hbackAsk struct {
	On       *bool   `json:"on"`
	Mode     *string `json:"mode"`
	Password *string `json:"password"`
	Zone     *string `json:"zone"`
}

// hbackPassword: printable ASCII only, since the programs that open such files
// do not agree on what the bytes of any other character are.
func hbackPassword(s string) bool {
	for _, c := range []byte(s) {
		if c < ' ' || c > '~' {
			return false
		}
	}
	return len(s) >= hbackPasswordMin && len(s) <= hbackPasswordMax
}

func hbackChoose(ask hbackAsk) string {
	hbackState.Lock()
	defer hbackState.Unlock()
	if !hbackLoadLocked() {
		return "failed"
	}
	was := hbackState.hbackSaved
	was.Keys = slices.Clone(was.Keys)
	next := &hbackState.hbackSaved
	refuse := func(code string) string {
		hbackState.hbackSaved = was
		return code
	}
	// The day and its hour stay by the clock of the Mac it was turned on from:
	// a password changed on another, or on a journey, does not move them.
	if ask.Zone != nil {
		if _, err := time.LoadLocation(*ask.Zone); err != nil || *ask.Zone == "" || *ask.Zone == "Local" {
			return refuse("bad-args")
		}
		if next.Zone == "" || (ask.On != nil && *ask.On) {
			next.Zone = *ask.Zone
		}
	}
	if ask.Mode != nil {
		if !slices.Contains([]string{"out", "password", "none"}, *ask.Mode) {
			return refuse("bad-args")
		}
		next.Mode = *ask.Mode
	}
	now := time.Now().UnixMilli()
	if ask.Password != nil {
		if next.Mode != "password" {
			return refuse("bad-args")
		}
		if !hbackPassword(*ask.Password) {
			return refuse("bad-password")
		}
		if k := hbackKeyLocked("password"); k == nil || k.Secret != *ask.Password {
			next.Keys = append(next.Keys, hbackKey{ID: hbackRandom(8), Kind: "password", Secret: *ask.Password, At: now})
		}
	}
	if ask.On != nil {
		if *ask.On && !next.On {
			next.Ran = ""
		}
		next.On = *ask.On
	}
	if next.Mode == "password" && hbackKeyLocked("password") == nil {
		return refuse("bad-password")
	}
	if next.On && next.Mode == "out" && hbackKeyLocked("out") == nil {
		next.Keys = append(next.Keys, hbackKey{ID: hbackRandom(8), Kind: "out", Secret: hbackRandom(32), At: now})
	}
	next.Set = now
	if err := hbackSaveLocked(); err != nil {
		warnf("history backup: could not save the settings: %v", err)
		return refuse("failed")
	}
	if !next.On {
		hbackState.problem = ""
		if j := hbackState.job; j != nil && j.Do == "backup" {
			j.cancel()
		}
	}
	hbackKick()
	return ""
}

type hbackDay struct {
	Day     string `json:"day"`
	At      int64  `json:"at"`
	Files   int    `json:"files"`
	Size    int64  `json:"size"`
	Records int    `json:"records"`
	Mode    string `json:"mode"`
	// Open: the keys here open it, with no password asked for. Here: it, or a
	// part of it, is in the account in use.
	Open bool `json:"open"`
	Here bool `json:"here"`
}

func hbackSays() harchAnswer {
	_, active := tgPackAccounts()
	_, _, waits := tgPackPlace()
	hbackState.Lock()
	if !hbackLoadLocked() {
		hbackState.Unlock()
		return harchAnswer{code: "failed"}
	}
	days := map[string]*hbackDay{}
	keys := map[string]bool{"": true}
	for _, k := range hbackState.Keys {
		keys[k.ID] = true
	}
	for _, p := range hbackState.packs {
		if p.Deleted || p.Lost {
			continue
		}
		d := days[p.Day]
		if d == nil {
			d = &hbackDay{Day: p.Day, Mode: p.Mode, Open: true}
			days[p.Day] = d
		}
		if p.At >= d.At {
			d.At, d.Mode = p.At, p.Mode
		}
		d.Files++
		d.Size += p.Size
		d.Records += len(p.Items)
		if p.Account == active {
			d.Here = true
			d.Open = d.Open && (p.Mode == "none" || keys[p.Key])
		}
	}
	list := make([]*hbackDay, 0, len(days))
	var last *hbackDay
	for _, d := range days {
		list = append(list, d)
		if last == nil || d.At > last.At {
			last = d
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Day > list[j].Day })
	out := map[string]any{"on": hbackState.On, "mode": hbackState.Mode, "zone": hbackState.Zone, "days": list,
		"password": hbackKeyLocked("password") != nil, "waits": waits, "problem": hbackState.problem, "rev": hbackRevLocked()}
	if last != nil {
		out["last"] = last
	}
	send := ""
	if j := hbackState.job; j != nil {
		c := *j
		send = c.send
		out["job"] = &c
	}
	if s := hbackState.said; s != nil {
		c := *s
		out["said"] = &c
	}
	hbackState.Unlock()
	if send != "" {
		out["job"].(*hbackJob).Progress = tgPackProgress(send)
	}
	return harchJSON(out)
}

// hbackRevLocked is another once a copy of this is out of date; "" while there
// is nothing here, and a Mac that has a copy gives it.
func hbackRevLocked() string {
	off, items := int64(0), 0
	for _, p := range hbackState.packs {
		items += len(p.Items)
		if p.Deleted {
			off++
		}
		if p.Going {
			off += 1 << 40
		}
		if p.Lost {
			off += 1 << 20
		}
	}
	if hbackState.Set == 0 && len(hbackState.Keys) == 0 && len(hbackState.packs) == 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d.%d", hbackState.Set, len(hbackState.Keys), len(hbackState.packs), off, items)
}

// hbackRecords names the records that are backed up as they are now, as
// Telegram itself says: nothing is, while it cannot be asked.
func hbackRecords(ctx context.Context) harchAnswer {
	ids := []string{}
	answer := func(unsure string) harchAnswer {
		return harchJSON(map[string]any{"ids": ids, "unsure": unsure})
	}
	_, active := tgPackAccounts()
	packs, ok := hbackOpen(active)
	if !ok {
		return harchAnswer{code: "failed"}
	}
	if len(packs) == 0 {
		return answer("")
	}
	all, ok := hbackAll()
	if !ok {
		return harchAnswer{code: "failed"}
	}
	sent, ok := tgPackSent(active)
	if !ok {
		return harchAnswer{code: "failed"}
	}
	// The copies of files are read: what they are is in their entries.
	files := map[string]harchItem{}
	for _, r := range all {
		if r.files {
			if it, ok := hbackRead(r.id); ok {
				files[r.id] = it
			}
		}
	}
	asks := map[tgPlace][]int{}
	for _, p := range packs {
		asks[p.tgPlace] = append(asks[p.tgPlace], p.Message)
		for id, had := range p.Items {
			if m := p.elsewhere(had, files[id], sent); m > 0 {
				asks[p.tgPlace] = append(asks[p.tgPlace], m)
			}
		}
	}
	found := map[tgPlace]map[int]int64{}
	for at, messages := range asks {
		there, code := hbackSaw(ctx, at, messages)
		if code == "telegram-off" {
			// Turned off: none of it can be put back as things are.
			return answer("")
		}
		if code != "" {
			return answer(code)
		}
		found[at] = there
	}
	type held struct {
		hbackItem
		in *hbackPack
	}
	done := map[string]held{}
	for _, p := range packs {
		if size, ok := found[p.tgPlace][p.Message]; !ok || size != p.Size {
			hbackMark(p.ID, (*hbackPack).lost)
			continue
		}
		for id, it := range p.Items {
			if had, ok := done[id]; !ok || it.after(had.hbackItem) {
				done[id] = held{it, p}
			}
		}
	}
	for _, r := range all {
		had, ok := done[r.id]
		if !ok || had.Short || (r.changed > had.Changed && hbackSumOf(r.id) != had.Sum) {
			continue
		}
		if r.files {
			it, ok := files[r.id]
			if !ok || hbackLeftOut(it) {
				continue
			}
			if m := had.in.elsewhere(had.hbackItem, it, sent); m > 0 {
				if size, ok := found[had.in.tgPlace][m]; !ok || len(it.Parts) != 1 || size != it.Parts[0].Size {
					continue
				}
			}
		}
		ids = append(ids, r.id)
	}
	return answer("")
}

// hbackOpen is the files of the account that a key here opens, and that the
// owner did not have deleted.
func hbackOpen(account string) ([]*hbackPack, bool) {
	hbackState.Lock()
	defer hbackState.Unlock()
	if !hbackLoadLocked() {
		return nil, false
	}
	var out []*hbackPack
	for _, p := range hbackState.packs {
		if p.Account != account || p.Deleted || p.Going || p.Lost {
			continue
		}
		if p.Mode != "none" && !slices.ContainsFunc(hbackState.Keys, func(k hbackKey) bool { return k.ID == p.Key }) {
			continue
		}
		// (One is never changed in place: hbackKeepLocked puts another there.)
		out = append(out, p)
	}
	return out, true
}

// elsewhere is the message that has the file of one of its records, 0 where
// this file has it. One from before that was noted is asked of the receipts.
func (p *hbackPack) elsewhere(had hbackItem, it harchItem, sent map[string]int) int {
	if p.V > 0 || had.Message > 0 {
		return had.Message
	}
	var e hbackEntry
	json.Unmarshal(it.Entry, &e)
	if len(it.Parts) != 1 || it.Parts[0].Kind != "file" || e.Shelf == "" {
		return 0
	}
	return max(sent[tgKey(p.Chat, strings.ToLower(e.Shelf))], 0)
}

// after says whether this is the later of two of the same record; of the same
// moment, the one that has all of it.
func (it hbackItem) after(had hbackItem) bool {
	return it.Changed > had.Changed || (it.Changed == had.Changed && had.Short && !it.Short)
}

// hbackSight is what Telegram said of a chat's messages, and of which.
type hbackSight struct {
	at    time.Time
	asked map[int]bool
	found map[int]int64
}

// How long that holds: a clear asks twice in a row, for the count and as it is
// carried out.
const hbackSightFor = 2 * time.Minute

var hbackSeen struct {
	sync.Mutex
	at map[tgPlace]hbackSight
}

// hbackSaw is which of these messages are in the chat now (tgPackLook).
func hbackSaw(ctx context.Context, at tgPlace, messages []int) (map[int]int64, string) {
	slices.Sort(messages)
	messages = slices.Compact(messages)
	hbackSeen.Lock()
	s, ok := hbackSeen.at[at]
	hbackSeen.Unlock()
	if ok && time.Since(s.at) < hbackSightFor && !slices.ContainsFunc(messages, func(m int) bool { return !s.asked[m] }) {
		return s.found, ""
	}
	s = hbackSight{at: time.Now(), asked: map[int]bool{}}
	found, code := tgPackLook(ctx, at, messages)
	if code != "" {
		return nil, code
	}
	for _, m := range messages {
		s.asked[m] = true
	}
	s.found = found
	hbackSeen.Lock()
	defer hbackSeen.Unlock()
	if hbackSeen.at == nil {
		hbackSeen.at = map[tgPlace]hbackSight{}
	}
	hbackSeen.at[at] = s
	return found, ""
}

// hbackUnsee has Telegram asked again: something there was just changed.
func hbackUnsee() {
	hbackSeen.Lock()
	defer hbackSeen.Unlock()
	hbackSeen.at = nil
}

// hbackDone is what the files that count hold, the latest of each record.
func hbackDone(counts func(*hbackPack) bool) (map[string]hbackItem, bool) {
	hbackState.Lock()
	defer hbackState.Unlock()
	if !hbackLoadLocked() {
		return nil, false
	}
	out := map[string]hbackItem{}
	for _, p := range hbackState.packs {
		if p.Lost || !counts(p) {
			continue
		}
		for id, it := range p.Items {
			if had, ok := out[id]; !ok || it.after(had) {
				out[id] = it
			}
		}
	}
	return out, true
}

type hbackRec struct {
	id            string
	changed, date float64
	// A copy of files, or one that may be: said to have no parts.
	files bool
}

// hbackAll is every record of the archive.
func hbackAll() ([]hbackRec, bool) {
	harchState.Lock()
	defer harchState.Unlock()
	if !harchLoadLocked() {
		return nil, false
	}
	out := make([]hbackRec, 0, len(harchState.items))
	for id, m := range harchState.items {
		files := m.Kind == "copy" && ((m.Listed && len(m.Parts) == 0) || slices.ContainsFunc(m.Parts, harchPart.isFile))
		out = append(out, hbackRec{id, m.Changed, m.Date, files})
	}
	return out, true
}

// hbackRead is one record whole, its parts as they are kept now.
func hbackRead(id string) (harchItem, bool) {
	harchState.Lock()
	defer harchState.Unlock()
	var it harchItem
	if !harchLoadLocked() || harchState.items[id] == nil ||
		readJSONFile(filepath.Join(harchState.dir, harchItemsDir, id+".json"), &it) != nil {
		return it, false
	}
	m := harchState.items[id]
	it.Parts, it.Listed, it.At = append([]harchPart(nil), m.Parts...), m.Listed, m.At
	return it, true
}

// hbackEntry is what is read of out's entry, of either kind.
type hbackEntry struct {
	Text       string `json:"text"`
	Transcript string `json:"transcript"`
	Recorded   bool   `json:"recorded"`
	Memo       *struct {
		Microphone bool `json:"microphone"`
	} `json:"memo"`
	Kind    string `json:"kind"`
	Preview string `json:"preview"`
	Digest  string `json:"digest"`
	App     string `json:"app"`
	Shelf   string `json:"shelf"`
	// Of a copy of files, how many there were.
	Count int `json:"count"`
}

func (p harchPart) isFile() bool { return p.Kind == "file" || p.Kind == "folder" }

// hbackLeftOut says whether a copy named more files than it has parts: Out!
// sends none for one that is too large.
func hbackLeftOut(it harchItem) bool {
	var e hbackEntry
	json.Unmarshal(it.Entry, &e)
	n := 0
	for _, p := range it.Parts {
		if p.isFile() {
			n++
		}
	}
	return it.Listed && e.Kind == "files" && n < e.Count
}

// hbackSum is a sum of what a record is: not of when it was used last, nor of
// whether it is pinned. Of a file, with when it last changed: one changed in
// place to the same length is another.
func hbackSum(it harchItem) string {
	var e hbackEntry
	json.Unmarshal(it.Entry, &e)
	h := sha256.New()
	for _, s := range []string{it.Kind, e.Text, e.Transcript, e.Kind, e.Preview, e.Digest} {
		fmt.Fprintf(h, "%d:%s\n", len(s), s)
	}
	for _, p := range it.Parts {
		if p.Kind == "levels" {
			continue
		}
		fmt.Fprintf(h, "%s %d %t %s\n", p.Kind, p.Size, p.Have, p.Name)
		if p.isFile() && p.Stamp > 0 {
			fmt.Fprintf(h, "%.0f\n", p.Stamp)
		}
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

func hbackSumOf(id string) string {
	it, ok := hbackRead(id)
	if !ok {
		return ""
	}
	return hbackSum(it)
}

// hbackWhole says whether a record can go now, and whether something of it
// will be missing.
func hbackWhole(it harchItem) (ready, short bool) {
	waits := false
	short = hbackLeftOut(it)
	for _, p := range it.Parts {
		switch {
		case p.Kind == "levels":
		case p.Dropped || p.Size > hbackPartMost:
			short = true
		case !p.Have:
			waits = true
		}
	}
	if !it.Listed {
		var e hbackEntry
		json.Unmarshal(it.Entry, &e)
		// No Mac has said what it has: nothing, for a text with no recording.
		waits = waits || it.Kind != "voice" || e.Recorded
	}
	if waits && time.Since(time.Unix(it.At, 0)) < hbackPatience {
		return false, short
	}
	return true, short || waits
}

// ── each day ─────────────────────────────────────────────────────────────

func hbackZoneLocked() *time.Location {
	if hbackState.Zone != "" {
		if l, err := time.LoadLocation(hbackState.Zone); err == nil {
			return l
		}
	}
	return time.Local
}

// hbackDue is the day it is, once a round is due on it, by the owner's clock.
func hbackDue(now time.Time) (string, *time.Location, bool) {
	hbackState.Lock()
	defer hbackState.Unlock()
	if hostOff() || !primaryIsPrimary() || !hbackLoadLocked() || !hbackState.On {
		return "", nil, false
	}
	zone := hbackZoneLocked()
	now = now.In(zone)
	today := now.Format(time.DateOnly)
	// Turned on, it starts with the days before at once.
	return today, zone, hbackState.Ran < today && (now.Hour() >= hbackHour || hbackState.Ran == "")
}

// runHistoryBackup is the clock, for as long as the carrier lives.
func runHistoryBackup(ctx context.Context) {
	hbackTidy.Do(func() {
		if dir := hbackDir(); dir != "" {
			os.RemoveAll(filepath.Join(dir, hbackWorkDir))
		}
	})
	fails := 0
	var next time.Time
	for {
		if today, zone, due := hbackDue(time.Now()); due && !time.Now().Before(next) {
			code := hbackRound(ctx, today, zone)
			hbackState.Lock()
			hbackState.problem = code
			if !hbackState.On || code == "cancelled" || code == "busy" {
				hbackState.problem = ""
			}
			if code == "" && hbackState.On {
				hbackState.Ran = today
				if err := hbackSaveLocked(); err != nil {
					warnf("history backup: could not save the settings: %v", err)
				}
			}
			hbackState.Unlock()
			if code == "" {
				fails, next = 0, time.Time{}
			} else {
				next = time.Now().Add(hbackRetry[min(fails, len(hbackRetry)-1)])
				fails++
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-hbackState.kick:
			// Telegram turned on again, or something else chosen here.
			next = time.Time{}
		case <-time.After(time.Minute):
		}
	}
}

// hbackStart takes the one place there is for something that takes long.
func hbackStart(ctx context.Context, do, day string) (context.Context, func(), string) {
	hbackState.Lock()
	defer hbackState.Unlock()
	if !hbackLoadLocked() {
		return nil, nil, "failed"
	}
	if hbackState.job != nil {
		return nil, nil, "busy"
	}
	ctx, cancel := context.WithCancel(ctx)
	j := &hbackJob{Do: do, Day: day, cancel: cancel}
	hbackState.job = j
	return ctx, func() {
		cancel()
		hbackState.Lock()
		defer hbackState.Unlock()
		if hbackState.job == j {
			hbackState.job = nil
		}
	}, ""
}

// hbackStep says how far the one under way is.
func hbackStep(day string, n, of int, send string) {
	hbackState.Lock()
	defer hbackState.Unlock()
	if j := hbackState.job; j != nil {
		j.Day, j.N, j.Of, j.send, j.Progress = day, n, of, send, 0
	}
}

// hbackRound sends every day before today that has something to send, the
// oldest first.
func hbackRound(ctx context.Context, today string, zone *time.Location) string {
	if _, _, code := tgPackPlace(); code != "" {
		return code
	}
	ctx, end, code := hbackStart(ctx, "backup", "")
	if code != "" {
		return code
	}
	defer end()
	known, _ := tgPackAccounts()
	done, ok := hbackDone(func(p *hbackPack) bool { return p.Deleted || known[p.Account] })
	if !ok {
		return "failed"
	}
	all, ok := hbackAll()
	if !ok {
		return "failed"
	}
	days := map[string][]hbackRec{}
	for _, r := range all {
		day := hbackDayOf(r.date, zone)
		if day >= today || !hbackDayRE.MatchString(day) {
			continue
		}
		if had, ok := done[r.id]; ok && !had.Short && r.changed <= had.Changed {
			continue
		}
		days[day] = append(days[day], r)
	}
	order := make([]string, 0, len(days))
	for day := range days {
		order = append(order, day)
	}
	sort.Strings(order)
	for n, day := range order {
		recs := days[day]
		sort.Slice(recs, func(i, j int) bool {
			return recs[i].date < recs[j].date || (recs[i].date == recs[j].date && recs[i].id < recs[j].id)
		})
		hbackStep(day, n+1, len(order), "")
		if code := hbackSendDay(ctx, day, zone, recs, done); code != "" {
			return code
		}
	}
	return ""
}

func hbackDayOf(date float64, zone *time.Location) string {
	return time.Unix(int64(date), 0).In(zone).Format(time.DateOnly)
}

// hbackSendDay makes the day's files and sends them, one after another.
func hbackSendDay(ctx context.Context, day string, zone *time.Location, recs []hbackRec, done map[string]hbackItem) string {
	for len(recs) > 0 {
		if ctx.Err() != nil {
			return "cancelled"
		}
		place, shelf, code := tgPackPlace()
		if code != "" {
			return code
		}
		pack := &hbackPack{ID: hbackRandom(16), Day: day, tgPlace: place, Items: map[string]hbackItem{}, V: 1}
		w, code := hbackCreate(pack, zone)
		if code != "" {
			return code
		}
		for len(recs) > 0 && ctx.Err() == nil {
			it, ok := hbackRead(recs[0].id)
			if !ok || hbackDayOf(it.Date, zone) != day {
				// Removed meanwhile, or copied again: it is of that day now.
				recs = recs[1:]
				continue
			}
			ready, short := hbackWhole(it)
			sent, same := hbackSent(it, shelf)
			if sent != 0 {
				ready, short = true, !same
			}
			sum := hbackSum(it)
			if had, ok := done[it.ID]; !ready || (ok && had.Sum == sum) {
				recs = recs[1:]
				continue
			}
			if w.count > 0 && w.size+hbackSize(it, sent) > hbackSplit {
				break
			}
			missed, err := w.add(it, sent)
			if err != nil {
				w.drop()
				warnf("history backup: could not make a file: %v", err)
				return "failed"
			}
			pack.Items[it.ID] = hbackItem{Changed: it.Changed, Sum: sum, Short: short || missed, Message: sent}
			recs = recs[1:]
		}
		if ctx.Err() != nil || w.count == 0 {
			w.drop()
			if ctx.Err() != nil {
				return "cancelled"
			}
			return ""
		}
		if code := w.send(ctx); code != "" {
			return code
		}
	}
	return ""
}

// ── making a file ────────────────────────────────────────────────────────

// hbackFile is one file being made: the zip, and what its index will say.
type hbackFile struct {
	pack  *hbackPack
	zone  *time.Location
	f     *os.File
	seal  *sealWriter
	zip   *zip.Writer
	text  strings.Builder
	index []hbackKept
	names map[string]bool
	count int
	size  int64
}

// hbackKept is a record in a file's index: as the archive has it, each of its
// parts naming the file in the zip it is in, or the message that has it.
type hbackKept struct {
	ID      string          `json:"id"`
	Kind    string          `json:"kind"`
	Changed float64         `json:"changed"`
	Date    float64         `json:"date"`
	Pinned  bool            `json:"pinned,omitempty"`
	Entry   json.RawMessage `json:"entry"`
	Listed  bool            `json:"listed"`
	Parts   []hbackPart     `json:"parts,omitempty"`
}

type hbackPart struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	Size int64  `json:"size"`
	File string `json:"file,omitempty"`
	// The message of the chat this file is in that holds it (the Shelf's).
	Message int `json:"message,omitempty"`
	// A recording's samples with a WAV header before them.
	Wave bool `json:"wave,omitempty"`
	// Of a copy's formats: the pictures that are files of their own.
	Pictures []hbackPicture `json:"pictures,omitempty"`
}

type hbackPicture struct {
	N    int    `json:"n"`
	Type string `json:"type"`
	File string `json:"file"`
}

type hbackBook struct {
	Out     string      `json:"out"`
	Version int         `json:"version"`
	Day     string      `json:"day"`
	Records []hbackKept `json:"records"`
}

func (p *hbackPack) name() string {
	if p.N > 1 {
		return fmt.Sprintf("Out! History %s (%d).zip", p.Day, p.N)
	}
	return "Out! History " + p.Day + ".zip"
}

func hbackCreate(p *hbackPack, zone *time.Location) (*hbackFile, string) {
	hbackState.Lock()
	if !hbackLoadLocked() {
		hbackState.Unlock()
		return nil, "failed"
	}
	dir := filepath.Join(hbackState.dir, hbackWorkDir)
	p.Mode, p.N = hbackState.Mode, 1
	for _, had := range hbackState.packs {
		if had.Day == p.Day {
			p.N = max(p.N, had.N+1)
		}
	}
	secret := ""
	if p.Mode != "none" {
		k := hbackKeyLocked(p.Mode)
		if k == nil {
			// Never sent open because the key is missing.
			hbackState.Unlock()
			return nil, "no-key"
		}
		p.Key, secret = k.ID, k.Secret
	}
	hbackState.Unlock()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "failed"
	}
	f, err := os.OpenFile(filepath.Join(dir, p.ID), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, "failed"
	}
	w := &hbackFile{pack: p, zone: zone, f: f, names: map[string]bool{}}
	var to io.Writer = f
	if p.Mode != "none" {
		if w.seal, err = newSealWriter(f, "History "+p.Day+".zip", secret, time.Now().In(zone)); err != nil {
			w.drop()
			return nil, "failed"
		}
		to = w.seal
	}
	w.zip = zip.NewWriter(to)
	return w, ""
}

func (w *hbackFile) drop() {
	w.f.Close()
	os.Remove(w.f.Name())
}

// hbackSent is the message that has a record's one file already, sent from the
// Shelf. A file changed and copied again can keep the item it was, whose bytes
// are the old ones: it counts only while the Shelf's card says that it is the
// same file, and otherwise the file goes with the record. same is false where
// that cannot be told and there is no file here to go.
func hbackSent(it harchItem, shelf map[string]int) (message int, same bool) {
	var e hbackEntry
	json.Unmarshal(it.Entry, &e)
	if len(it.Parts) != 1 || it.Parts[0].Kind != "file" || e.Shelf == "" || hbackLeftOut(it) {
		return 0, false
	}
	id, p := strings.ToLower(e.Shelf), it.Parts[0]
	if message = shelf[id]; message == 0 {
		return 0, false
	}
	size, changed, ok := shelfFile(id)
	if same = ok && size == p.Size && p.Stamp > 0 && math.Abs(changed-p.Stamp) < 10; !same && p.Have {
		return 0, false
	}
	return message, same
}

// hbackSize is what a record adds to a file, at most.
func hbackSize(it harchItem, sent int) int64 {
	n := int64(len(it.Entry))
	if sent != 0 {
		return n
	}
	for _, p := range it.Parts {
		if p.Have && p.Size <= hbackPartMost {
			n += p.Size
		}
	}
	return n
}

// path gives a file in the zip a name no other there has.
func (w *hbackFile) path(folder string, at time.Time, name string) string {
	name = strings.Map(func(r rune) rune {
		if strings.ContainsRune(`<>:"/\|?*`, r) || r < ' ' {
			return '-'
		}
		return r
	}, hostName(name))
	ext := filepath.Ext(name)
	base := folder + "/" + at.Format("15.04.05") + " " + strings.TrimSuffix(name, ext)
	p := base + ext
	for n := 2; w.names[strings.ToLower(p)]; n++ {
		p = fmt.Sprintf("%s (%d)%s", base, n, ext)
	}
	w.names[strings.ToLower(p)] = true
	return p
}

// put writes one file into the zip: text squeezed, and what would hardly
// shrink as it is.
func (w *hbackFile) put(path string, at time.Time, squeeze bool, head []byte, from io.Reader) (int64, error) {
	h := &zip.FileHeader{Name: path, Method: zip.Store, Modified: at}
	if squeeze {
		h.Method = zip.Deflate
	}
	to, err := w.zip.CreateHeader(h)
	if err != nil {
		return 0, err
	}
	if _, err := to.Write(head); err != nil {
		return 0, err
	}
	n, err := io.Copy(to, from)
	w.size += n
	return n, err
}

// add puts a record in, and says whether a part of it could not be read. sent:
// the message that has its file (hbackSent).
func (w *hbackFile) add(it harchItem, sent int) (missed bool, err error) {
	var e hbackEntry
	json.Unmarshal(it.Entry, &e)
	at := time.Unix(int64(it.Date), 0).In(w.zone)
	kept := hbackKept{ID: it.ID, Kind: it.Kind, Changed: it.Changed, Date: it.Date, Pinned: it.Pinned, Entry: it.Entry, Listed: it.Listed}
	text := e.Text
	if it.Kind == "copy" {
		text = e.Preview
	}
	var beside []string
	for n, p := range it.Parts {
		k := hbackPart{Name: p.Name, Kind: p.Kind, Size: p.Size, Message: sent}
		why := ""
		switch {
		case sent != 0:
			why = "sent from the Shelf"
		case !p.Have:
			why = "not available"
		case w.size+p.Size > hbackPartMost:
			why, missed = "too large", true
		}
		if why != "" {
			if p.Kind != "levels" {
				beside = append(beside, p.Name+" ("+why+")")
			}
			kept.Parts = append(kept.Parts, k)
			continue
		}
		f, size, code := harchOpenPart(it.ID, n)
		if code != "" || size != p.Size {
			if code == "" {
				f.Close()
			}
			missed = missed || p.Kind != "levels"
			kept.Parts = append(kept.Parts, k)
			continue
		}
		var got int64
		switch p.Kind {
		case "formats":
			var whole string
			whole, err = w.formats(&k, it, at, f)
			if whole != "" {
				text = whole
			}
			for _, c := range k.Pictures {
				beside = append(beside, c.File)
			}
			got = p.Size
		case "audio":
			name, head := "Recording"+filepath.Ext(p.Name), []byte(nil)
			if e.Memo != nil {
				name = "Voice Memo" + filepath.Ext(p.Name)
			}
			if k.Wave = strings.EqualFold(filepath.Ext(p.Name), ".pcm"); k.Wave {
				name, head = strings.TrimSuffix(name, filepath.Ext(name))+".wav", waveHeader(p.Size)
			}
			k.File = w.path("Recordings", at, name)
			beside = append(beside, k.File)
			got, err = w.put(k.File, at, false, head, f)
		case "levels":
			k.File = w.path("Data", at, "levels")
			got, err = w.put(k.File, at, true, nil, f)
		default:
			name := p.Name
			if p.Kind == "folder" && !strings.EqualFold(filepath.Ext(name), ".zip") {
				name += ".zip"
			}
			k.File = w.path("Files", at, name)
			beside = append(beside, k.File)
			got, err = w.put(k.File, at, false, nil, f)
		}
		f.Close()
		if err == nil && got != p.Size {
			err = errors.New("a part is not as long as it was")
		}
		if err != nil {
			return missed, err
		}
		kept.Parts = append(kept.Parts, k)
	}
	w.index = append(w.index, kept)
	w.count++
	w.size += int64(len(it.Entry))
	w.note(at, it.Kind, e, text, beside)
	return missed, nil
}

// note is the record in the text a person reads.
func (w *hbackFile) note(at time.Time, kind string, e hbackEntry, text string, beside []string) {
	what := "Dictation"
	switch {
	case kind == "voice" && e.Memo != nil:
		what = "Voice memo"
	case kind != "voice":
		what = map[string]string{"text": "Text", "image": "Image", "files": "Files"}[e.Kind]
	}
	fmt.Fprintf(&w.text, "%s  %s", at.Format("15:04:05"), what)
	if e.App != "" {
		fmt.Fprintf(&w.text, "  %s", e.App)
	}
	w.text.WriteByte('\n')
	if text = strings.TrimSpace(text); text != "" {
		w.text.WriteString(text + "\n")
	}
	for _, b := range beside {
		w.text.WriteString("→ " + b + "\n")
	}
	w.text.WriteByte('\n')
}

// The types a copied picture comes in, the one shown first.
var hbackPictures = []struct{ kind, ext string }{
	{"public.png", ".png"}, {"public.jpeg", ".jpg"}, {"public.heic", ".heic"}, {"com.compuserve.gif", ".gif"}, {"public.tiff", ".tiff"},
}

// formats puts a copy's formats in: its pictures as files of their own, the
// rest beside them. It answers its text, whole where the entry has only the
// beginning.
func (w *hbackFile) formats(k *hbackPart, it harchItem, at time.Time, f io.Reader) (string, error) {
	b, err := io.ReadAll(f)
	if err != nil || int64(len(b)) != k.Size {
		return "", errors.Join(err, errors.New("a copy could not be read"))
	}
	things := clipFormats(b)
	text := ""
	for n, values := range things {
		if t := values["public.utf8-plain-text"]; len(t) > 0 && utf8.Valid(t) {
			if text != "" {
				text += "\n"
			}
			text += string(t)
		}
		for _, c := range hbackPictures {
			data, ok := values[c.kind]
			if !ok || len(data) == 0 {
				continue
			}
			p := hbackPicture{N: n, Type: c.kind, File: w.path("Images", at, "Image"+c.ext)}
			if _, err := w.put(p.File, at, false, nil, bytes.NewReader(data)); err != nil {
				return "", err
			}
			k.Pictures = append(k.Pictures, p)
			delete(values, c.kind)
		}
	}
	if len(k.Pictures) > 0 {
		b = clipFormatsWrite(things)
	}
	k.File = "Data/" + it.ID + ".plist"
	_, err = w.put(k.File, at, true, nil, bytes.NewReader(b))
	return text, err
}

// waveHeader is what makes a dictation's samples, 24 kHz 16-bit mono, a file
// any player opens.
func waveHeader(size int64) []byte {
	le := binary.LittleEndian
	n := uint32(min(size, 1<<32-1-36))
	b := le.AppendUint32([]byte("RIFF"), 36+n)
	b = append(b, "WAVEfmt "...)
	b = le.AppendUint32(b, 16)
	b = le.AppendUint16(b, 1)
	b = le.AppendUint16(b, 1)
	b = le.AppendUint32(b, 24000)
	b = le.AppendUint32(b, 48000)
	b = le.AppendUint16(b, 2)
	b = le.AppendUint16(b, 16)
	return le.AppendUint32(append(b, "data"...), n)
}

const waveHead = 44

// send finishes the file, sends it, and keeps what is known of it.
func (w *hbackFile) send(ctx context.Context) string {
	defer w.drop()
	p := w.pack
	book, err := json.Marshal(hbackBook{Out: "history-backup", Version: 1, Day: p.Day, Records: w.index})
	now := time.Now().In(w.zone)
	if err == nil {
		_, err = w.put("History.txt", now, true, []byte("\ufeff"), strings.NewReader(w.text.String()))
	}
	if err == nil {
		_, err = w.put(hbackIndex, now, true, nil, bytes.NewReader(book))
	}
	if err == nil {
		err = w.zip.Close()
	}
	if err == nil && w.seal != nil {
		err = w.seal.Close()
	}
	if err == nil {
		p.Size, err = w.f.Seek(0, io.SeekEnd)
	}
	if err == nil {
		err = w.f.Close()
	}
	if err != nil {
		warnf("history backup: could not make a file: %v", err)
		return "failed"
	}
	hbackStepSend(p.ID)
	req := p.request("file")
	req["path"], req["name"] = w.f.Name(), p.name()
	m, code := tgPackAsk(ctx, p.Account, p.ID, req, tgPackWait(p.Size))
	if code != "" {
		return code
	}
	mid, _ := m["message_id"].(float64)
	if mid <= 0 {
		// Sent, and nowhere to be found again: it does not count.
		return "failed"
	}
	p.Message, p.At = int(mid), time.Now().Unix()
	hbackState.Lock()
	defer hbackState.Unlock()
	if !hbackLoadLocked() {
		return "failed"
	}
	if err := hbackKeepLocked(p); err != nil {
		warnf("history backup: could not note a file sent: %v", err)
		return "failed"
	}
	return ""
}

func hbackStepSend(id string) {
	hbackState.Lock()
	defer hbackState.Unlock()
	if j := hbackState.job; j != nil {
		j.send = id
	}
}
