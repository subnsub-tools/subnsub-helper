package main

// history_backup_test.go — History saved to Telegram a day at a time: the
// encrypted file, a copy's formats, a day sent, put back and deleted, what
// counts as backed up, and all of it taken to another machine.

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Written by Python's plistlib: an array of one dictionary.
const hbackPlist = "62706c6973743030a101d2020304055b7075626c69632e68746d6c5f10167075626c69632e757466382d706c61696e2d746578744f10243c623e48656c6c6f3c2f623e3c623e48656c6c6f3c2f623e3c623e48656c6c6f3c2f623e4d48656c6c6f2c20e4b896e7958c080a0f1b345b0000000000000101000000000000000600000000000000000000000000000069"

func hbackForget() {
	hbackState.Lock()
	hbackState.loaded = false
	hbackState.job, hbackState.said, hbackState.problem = nil, nil, ""
	hbackState.Unlock()
	hbackUnsee()
}

func TestSealOpensWithItsPasswordAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.zip")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	at := time.Date(2026, 12, 27, 3, 4, 6, 0, time.UTC)
	w, err := newSealWriter(f, "History 2026-12-27.zip", "correct horse", at)
	if err != nil {
		t.Fatal(err)
	}
	// Longer than the buffer, in pieces that end inside a block.
	want := bytes.Repeat([]byte("0123456789abcdefg"), 9000)
	for rest := want; len(rest) > 0; {
		n := min(len(rest), 70001)
		if _, err := w.Write(rest[:n]); err != nil {
			t.Fatal(err)
		}
		rest = rest[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// As any program that reads zips sees it.
	z, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	e := z.File[0]
	if len(z.File) != 1 || e.Name != "History 2026-12-27.zip" || e.Method != 99 || e.Flags&1 == 0 || e.CRC32 != 0 ||
		e.UncompressedSize64 != uint64(len(want)) || e.CompressedSize64 != uint64(len(want)+sealSaltLen+sealCheck+sealAuth) {
		t.Fatalf("the directory: %+v", e.FileHeader)
	}
	if raw, _ := os.ReadFile(path); bytes.Contains(raw, want[:64]) {
		t.Fatal("it can be read without the password")
	}
	r, err := openSeal(f, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(io.NewSectionReader(r, 0, r.size))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("read back %d of %d: %v", len(got), len(want), err)
	}
	part := make([]byte, 40)
	if n, err := r.ReadAt(part, 33); n != 40 || err != nil || !bytes.Equal(part, want[33:73]) {
		t.Fatalf("from the middle: %d %v %q", n, err, part)
	}
	if n, err := r.ReadAt(part, r.size-7); n != 7 || err != io.EOF {
		t.Fatalf("at the end: %d %v", n, err)
	}
	if _, err := openSeal(f, "correct horsf"); err != errSealPassword {
		t.Fatalf("another password: %v", err)
	}
	if _, err := f.WriteAt([]byte{want[0] ^ 1}, 30+22+11+sealSaltLen+sealCheck+5); err != nil {
		t.Fatal(err)
	}
	if _, err := openSeal(f, "correct horse"); err == nil {
		t.Fatal("a file that was changed is opened")
	}
}

func TestClipFormatsAreReadAndWritten(t *testing.T) {
	raw, err := hex.DecodeString(hbackPlist)
	if err != nil {
		t.Fatal(err)
	}
	got := clipFormats(raw)
	if len(got) != 1 || string(got[0]["public.utf8-plain-text"]) != "Hello, 世界" || string(got[0]["public.html"]) != strings.Repeat("<b>Hello</b>", 3) {
		t.Fatalf("read: %v", got)
	}
	want := []map[string][]byte{
		{"public.png": bytes.Repeat([]byte{7}, 300), "public.html": []byte("x"), "类型": {}},
		{},
		{"public.file-url": []byte("file:///tmp/a")},
	}
	got = clipFormats(clipFormatsWrite(want))
	if len(got) != len(want) {
		t.Fatalf("written and read: %v", got)
	}
	for n, values := range want {
		if len(got[n]) != len(values) {
			t.Fatalf("thing %d: %v", n, got[n])
		}
		for kind, data := range values {
			if have, ok := got[n][kind]; !ok || !bytes.Equal(have, data) {
				t.Fatalf("thing %d, %s: %v", n, kind, have)
			}
		}
	}
	// Whatever it is given, it reads nothing outside it.
	for n := range raw {
		clipFormats(raw[:n])
		bad := bytes.Clone(raw)
		bad[n] ^= 0xff
		clipFormats(bad)
	}
}

type hbackTold struct {
	On   bool
	Mode string
	Rev  string
	Days []hbackDay
	Said *hbackSaid
	Job  *hbackJob
}

func hbackNow(t *testing.T) hbackTold {
	t.Helper()
	a, out := harchDo(t, http.MethodGet, hbackPath, url.Values{}, nil)
	var s hbackTold
	if a.code != "" || json.Unmarshal(out, &s) != nil {
		t.Fatalf("how it stands: %q %s", a.code, out)
	}
	return s
}

func hbackPost(t *testing.T, do string, body any) string {
	t.Helper()
	b, _ := json.Marshal(body)
	a, _ := harchDo(t, http.MethodPost, hbackPath, url.Values{"do": {do}}, b)
	return a.code
}

func hbackListed(t *testing.T) map[string]bool {
	t.Helper()
	a, out := harchDo(t, http.MethodGet, hbackPath, url.Values{"what": {"records"}}, nil)
	var v struct {
		IDs []string `json:"ids"`
	}
	if a.code != "" || json.Unmarshal(out, &v) != nil {
		t.Fatalf("what is backed up: %q %s", a.code, out)
	}
	ids := map[string]bool{}
	for _, id := range v.IDs {
		ids[id] = true
	}
	return ids
}

func hbackEnds(t *testing.T, after int) hbackSaid {
	t.Helper()
	for range 200 {
		if s := hbackNow(t); s.Said != nil && s.Said.N > after && s.Job == nil {
			return *s.Said
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("it does not end")
	return hbackSaid{}
}

func TestHistoryBackupDay(t *testing.T) {
	keep := t.TempDir()
	t.Setenv("TG_FAKE_KEEP", keep)
	tgTestPrimary(t)
	harchForget()
	shelfForget()
	hbackForget()
	zone := time.FixedZone("Test", 8*3600)
	yesterday := float64(time.Now().In(zone).AddDate(0, 0, -1).Unix())
	day := time.Unix(int64(yesterday), 0).In(zone).Format(time.DateOnly)
	today := time.Now().In(zone).Format(time.DateOnly)

	put := func(id, kind string, date float64, entry map[string]any, parts []harchPart, bodies ...[]byte) {
		t.Helper()
		m := map[string]any{"kind": kind, "changed": date, "date": date, "entry": entry}
		if parts != nil {
			m["parts"] = parts
		}
		b, _ := json.Marshal(m)
		if _, code := harchPutRecord(t, id, b); code != "" {
			t.Fatal(code)
		}
		for n, body := range bodies {
			if code := harchPutBytes(t, id, n, body); code != "" {
				t.Fatal(code)
			}
		}
	}
	pcm := bytes.Repeat([]byte{1, 0, 2, 0}, 6000)
	formats := clipFormatsWrite([]map[string][]byte{{"public.png": []byte("not really a picture"), "public.html": []byte("<img>")}})
	put(harchA, "voice", yesterday, map[string]any{"id": harchA, "text": "What was said", "recorded": true},
		[]harchPart{{Name: harchA + ".pcm", Size: int64(len(pcm)), Kind: "audio"}}, pcm)
	put(harchB, "copy", yesterday+1, map[string]any{"id": harchB, "kind": "image", "digest": "d", "shelf": strings.ToUpper(shelfA)},
		[]harchPart{{Name: "formats", Size: int64(len(formats)), Kind: "formats"}}, formats)
	// Its file is still on its way; and one of today.
	put(harchC, "copy", yesterday+2, map[string]any{"id": harchC, "kind": "files", "preview": "a.pdf"}, []harchPart{{Name: "a.pdf", Size: 5, Kind: "file"}})
	put(harchD, "voice", float64(time.Now().Unix()), map[string]any{"id": harchD, "text": "Now"}, nil)

	if s := hbackNow(t); s.On || s.Mode != "out" || s.Rev != "" || len(s.Days) != 0 {
		t.Fatalf("before it is on: %+v", s)
	}
	if code := hbackPost(t, "set", map[string]any{"on": true, "mode": "password"}); code != "bad-password" {
		t.Fatalf("a password mode without one: %q", code)
	}
	if code := hbackPost(t, "set", map[string]any{"on": true, "mode": "password", "password": "short"}); code != "bad-password" {
		t.Fatalf("a short password: %q", code)
	}
	if s := hbackNow(t); s.On || s.Mode != "out" {
		t.Fatalf("a refused choice is kept: %+v", s)
	}
	if code := hbackPost(t, "set", map[string]any{"on": true, "zone": "Asia/Shanghai"}); code != "" {
		t.Fatal(code)
	}
	if _, _, due := hbackDue(time.Now()); !due {
		t.Fatal("turned on, it does not begin")
	}
	if code := hbackRound(context.Background(), today, zone); code != "" {
		t.Fatal(code)
	}
	s := hbackNow(t)
	if len(s.Days) != 1 || s.Days[0].Day != day || s.Days[0].Files != 1 || s.Days[0].Records != 2 || s.Days[0].Mode != "out" || !s.Days[0].Open || !s.Days[0].Here {
		t.Fatalf("the days: %+v", s.Days)
	}
	if ids := hbackListed(t); len(ids) != 2 || !ids[harchA] || !ids[harchB] {
		t.Fatalf("backed up: %v", ids)
	}
	sent, _ := os.ReadDir(keep)
	if len(sent) != 1 {
		t.Fatalf("files sent: %v", sent)
	}
	if raw, _ := os.ReadFile(filepath.Join(keep, sent[0].Name())); bytes.Contains(raw, []byte(harchA)) || !bytes.Contains(raw, []byte("History "+day+".zip")) {
		t.Fatal("the file is not encrypted")
	}
	// Nothing new: nothing sent. What came late goes in another file.
	if code := hbackRound(context.Background(), today, zone); code != "" {
		t.Fatal(code)
	}
	if code := harchPutBytes(t, harchC, 0, []byte("%PDF-")); code != "" {
		t.Fatal(code)
	}
	if code := hbackRound(context.Background(), today, zone); code != "" {
		t.Fatal(code)
	}
	if s := hbackNow(t); len(s.Days) != 1 || s.Days[0].Files != 2 || s.Days[0].Records != 3 {
		t.Fatalf("after what came late: %+v", s.Days)
	}

	// Pinned, a record is as backed up as it was; its text changed, it is not.
	put(harchA, "voice", yesterday, map[string]any{"id": harchA, "text": "What was said", "recorded": true, "updated": 5}, nil)
	if ids := hbackListed(t); !ids[harchA] {
		t.Fatalf("backed up: %v", ids)
	}

	// Put back: what History no longer has, as new records with all they had.
	if code := harchRemove([]string{harchA, harchB}); code != "" {
		t.Fatal(code)
	}
	if code := hbackPost(t, "restore", map[string]any{"day": day}); code != "" {
		t.Fatal(code)
	}
	if said := hbackEnds(t, 0); said.Code != "" || said.Count != 2 || said.Do != "restore" || said.Day != day {
		t.Fatalf("put back: %+v", said)
	}
	all, _ := hbackAll()
	if len(all) != 4 {
		t.Fatalf("History has %d records", len(all))
	}
	seen := 0
	for _, r := range all {
		if r.id == harchC || r.id == harchD {
			continue
		}
		seen++
		it, _ := hbackRead(r.id)
		var e map[string]any
		json.Unmarshal(it.Entry, &e)
		if !harchIDRE.MatchString(r.id) || e["id"] != strings.ToUpper(r.id) || e["shelf"] != nil || e["restored"] == nil || it.Changed < float64(time.Now().Unix()-60) {
			t.Fatalf("a record put back: %s %v", r.id, e)
		}
		f, size, code := harchOpenPart(r.id, 0)
		if code != "" {
			t.Fatal(code)
		}
		b, _ := io.ReadAll(f)
		f.Close()
		if it.Kind == "voice" && (size != int64(len(pcm)) || !bytes.Equal(b, pcm)) {
			t.Fatalf("the recording: %d bytes", size)
		}
		if it.Kind == "copy" {
			back := clipFormats(b)
			if len(back) != 1 || string(back[0]["public.png"]) != "not really a picture" || string(back[0]["public.html"]) != "<img>" {
				t.Fatalf("the picture: %v", back)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("%d records put back", seen)
	}
	// They are in that file already, and putting back again adds none.
	if ids := hbackListed(t); len(ids) != 3 {
		t.Fatalf("backed up after putting back: %v", ids)
	}
	if code := hbackPost(t, "restore", map[string]any{"day": day}); code != "" {
		t.Fatal(code)
	}
	if said := hbackEnds(t, 1); said.Code != "" || said.Count != 0 {
		t.Fatalf("put back twice: %+v", said)
	}

	// Another machine takes what is known; the same twice changes nothing.
	a, whole := harchDo(t, http.MethodGet, hbackPath, url.Values{"what": {"copy"}}, nil)
	if a.code != "" {
		t.Fatal(a.code)
	}
	hbackWipe()
	if s := hbackNow(t); s.Rev != "" || len(s.Days) != 0 || s.On {
		t.Fatalf("after it was removed: %+v", s)
	}
	for range 2 {
		if a, _ := harchDo(t, http.MethodPost, hbackPath, url.Values{"do": {"take"}}, whole); a.code != "" {
			t.Fatal(a.code)
		}
	}
	if s := hbackNow(t); !s.On || s.Rev == "" || len(s.Days) != 1 || s.Days[0].Files != 2 || !s.Days[0].Open {
		t.Fatalf("taken from another machine: %+v", s)
	}

	// Deleted from Telegram: History stays, and it is not sent again.
	if code := hbackPost(t, "delete", map[string]any{"day": day}); code != "" {
		t.Fatal(code)
	}
	if said := hbackEnds(t, 2); said.Code != "" || said.Do != "delete" {
		t.Fatalf("deleted: %+v", said)
	}
	if sent, _ := os.ReadDir(keep); len(sent) != 0 {
		t.Fatalf("left in Telegram: %v", sent)
	}
	if code := hbackRound(context.Background(), today, zone); code != "" {
		t.Fatal(code)
	}
	if s := hbackNow(t); len(s.Days) != 0 {
		t.Fatalf("after the deletion: %+v", s.Days)
	}
	if ids := hbackListed(t); len(ids) != 0 {
		t.Fatalf("backed up after the deletion: %v", ids)
	}
}

// Backed up is what Telegram has now, not what was sent once; and a record
// comes back as it was last sent.
func TestHistoryBackupGoesByWhatIsThere(t *testing.T) {
	keep := t.TempDir()
	t.Setenv("TG_FAKE_KEEP", keep)
	tgTestPrimary(t)
	harchForget()
	shelfForget()
	hbackForget()
	zone := time.FixedZone("Test", 8*3600)
	yesterday := float64(time.Now().In(zone).AddDate(0, 0, -1).Unix())
	day, today := hbackDayOf(yesterday, zone), time.Now().In(zone).Format(time.DateOnly)
	put := func(id, text string, changed float64) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"kind": "voice", "changed": changed, "date": yesterday, "entry": map[string]any{"id": id, "text": text}})
		if _, code := harchPutRecord(t, id, b); code != "" {
			t.Fatal(code)
		}
	}
	round := func() {
		t.Helper()
		if code := hbackRound(context.Background(), today, zone); code != "" {
			t.Fatal(code)
		}
	}
	unsure := func() string {
		t.Helper()
		a, out := harchDo(t, http.MethodGet, hbackPath, url.Values{"what": {"records"}}, nil)
		var v struct{ Unsure string }
		if a.code != "" || json.Unmarshal(out, &v) != nil {
			t.Fatalf("%q %s", a.code, out)
		}
		return v.Unsure
	}
	put(harchA, "First", yesterday)
	put(harchB, "Beside it", yesterday)
	if code := hbackPost(t, "set", map[string]any{"on": true, "mode": "out", "zone": "Asia/Shanghai"}); code != "" {
		t.Fatal(code)
	}
	round()
	put(harchA, "Second", yesterday+5)
	if ids := hbackListed(t); len(ids) != 1 || !ids[harchB] {
		t.Fatalf("a changed record is backed up as it was: %v", ids)
	}
	round()
	if ids := hbackListed(t); len(ids) != 2 || unsure() != "" {
		t.Fatalf("backed up: %v", ids)
	}

	// While Telegram cannot be asked, that is said, and nothing is claimed.
	hbackUnsee()
	tgRun.Lock()
	tgRun.stopping = true
	tgRun.Unlock()
	if ids := hbackListed(t); len(ids) != 0 || unsure() == "" {
		t.Fatalf("nobody was asked: %v", ids)
	}
	tgRun.Lock()
	tgRun.stopping = false
	tgRun.Unlock()

	// The later of the two is put back, and once.
	if code := harchRemove([]string{harchA, harchB}); code != "" {
		t.Fatal(code)
	}
	if code := hbackPost(t, "restore", map[string]any{"day": day}); code != "" {
		t.Fatal(code)
	}
	if said := hbackEnds(t, 0); said.Code != "" || said.Count != 2 {
		t.Fatalf("put back: %+v", said)
	}
	all, _ := hbackAll()
	texts := map[string]bool{}
	for _, r := range all {
		it, _ := hbackRead(r.id)
		var e struct{ Text string }
		json.Unmarshal(it.Entry, &e)
		texts[e.Text] = true
	}
	if len(all) != 2 || !texts["Second"] || !texts["Beside it"] {
		t.Fatalf("put back: %v", texts)
	}

	// Deleted in Telegram itself: not backed up, and sent again.
	files, _ := os.ReadDir(keep)
	for _, f := range files {
		os.Remove(filepath.Join(keep, f.Name()))
	}
	hbackUnsee()
	if ids := hbackListed(t); len(ids) != 0 || unsure() != "" {
		t.Fatalf("their files are gone: %v", ids)
	}
	round()
	if ids := hbackListed(t); len(ids) != 2 {
		t.Fatalf("sent again: %v", ids)
	}

	// A file somebody else's number points at is not deleted.
	other := filepath.Join(keep, "7")
	if err := os.WriteFile(other, []byte("not one of these"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range hbackOf(day) {
		hbackMark(p.ID, func(p *hbackPack) { p.Message = 7 })
	}
	if code := hbackPost(t, "delete", map[string]any{"day": day}); code != "" {
		t.Fatal(code)
	}
	if said := hbackEnds(t, 1); said.Code != "" {
		t.Fatalf("deleted: %+v", said)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("another file was deleted")
	}
	if s := hbackNow(t); len(s.Days) != 0 {
		t.Fatalf("after the deletion: %+v", s.Days)
	}
}

// Of a record in several files, the one that has all of it is put back, and
// of those the last.
func TestHistoryBackupPick(t *testing.T) {
	packs := []hbackPack{
		{ID: "1", Items: map[string]hbackItem{harchA: {Changed: 1}, harchB: {Changed: 1}, harchC: {Changed: 3, Short: true}}},
		{ID: "2", Items: map[string]hbackItem{harchA: {Changed: 2}, harchB: {Changed: 2, Short: true}, harchC: {Changed: 3}}},
		{ID: "3", Items: map[string]hbackItem{harchA: {Changed: 2}}},
	}
	if from := hbackPick(packs); from[harchA] != "3" || from[harchB] != "1" || from[harchC] != "2" {
		t.Fatalf("from: %v", from)
	}
}

// Files left out of a copy, and one changed in place.
func TestHistoryBackupTellsFilesApart(t *testing.T) {
	entry := json.RawMessage(`{"kind":"files","count":2,"digest":"d"}`)
	it := harchItem{Kind: "copy", Listed: true, Entry: entry, Parts: []harchPart{{Name: "a", Size: 5, Kind: "file", Have: true, Stamp: 1000}}}
	if !hbackLeftOut(it) {
		t.Fatal("one of two files is not all of them")
	}
	was := hbackSum(it)
	it.Parts[0].Stamp = 2000
	if hbackSum(it) == was {
		t.Fatal("a file changed to the same length is the same")
	}
	it.Parts = append(it.Parts, harchPart{Name: "b", Kind: "folder", Size: 7})
	if hbackLeftOut(it) {
		t.Fatal("both are there")
	}
}

func TestHistoryBackupDue(t *testing.T) {
	tgTestPrimary(t)
	hbackForget()
	if code := hbackPost(t, "set", map[string]any{"on": true, "zone": "Asia/Shanghai"}); code != "" {
		t.Fatal(code)
	}
	hbackState.Lock()
	hbackState.Ran = "2026-12-27"
	hbackState.Unlock()
	for _, c := range []struct {
		at  string
		due bool
	}{
		{"2026-12-27T15:00:00Z", false}, // 23:00 of the day it ran on.
		{"2026-12-27T18:59:00Z", false}, // 02:59.
		{"2026-12-27T19:00:00Z", true},  // 03:00.
		{"2026-12-30T08:00:00Z", true},  // It slept for days.
	} {
		at, _ := time.Parse(time.RFC3339, c.at)
		if _, _, due := hbackDue(at); due != c.due {
			t.Fatalf("%s: %t", c.at, due)
		}
	}
	// Another Mac's password, or its journey, does not move the hour.
	if code := hbackPost(t, "set", map[string]any{"mode": "none", "zone": "America/New_York"}); code != "" {
		t.Fatal(code)
	}
	if hbackState.Zone != "Asia/Shanghai" {
		t.Fatalf("the zone is now %q", hbackState.Zone)
	}
	if code := hbackPost(t, "set", map[string]any{"zone": "Nowhere/Here"}); code != "bad-args" {
		t.Fatalf("a zone that is none: %q", code)
	}
	if code := hbackPost(t, "set", map[string]any{"on": false}); code != "" {
		t.Fatal(code)
	}
	if _, _, due := hbackDue(time.Now().AddDate(0, 0, 5)); due {
		t.Fatal("due while it is off")
	}
}

func TestHistoryRemovedOnAPage(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	harchForget()
	shelfForget()
	hbackForget()
	t.Setenv("MON_CONSOLE", "1")
	f.primaryOn(t)
	later := float64(time.Now().Add(time.Hour).Unix())
	for id, item := range map[string]string{harchA: shelfA, harchB: shelfB} {
		if code := shelfPutCard(t, item, later, "a"); code != "" {
			t.Fatal(code)
		}
		b, _ := json.Marshal(map[string]any{"kind": "copy", "changed": 1, "date": 1, "entry": map[string]any{"shelf": strings.ToUpper(item)}})
		if _, code := harchPutRecord(t, id, b); code != "" {
			t.Fatal(code)
		}
	}
	if code := shelfLock([]shelfLockAsk{{ID: shelfB, On: true}}); code != "" {
		t.Fatal(code)
	}
	before := shelfNews.history
	res := f.command(t, "files", "history-remove", `{"ids":["`+harchA+`","`+harchB+`"]}`)
	if res.Code != 0 || !strings.Contains(res.Out, `"removed":2`) || !strings.Contains(res.Out, `"kept":1`) {
		t.Fatalf("history-remove: %+v", res)
	}
	if l := harchListNow(t); len(l.Items) != 0 || len(l.Gone) != 2 {
		t.Fatalf("History: %+v", l)
	}
	if l := shelfListNow(t); len(l.Items) != 1 || l.Items[0][0] != shelfB {
		t.Fatalf("the Shelf: %+v", l)
	}
	if shelfNews.history == before {
		t.Fatal("no Mac is told")
	}
	if res = f.command(t, "files", "history-remove", `{"ids":["../x"]}`); res.Error != "bad-args" {
		t.Fatalf("a bad id: %+v", res)
	}
}
