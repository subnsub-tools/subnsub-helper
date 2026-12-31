package main

// history_archive_test.go — the primary's copy of out's History: the store,
// its room, its removals and clears, the door, out's side of put.sock on the
// primary and on a member, the move to the next primary, and the Clipboard
// tab's read of a part.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"subnsubmonitor/transport"
	"tailscale.com/types/key"
)

const (
	harchA = "22222222-aaaa-4bbb-8ccc-00000000000a"
	harchB = "22222222-aaaa-4bbb-8ccc-00000000000b"
	harchC = "22222222-aaaa-4bbb-8ccc-00000000000c"
	harchD = "22222222-aaaa-4bbb-8ccc-00000000000d"
	harchE = "22222222-aaaa-4bbb-8ccc-00000000000e"
)

func harchRecord(kind string, changed, date float64, pinned bool, text string, parts []harchPart) []byte {
	m := map[string]any{"kind": kind, "changed": changed, "date": date, "pinned": pinned,
		"entry": map[string]any{"text": text, "changed": changed}}
	if parts != nil {
		m["parts"] = parts
	}
	b, _ := json.Marshal(m)
	return b
}

func harchDo(t *testing.T, method, path string, q url.Values, body []byte) (harchAnswer, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	a := harchServeAsk(method, path, q, rd, int64(len(body)), "macA", nil)
	if a.code != "" {
		return a, nil
	}
	defer a.body.Close()
	out, err := io.ReadAll(a.body)
	if err != nil || int64(len(out)) != a.size {
		t.Fatalf("%s %s: read %d of %d: %v", method, path, len(out), a.size, err)
	}
	return a, out
}

func harchPutRecord(t *testing.T, id string, rec []byte) ([]int, string) {
	t.Helper()
	a, out := harchDo(t, http.MethodPost, harchEntryPath, url.Values{"id": {id}}, rec)
	if a.code != "" {
		return nil, a.code
	}
	var w struct {
		Want []int `json:"want"`
	}
	if err := json.Unmarshal(out, &w); err != nil || w.Want == nil {
		t.Fatalf("entry-put answer %q: %v", out, err)
	}
	return w.Want, ""
}

func harchPutBytes(t *testing.T, id string, n int, b []byte) string {
	t.Helper()
	q := url.Values{"id": {id}, "n": {strconv.Itoa(n)}, "size": {strconv.Itoa(len(b))}}
	a, _ := harchDo(t, http.MethodPost, harchPartPath, q, b)
	return a.code
}

type harchListed struct {
	Items   [][]any      `json:"items"`
	Gone    []string     `json:"gone"`
	Cleared harchCleared `json:"cleared"`
	Used    int64        `json:"used"`
	Max     int64        `json:"max"`
}

func harchListNow(t *testing.T) harchListed {
	t.Helper()
	a, out := harchDo(t, http.MethodGet, harchListPath, url.Values{}, nil)
	if a.code != "" {
		t.Fatalf("list: %q", a.code)
	}
	var l harchListed
	if err := json.Unmarshal(out, &l); err != nil {
		t.Fatalf("list %q: %v", out, err)
	}
	return l
}

func harchRow(l harchListed, id string) []any {
	for _, r := range l.Items {
		if r[0] == id {
			return r
		}
	}
	return nil
}

func harchForget() {
	harchState.Lock()
	harchState.loaded = false
	harchState.Unlock()
}

func TestHistoryArchiveSharesLinkedFile(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	f.primaryOn(t)
	data := bytes.Repeat([]byte("z"), (64<<10)+3)
	size := int64(len(data))
	archive := func(id string, stamp float64, b []byte) string {
		t.Helper()
		parts := []harchPart{{Name: "report", Size: size, Kind: "file", Stamp: stamp}}
		if _, code := harchPutRecord(t, id, harchRecord("copy", stamp, 1, false, "report", parts)); code != "" {
			t.Fatal(code)
		}
		if code := harchPutBytes(t, id, 0, b); code != "" {
			t.Fatal(code)
		}
		return harchPartFile(harchDir(), id, 0)
	}
	link := func() string {
		t.Helper()
		it, code := hostAccept(hostIDA, "report", size, "mac", bytes.NewReader(data), nil)
		if code != "" {
			t.Fatal(code)
		}
		return filepath.Join(hostDir(), it.Token)
	}
	same := func(x, y string) bool {
		t.Helper()
		a, err := os.Stat(x)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.Stat(y)
		if err != nil {
			t.Fatal(err)
		}
		return os.SameFile(a, b)
	}
	// A link made after History kept the file. The same name, size and
	// first block are not enough, even after restarting with both on disk.
	other := bytes.Clone(data)
	other[len(other)-1] = 'x'
	wrong := archive(harchA, 1, other)
	part := archive(harchB, 1, data)
	path := link()
	// Android's shell user, unlike root on the very same disk, cannot
	// create hard links. Check both copies survive independently there.
	probe := filepath.Join(hostDir(), "link-probe")
	err := os.Link(part, probe)
	canShare := err == nil
	if canShare {
		if err := os.Remove(probe); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Logf("checking separate copies: %v", err)
	}
	harchForget()
	hostShareRound(t.Context(), nil)
	if same(path, wrong) || same(path, part) != canShare || harchListNow(t).Used != 2*size {
		t.Fatalf("wrong file identity or archive usage after restart (hard links: %v)", canShare)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
		t.Fatal("the link no longer serves the uploaded file")
	}
	if !hostDrop(hostIDA) {
		t.Fatal("drop")
	}
	harchForget()
	if a, got := harchDo(t, http.MethodGet, harchPartPath, url.Values{"id": {harchB}, "n": {"0"}}, nil); a.code != "" || !bytes.Equal(got, data) {
		t.Fatal("dropping the link lost History's file")
	}
	// A clear chose it as it was before: as it is now, it stays.
	if kept, code := harchRemoveAsOf([]string{harchB}, map[string]float64{harchB: -1}); code != "" || len(kept) != 1 || kept[0] != harchB {
		t.Fatalf("a clear from before the last change: %v %q", kept, code)
	}
	if code := harchRemove([]string{harchB}); code != "" {
		t.Fatal(code)
	}
	// The link arrives first. Changing or clearing History must never
	// change the bytes at the URL, even with the very same part name.
	path = link()
	part = archive(harchC, 1, data)
	hostShareRound(t.Context(), map[int64]bool{size: true})
	if same(path, part) != canShare {
		t.Fatalf("wrong file identity when History arrives last (hard links: %v)", canShare)
	}
	archive(harchC, 2, other)
	hostShareRound(t.Context(), nil)
	if same(path, part) {
		t.Fatal("file changed in place still shared")
	}
	archive(harchC, 3, data)
	hostShareRound(t.Context(), nil)
	if same(path, part) != canShare || harchClear("copies", 4) != "" {
		t.Fatal("restoring and clearing the matching part")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) || len(hostParts(t)) != 0 {
		t.Fatal("clearing History lost the linked file or left temporary files")
	}
}

// The store: only a primary keeps anything; a record's parts are asked for
// until they are kept; an older version of a record does not replace a newer
// one; a record changed elsewhere keeps its parts; what is removed or cleared
// stays so, also after the helper starts again.
func TestHistoryArchiveStore(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	audio := bytes.Repeat([]byte("pcm!"), 1000)
	rec := harchRecord("voice", 100, 100, false, "first", []harchPart{{Name: "a.pcm", Size: int64(len(audio)), Kind: "audio"}})
	if _, code := harchPutRecord(t, harchA, rec); code != "not-primary" {
		t.Fatalf("before primary-on: %q", code)
	}
	f.primaryOn(t)
	want, code := harchPutRecord(t, harchA, rec)
	if code != "" || len(want) != 1 || want[0] != 0 {
		t.Fatalf("put: %v %q", want, code)
	}
	if code := harchPutBytes(t, harchA, 0, audio[:10]); code != "bad-args" {
		t.Fatalf("a part of another size: %q", code)
	}
	if code := harchPutBytes(t, harchA, 1, audio); code != "bad-args" {
		t.Fatalf("a part it does not have: %q", code)
	}
	if code := harchPutBytes(t, harchA, 0, audio); code != "" {
		t.Fatalf("part: %q", code)
	}
	fi, err := os.Stat(harchPartFile(harchDir(), harchA, 0))
	if err != nil || !permIs(fi, 0o600) || fi.Size() != int64(len(audio)) {
		t.Fatalf("the kept part: %v %v", fi, err)
	}
	if di, err := os.Stat(harchDir()); err != nil || !permIs(di, 0o700) {
		t.Fatalf("the folder: %v %v", di, err)
	}
	if want, _ := harchPutRecord(t, harchA, rec); len(want) != 0 {
		t.Fatalf("kept, and still wanted: %v", want)
	}
	// An older version, from a Mac that was away: the newer stays.
	if _, code := harchPutRecord(t, harchA, harchRecord("voice", 50, 100, false, "older", nil)); code != "" {
		t.Fatalf("older: %q", code)
	}
	a, out := harchDo(t, http.MethodGet, harchEntryPath, url.Values{"id": {harchA}}, nil)
	var got harchItem
	if a.code != "" || json.Unmarshal(out, &got) != nil || !strings.Contains(string(got.Entry), "first") || got.Changed != 100 || len(got.Parts) != 1 || !got.Parts[0].Have {
		t.Fatalf("entry after an older put: %q %s", a.code, out)
	}
	// Changed on another Mac, without its parts: they stay.
	if want, code := harchPutRecord(t, harchA, harchRecord("voice", 200, 100, false, "edited", nil)); code != "" || len(want) != 0 {
		t.Fatalf("edited: %v %q", want, code)
	}
	a, out = harchDo(t, http.MethodGet, harchEntryPath, url.Values{"id": {harchA}}, nil)
	if json.Unmarshal(out, &got) != nil || !strings.Contains(string(got.Entry), "edited") || !got.Parts[0].Have {
		t.Fatalf("entry after an edit: %s", out)
	}
	a, out = harchDo(t, http.MethodGet, harchPartPath, url.Values{"id": {harchA}, "n": {"0"}}, nil)
	if a.code != "" || !bytes.Equal(out, audio) {
		t.Fatalf("part read back: %q, %d bytes", a.code, len(out))
	}
	// A copy, pinned, and one that is not.
	harchPutRecord(t, harchB, harchRecord("copy", 150, 150, true, "pinned", []harchPart{{Name: "formats", Size: 3, Kind: "formats"}}))
	harchPutBytes(t, harchB, 0, []byte("fmt"))
	harchPutRecord(t, harchC, harchRecord("copy", 160, 160, false, "plain", []harchPart{}))
	l := harchListNow(t)
	if len(l.Items) != 3 || l.Used != int64(len(audio))+3 || l.Max != 20<<30 {
		t.Fatalf("list: %+v", l)
	}
	if r := harchRow(l, harchA); r[2] != "v" || r[3] != float64(1) || r[4] != float64(1) || r[5] != float64(0) {
		t.Fatalf("A listed as %v", r)
	}
	if r := harchRow(l, harchB); r[2] != "c" || r[5] != float64(1) {
		t.Fatalf("B listed as %v", r)
	}
	// Removed: for good, whoever puts it again.
	body, _ := json.Marshal(map[string]any{"ids": []string{strings.ToUpper(harchA)}})
	if a, _ := harchDo(t, http.MethodPost, harchRemovePth, url.Values{}, body); a.code != "" {
		t.Fatalf("remove: %q", a.code)
	}
	if _, err := os.Stat(harchPartFile(harchDir(), harchA, 0)); !os.IsNotExist(err) {
		t.Fatalf("the removed record's recording: %v", err)
	}
	if _, code := harchPutRecord(t, harchA, harchRecord("voice", 900, 100, false, "back", nil)); code != "gone" {
		t.Fatalf("a removed record put again: %q", code)
	}
	if a, _ := harchDo(t, http.MethodGet, harchEntryPath, url.Values{"id": {harchA}}, nil); a.code != "gone" {
		t.Fatalf("a removed record read: %q", a.code)
	}
	// Copies cleared up to 170: the pinned one stays, as in out; an old
	// copy put afterwards is refused, a newer one kept.
	if a, _ := harchDo(t, http.MethodPost, harchClearPath, url.Values{"what": {"copies"}, "at": {"170"}}, nil); a.code != "" {
		t.Fatalf("clear: %q", a.code)
	}
	if a, _ := harchDo(t, http.MethodPost, harchClearPath, url.Values{"what": {"all"}, "at": {"170"}}, nil); a.code != "bad-args" {
		t.Fatalf("clear of something else: %q", a.code)
	}
	if _, code := harchPutRecord(t, harchD, harchRecord("copy", 165, 165, false, "old", []harchPart{})); code != "gone" {
		t.Fatalf("a copy from before the clear: %q", code)
	}
	if _, code := harchPutRecord(t, harchE, harchRecord("copy", 175, 175, false, "new", []harchPart{})); code != "" {
		t.Fatalf("a copy after the clear: %q", code)
	}
	l = harchListNow(t)
	ids := []string{}
	for _, r := range l.Items {
		ids = append(ids, r[0].(string))
	}
	sort.Strings(ids)
	if strings.Join(ids, ",") != harchB+","+harchE || len(l.Gone) != 1 || l.Gone[0] != harchA || l.Cleared.Copies != 170 {
		t.Fatalf("after remove and clear: %v %+v", ids, l)
	}
	// The helper again: all of it read back from disk.
	harchForget()
	l2 := harchListNow(t)
	if len(l2.Items) != 2 || l2.Used != 3 || len(l2.Gone) != 1 || l2.Cleared.Copies != 170 {
		t.Fatalf("read back: %+v", l2)
	}
	if _, code := harchPutRecord(t, harchA, harchRecord("voice", 999, 100, false, "back", nil)); code != "gone" {
		t.Fatalf("a removed record after a restart: %q", code)
	}
	// Bad records.
	for _, raw := range []string{`{}`, `{"kind":"x","changed":1,"date":1,"entry":{}}`, `{"kind":"voice","changed":1,"date":1}`,
		`{"kind":"voice","changed":1,"date":1,"entry":{},"parts":[{"name":"x","size":-1,"kind":"audio"}]}`,
		`{"kind":"voice","changed":1,"date":1,"entry":{},"parts":[{"name":"x","size":1,"kind":"exe"}]}`} {
		if _, code := harchPutRecord(t, harchD, []byte(raw)); code != "bad-args" {
			t.Fatalf("%s: %q", raw, code)
		}
	}
	if _, code := harchPutRecord(t, "nope", rec); code != "bad-args" {
		t.Fatalf("a bad id: %q", code)
	}
	t.Setenv("MON_HOST", "off")
	if a, _ := harchDo(t, http.MethodGet, harchListPath, url.Values{}, nil); a.code != "off" {
		t.Fatalf("with hosting off: %q", a.code)
	}
}

// Room: past the most, the recordings and files of records older than the
// one coming go, oldest first; their records stay, and what went is not
// asked for again; pinned records and a copy's formats never go; what fits
// no other way is let go at once and not asked for.
func TestHistoryArchiveRoom(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	f.primaryOn(t)
	was := harchMaxDefault
	harchMaxDefault = 100
	t.Cleanup(func() { harchMaxDefault = was })
	record := func(id string, date float64, pinned bool, kind string, size int) []int {
		t.Helper()
		k := "voice"
		if kind != "audio" {
			k = "copy"
		}
		want, code := harchPutRecord(t, id, harchRecord(k, date, date, pinned, id, []harchPart{{Name: "p", Size: int64(size), Kind: kind}}))
		if code != "" {
			t.Fatalf("record %s: %q", id, code)
		}
		return want
	}
	put := func(id string, date float64, pinned bool, kind string, size int) {
		t.Helper()
		if want := record(id, date, pinned, kind, size); len(want) != 1 {
			t.Fatalf("%s not wanted: %v", id, want)
		}
		if code := harchPutBytes(t, id, 0, bytes.Repeat([]byte{'x'}, size)); code != "" {
			t.Fatalf("part %s: %q", id, code)
		}
	}
	put(harchA, 1, false, "audio", 40)
	put(harchB, 2, false, "file", 30)
	put(harchC, 0, true, "audio", 10)
	put(harchD, 3, false, "formats", 15)
	// 95 kept; 40 more of a newer record: A goes (the oldest not pinned),
	// and nothing else.
	put(harchE, 4, false, "audio", 40)
	l := harchListNow(t)
	if l.Used != 95 {
		t.Fatalf("used %d", l.Used)
	}
	if r := harchRow(l, harchA); r == nil || r[4] != float64(0) || r[7] != float64(1) || r[8] != float64(1) {
		t.Fatalf("A: %v", r)
	}
	for _, id := range []string{harchB, harchC, harchD, harchE} {
		if r := harchRow(l, id); r[4] != float64(1) {
			t.Fatalf("%s let go: %v", id, r)
		}
	}
	if _, err := os.Stat(harchPartFile(harchDir(), harchA, 0)); !os.IsNotExist(err) {
		t.Fatalf("A's recording: %v", err)
	}
	// A's Mac puts it again: what went is not asked for.
	if want := record(harchA, 1, false, "audio", 40); len(want) != 0 {
		t.Fatalf("A's recording asked for again: %v", want)
	}
	if code := harchPutBytes(t, harchA, 0, bytes.Repeat([]byte{'x'}, 40)); code != "full" {
		t.Fatalf("A sent anyway: %q", code)
	}
	// A record older than all that could go: not asked for, nothing let go.
	const old = "22222222-aaaa-4bbb-8ccc-0000000000f0"
	if want := record(old, 0.5, false, "audio", 40); len(want) != 0 {
		t.Fatalf("an old record's recording asked for: %v", want)
	}
	if r := harchRow(harchListNow(t), old); r[7] != float64(1) {
		t.Fatalf("the old record: %v", r)
	}
	// Formats larger than all that may go for them: the same.
	const big = "22222222-aaaa-4bbb-8ccc-0000000000ff"
	if want := record(big, 9, false, "formats", 90); len(want) != 0 {
		t.Fatalf("too big asked for: %v", want)
	}
	l = harchListNow(t)
	if l.Used != 95 || harchRow(l, harchB)[4] != float64(1) || harchRow(l, harchE)[4] != float64(1) {
		t.Fatalf("let go for nothing: %+v", l)
	}
	// A newer record that fits once B goes.
	const newer = "22222222-aaaa-4bbb-8ccc-0000000000f1"
	put(newer, 10, false, "file", 30)
	l = harchListNow(t)
	if harchRow(l, harchB)[4] != float64(0) || harchRow(l, harchC)[4] != float64(1) || harchRow(l, harchD)[4] != float64(1) || l.Used != 95 {
		t.Fatalf("after the newer record: %+v", l)
	}
}

// harchAsk is out on put.sock: the line, the bytes when it says send, and
// the answers, with the bytes that follow the last one.
func harchAsk(t *testing.T, ask map[string]any, body []byte) ([]map[string]any, []byte) {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() { servePutLocal(server); close(done) }()
	defer func() {
		client.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the helper kept the socket")
		}
	}()
	client.SetDeadline(time.Now().Add(10 * time.Second))
	line, _ := json.Marshal(ask)
	if _, err := client.Write(append(line, '\n')); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(client)
	var answers []map[string]any
	for {
		raw, err := r.ReadBytes('\n')
		if err != nil {
			return answers, nil
		}
		var v map[string]any
		if json.Unmarshal(raw, &v) != nil {
			t.Fatalf("answer: %q", raw)
		}
		answers = append(answers, v)
		if v["send"] == true {
			client.Write(body)
			continue
		}
		if size, ok := v["size"].(float64); ok {
			b := make([]byte, int(size))
			if _, err := io.ReadFull(r, b); err != nil {
				t.Fatalf("the answer's %v bytes: %v", size, err)
			}
			return answers, b
		}
		return answers, nil
	}
}

// out on the primary: the archive here, nothing dialed.
func TestHistoryArchiveSocketPrimary(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	f.primaryOn(t)
	was := hostRoadFor
	hostRoadFor = func(addr string) (hostRoad, error) {
		t.Error("the primary dialed for its own archive")
		return nil, io.EOF
	}
	t.Cleanup(func() { hostRoadFor = was })
	audio := bytes.Repeat([]byte{1, 2, 3}, 100000)
	rec := harchRecord("voice", 10, 10, false, "hello", []harchPart{{Name: "a.pcm", Size: int64(len(audio)), Kind: "audio"}})
	got, out := harchAsk(t, map[string]any{"op": "history-archive", "do": "entry-put", "id": harchA, "size": len(rec)}, rec)
	if len(got) != 2 || got[0]["send"] != true || got[1]["ok"] != true || string(out) != `{"want":[0]}` {
		t.Fatalf("entry-put: %v %q", got, out)
	}
	got, out = harchAsk(t, map[string]any{"op": "history-archive", "do": "part-put", "id": harchA, "n": 0, "size": len(audio)}, audio)
	if len(got) != 2 || string(out) != `{"ok":true}` {
		t.Fatalf("part-put: %v %q", got, out)
	}
	got, out = harchAsk(t, map[string]any{"op": "history-archive", "do": "part", "id": harchA, "n": 0}, nil)
	if len(got) != 1 || !bytes.Equal(out, audio) {
		t.Fatalf("part: %v, %d bytes", got, len(out))
	}
	_, out = harchAsk(t, map[string]any{"op": "history-archive", "do": "list"}, nil)
	if !strings.Contains(string(out), harchA) {
		t.Fatalf("list: %s", out)
	}
	got, _ = harchAsk(t, map[string]any{"op": "history-archive", "do": "part", "id": harchB, "n": 0}, nil)
	if len(got) != 1 || got[0]["error"] != "missing" {
		t.Fatalf("a part not kept: %v", got)
	}
	ids, _ := json.Marshal(map[string]any{"ids": []string{harchA}})
	if got, _ = harchAsk(t, map[string]any{"op": "history-archive", "do": "remove", "size": len(ids)}, ids); got[len(got)-1]["ok"] != true {
		t.Fatalf("remove: %v", got)
	}
	if got, _ = harchAsk(t, map[string]any{"op": "history-archive", "do": "clear", "what": "voice", "at": 12.5}, nil); got[0]["ok"] != true {
		t.Fatalf("clear: %v", got)
	}
	harchState.Lock()
	cleared := harchState.cleared.Voice
	harchState.Unlock()
	if cleared != 12.5 {
		t.Fatalf("cleared up to %v", cleared)
	}
	for _, ask := range []map[string]any{
		{"op": "history-archive", "do": "what"},
		{"op": "history-archive", "do": "part", "id": "nope"},
		{"op": "history-archive", "do": "part-put", "id": harchA, "n": 0},
	} {
		if got, _ := harchAsk(t, ask, nil); got[0]["error"] != "bad-args" {
			t.Fatalf("%v: %v", ask, got)
		}
	}
	// out went away mid-part: nothing is kept of it.
	harchPutRecord(t, harchC, harchRecord("voice", 20, 20, false, "c", []harchPart{{Name: "c", Size: 1000, Kind: "audio"}}))
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() { servePutLocal(server); close(done) }()
	line, _ := json.Marshal(map[string]any{"op": "history-archive", "do": "part-put", "id": harchC, "n": 0, "size": 1000})
	client.Write(append(line, '\n'))
	bufio.NewReader(client).ReadBytes('\n')
	client.Write([]byte("only a part"))
	client.Close()
	<-done
	parts, _ := os.ReadDir(filepath.Join(harchDir(), harchPartsDir))
	if len(parts) != 0 {
		t.Fatalf("a cut transfer left %v", parts)
	}
	if r := harchRow(harchListNow(t), harchC); r[4] != float64(0) {
		t.Fatalf("a cut part counted: %v", r)
	}
	harchState.Lock()
	arriving := harchState.arriving
	harchState.Unlock()
	if arriving != 0 {
		t.Fatalf("still counted as arriving: %d", arriving)
	}
}

// out on a member: each ask carried to the primary and its answer back,
// refusals by their code.
func TestHistoryArchiveSocketMember(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	type seen struct {
		method, path string
		q            url.Values
		body         []byte
	}
	var asked []seen
	road := &fakeHostRoad{items: map[string][]byte{}, names: map[string]string{}}
	road.hist = func(method, path string, q url.Values, body []byte) (int, []byte) {
		asked = append(asked, seen{method, path, q, body})
		switch path {
		case harchListPath:
			return 200, []byte(`{"items":[],"gone":["x"]}`)
		case harchPartPath:
			if method == http.MethodGet {
				return 200, []byte("the recording")
			}
			rec := httptest.NewRecorder()
			f.h.refuse(rec, http.StatusInsufficientStorage, "full")
			return rec.Code, rec.Body.Bytes()
		}
		return 200, []byte(`{"want":[]}`)
	}
	wasRoad := hostRoadFor
	var dialed []string
	hostRoadFor = func(addr string) (hostRoad, error) { dialed = append(dialed, addr); return road, nil }
	t.Cleanup(func() { hostRoadFor = wasRoad })
	if got, _ := harchAsk(t, map[string]any{"op": "history-archive", "do": "list"}, nil); got[0]["error"] != "no-primary" {
		t.Fatalf("with no primary known: %v", got)
	}
	addr := testPutAddr(t)
	cmd, _ := json.Marshal(map[string]string{"a": addr})
	if res := f.command(t, "host-key", "", string(cmd)); res.Code != 0 {
		t.Fatalf("host-key: %+v", res)
	}
	got, out := harchAsk(t, map[string]any{"op": "history-archive", "do": "list"}, nil)
	if len(got) != 1 || string(out) != `{"items":[],"gone":["x"]}` || len(dialed) != 1 || dialed[0] != addr {
		t.Fatalf("list: %v %q %v", got, out, dialed)
	}
	rec := harchRecord("copy", 1, 1, false, "x", []harchPart{})
	if got, out = harchAsk(t, map[string]any{"op": "history-archive", "do": "entry-put", "id": strings.ToUpper(harchA), "size": len(rec)}, rec); string(out) != `{"want":[]}` {
		t.Fatalf("entry-put: %v %q", got, out)
	}
	last := asked[len(asked)-1]
	if last.method != http.MethodPost || last.q.Get("id") != harchA || !bytes.Equal(last.body, rec) {
		t.Fatalf("carried as %+v", last)
	}
	if _, out = harchAsk(t, map[string]any{"op": "history-archive", "do": "part", "id": harchA, "n": 2}, nil); string(out) != "the recording" {
		t.Fatalf("part: %q", out)
	}
	if asked[len(asked)-1].q.Get("n") != "2" {
		t.Fatalf("asked for part %v", asked[len(asked)-1].q)
	}
	if got, _ = harchAsk(t, map[string]any{"op": "history-archive", "do": "part-put", "id": harchA, "n": 0, "size": 4}, []byte("four")); got[len(got)-1]["error"] != "full" {
		t.Fatalf("a full primary: %v", got)
	}
	if got, _ = harchAsk(t, map[string]any{"op": "history-archive", "do": "clear", "what": "copies", "at": 3.25}, nil); got[0]["ok"] != true || asked[len(asked)-1].q.Get("at") != "3.25" {
		t.Fatalf("clear: %v %v", got, asked[len(asked)-1].q)
	}
	road.down = true
	if got, _ = harchAsk(t, map[string]any{"op": "history-archive", "do": "list"}, nil); got[0]["error"] != "unreachable" {
		t.Fatalf("a primary that does not answer: %v", got)
	}
}

// The door: a member's host key reaches the archive on the primary.
func TestHistoryArchiveDoor(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	f.primaryOn(t)
	selfAddr, addrA := testPutAddr(t), testPutAddr(t)
	setDirectAddress(selfAddr)
	t.Cleanup(func() { setDirectAddress("") })
	f.command(t, "primary-roster", "", rosterJSON(t,
		rosterMember(agentID(), "This Mac", selfAddr),
		rosterMember("memberAA", "Member A", addrA),
	))
	keyA := key.NewNode().Public()
	fa := &fakeMemberConn{agent: "memberAA", caps: []string{transport.CapPut, transport.CapHost}, hostKey: keyA.String()}
	withFakeMembers(t, map[string]*fakeMemberConn{"memberAA": fa})
	primaryRound(context.Background())
	if _, ok := hostMemberForNode(keyA); !ok {
		t.Fatal("A's key was not admitted")
	}
	// Through the tunnel's own door, as the member's key: writes are POST.
	rec := harchRecord("voice", 5, 5, false, "door", []harchPart{{Name: "a", Size: 3, Kind: "audio"}})
	w := hostDoor(f, keyA, http.MethodPost, harchEntryPath+"?id="+harchA, rec)
	if w.Code != 200 || w.Body.String() != `{"want":[0]}` {
		t.Fatalf("entry: %d %s", w.Code, w.Body.String())
	}
	if w = hostDoor(f, keyA, http.MethodPost, harchPartPath+"?id="+harchA+"&n=0&size=3", []byte("abc")); w.Code != 200 {
		t.Fatalf("part: %d %s", w.Code, w.Body.String())
	}
	w = hostDoor(f, keyA, http.MethodGet, harchPartPath+"?id="+harchA+"&n=0", nil)
	if w.Code != 200 || w.Body.String() != "abc" || w.Header().Get("Content-Length") != "3" {
		t.Fatalf("read: %d %q %v", w.Code, w.Body.String(), w.Header())
	}
	harchState.Lock()
	from := harchState.items[harchA].From
	harchState.Unlock()
	if from != "memberAA" {
		t.Fatalf("from %q", from)
	}
	b, _ := json.Marshal(map[string]any{"ids": []string{harchB}})
	if w = hostDoor(f, keyA, http.MethodPost, harchRemovePth, b); w.Code != 200 {
		t.Fatalf("remove: %d %s", w.Code, w.Body.String())
	}
	if w = hostDoor(f, keyA, http.MethodPost, harchClearPath+"?what=copies&at=10", nil); w.Code != 200 {
		t.Fatalf("clear: %d %s", w.Code, w.Body.String())
	}
	if w = hostDoor(f, keyA, http.MethodPut, harchEntryPath+"?id="+harchA, rec); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT: %d", w.Code)
	}
	if w = hostDoor(f, keyA, http.MethodGet, harchPrefix+"nothing", nil); w.Code != http.StatusForbidden {
		t.Fatalf("another path: %d", w.Code)
	}
	// A key that is no member's does not get in.
	if w = hostDoor(f, key.NewNode().Public(), http.MethodGet, harchListPath, nil); w.Code == 200 {
		t.Fatalf("a stranger's key: %d", w.Code)
	}
}

// What a Mac sends that could lose bytes does not: an empty list from a Mac
// that cannot read the files, a part changed in place is taken again, an
// empty file is kept at once, a part that set out under an older list is not
// kept under the new one, and records a removal or a clear covers are not
// read back after a restart that came between the two.
func TestHistoryArchiveKeepsBytes(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	f.primaryOn(t)
	one := []harchPart{{Name: "r.txt", Size: 3, Kind: "file", Stamp: 100}, {Name: "empty", Size: 0, Kind: "file", Stamp: 100}}
	if want, code := harchPutRecord(t, harchA, harchRecord("copy", 5, 5, false, "files", one)); code != "" || len(want) != 1 || want[0] != 0 {
		t.Fatalf("first: %v %q", want, code)
	}
	if code := harchPutBytes(t, harchA, 0, []byte("abc")); code != "" {
		t.Fatalf("bytes: %q", code)
	}
	if row := harchRow(harchListNow(t), harchA); row == nil || row[4].(float64) != 2 {
		t.Fatalf("an empty file kept at once: %v", row)
	}
	// Pinned on a Mac that cannot read the files now: they stay.
	if want, code := harchPutRecord(t, harchA, harchRecord("copy", 6, 5, true, "files", []harchPart{})); code != "" || len(want) != 0 {
		t.Fatalf("an empty list: %v %q", want, code)
	}
	if a, out := harchDo(t, http.MethodGet, harchPartPath, url.Values{"id": {harchA}, "n": {"0"}}, nil); a.code != "" || string(out) != "abc" {
		t.Fatalf("the bytes after an empty list: %q %q", a.code, out)
	}
	// Changed in place, the same length: asked for again.
	two := []harchPart{{Name: "r.txt", Size: 3, Kind: "file", Stamp: 200}, {Name: "empty", Size: 0, Kind: "file", Stamp: 100}}
	if want, code := harchPutRecord(t, harchA, harchRecord("copy", 7, 5, true, "files", two)); code != "" || len(want) != 1 || want[0] != 0 {
		t.Fatalf("changed in place: %v %q", want, code)
	}
	// Bytes on their way when the list changes are not kept.
	pr, pw := io.Pipe()
	done := make(chan string)
	go func() { done <- harchPutPart(harchA, 0, 3, pr, nil) }()
	pw.Write([]byte("o"))
	three := []harchPart{{Name: "r.txt", Size: 3, Kind: "file", Stamp: 300}}
	if _, code := harchPutRecord(t, harchA, harchRecord("copy", 8, 5, true, "files", three)); code != "" {
		t.Fatalf("a third list: %q", code)
	}
	pw.Write([]byte("ld"))
	pw.Close()
	if code := <-done; code != "missing" {
		t.Fatalf("bytes from an older list: %q", code)
	}
	if row := harchRow(harchListNow(t), harchA); row == nil || row[4].(float64) != 0 {
		t.Fatalf("after the older bytes: %v", row)
	}
	// A record removed or cleared whose files were left (the helper stopped
	// between the two) is not read back.
	if _, code := harchPutRecord(t, harchB, harchRecord("voice", 3, 3, false, "b", nil)); code != "" {
		t.Fatal(code)
	}
	if _, code := harchPutRecord(t, harchC, harchRecord("copy", 3, 3, false, "c", nil)); code != "" {
		t.Fatal(code)
	}
	harchState.Lock()
	dir := harchState.dir
	harchState.Unlock()
	keepB, _ := os.ReadFile(filepath.Join(dir, harchItemsDir, harchB+".json"))
	keepC, _ := os.ReadFile(filepath.Join(dir, harchItemsDir, harchC+".json"))
	if code := harchRemove([]string{harchB}); code != "" {
		t.Fatal(code)
	}
	if code := harchClear("copies", 4); code != "" {
		t.Fatal(code)
	}
	os.WriteFile(filepath.Join(dir, harchItemsDir, harchB+".json"), keepB, 0o600)
	os.WriteFile(filepath.Join(dir, harchItemsDir, harchC+".json"), keepC, 0o600)
	harchForget()
	l := harchListNow(t)
	if harchRow(l, harchB) != nil || harchRow(l, harchC) != nil {
		t.Fatalf("read back after a removal: %v", l.Items)
	}
	if _, err := os.Stat(filepath.Join(dir, harchItemsDir, harchB+".json")); !os.IsNotExist(err) {
		t.Fatalf("the left record was not deleted: %v", err)
	}
}

// The move: the old primary's archive goes to the new one, removals and
// clears first, each record with the parts it wants, and nothing stays.
func TestHistoryArchiveMove(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	f.primaryOn(t)
	harchPutRecord(t, harchA, harchRecord("voice", 10, 10, false, "a", []harchPart{{Name: "a.pcm", Size: 5, Kind: "audio"}, {Name: "a.levels", Size: 2, Kind: "levels"}}))
	harchPutBytes(t, harchA, 0, []byte("audio"))
	harchPutBytes(t, harchA, 1, []byte("lv"))
	harchPutRecord(t, harchB, harchRecord("copy", 20, 20, true, "b", []harchPart{}))
	harchPutRecord(t, harchC, harchRecord("copy", 30, 30, false, "c", []harchPart{}))
	body, _ := json.Marshal(map[string]any{"ids": []string{harchD}})
	harchDo(t, http.MethodPost, harchRemovePth, url.Values{}, body)
	harchDo(t, http.MethodPost, harchClearPath, url.Values{"what": {"voice"}, "at": {"5"}}, nil)
	if res := f.command(t, "primary-off", "", `{"keep":true}`); res.Code != 0 {
		t.Fatalf("primary-off keep: %+v", res)
	}
	if !harchHolding() {
		t.Fatal("the archive went with the role")
	}
	var order []string
	parts := map[string]string{}
	road := &fakeHostRoad{items: map[string][]byte{}, names: map[string]string{}}
	road.hist = func(method, path string, q url.Values, b []byte) (int, []byte) {
		order = append(order, path+" "+q.Get("id")+" "+q.Get("what"))
		switch path {
		case harchEntryPath:
			if q.Get("moved") != "1" {
				t.Errorf("a record moved without saying so: %v", q)
			}
			if q.Get("id") == harchC {
				// Removed on the new primary already.
				rec := httptest.NewRecorder()
				f.h.refuse(rec, http.StatusGone, "gone")
				return rec.Code, rec.Body.Bytes()
			}
			if q.Get("id") == harchA {
				return 200, []byte(`{"want":[1]}`)
			}
			return 200, []byte(`{"want":[]}`)
		case harchPartPath:
			parts[q.Get("id")+"/"+q.Get("n")] = string(b)
		}
		return 200, []byte(`{"ok":true}`)
	}
	was := hostRoadFor
	hostRoadFor = func(addr string) (hostRoad, error) { return road, nil }
	t.Cleanup(func() { hostRoadFor = was })
	if !harchMoveRound(context.Background()) || len(order) != 0 {
		t.Fatalf("moved with no primary known: %v", order)
	}
	if res := f.command(t, "host-key", "", `{"a":"`+testPutAddr(t)+`"}`); res.Code != 0 {
		t.Fatalf("host-key: %+v", res)
	}
	road.down = true
	if !harchMoveRound(context.Background()) || !harchHolding() {
		t.Fatal("given up with the primary away")
	}
	road.down = false
	order = nil
	if harchMoveRound(context.Background()) {
		t.Fatalf("something left: %v", order)
	}
	if len(order) < 5 || !strings.HasPrefix(order[0], harchRemovePth) || order[1] != harchClearPath+"  voice" {
		t.Fatalf("order: %v", order)
	}
	if len(parts) != 1 || parts[harchA+"/1"] != "lv" {
		t.Fatalf("parts moved: %v", parts)
	}
	if harchHolding() {
		t.Fatal("still holding")
	}
	if _, err := os.Stat(harchDir()); !os.IsNotExist(err) {
		t.Fatalf("the archive's folder: %v", err)
	}
}

// The role ending with no machine after it takes the archive away.
func TestHistoryArchiveWipedWithTheRole(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	f.primaryOn(t)
	harchPutRecord(t, harchA, harchRecord("copy", 1, 1, false, "a", []harchPart{}))
	if res := f.command(t, "primary-off", "", `{}`); res.Code != 0 {
		t.Fatalf("primary-off: %+v", res)
	}
	if _, err := os.Stat(harchDir()); !os.IsNotExist(err) {
		t.Fatalf("the archive's folder: %v", err)
	}
	if harchHolding() {
		t.Fatal("holding")
	}
}

// The Clipboard tab: a record's parts, and a token to read one with, on the
// primary alone.
func TestHistoryArchiveFilesCommand(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	t.Setenv("MON_CONSOLE", "1")
	f.primaryOn(t)
	harchPutRecord(t, harchA, harchRecord("copy", 1, 1, false, "a", []harchPart{{Name: "formats", Size: 2, Kind: "formats"}, {Name: "Report.pdf", Size: 6, Kind: "file"}}))
	harchPutBytes(t, harchA, 1, []byte("%PDF-1"))
	res := f.command(t, "files", "history-parts", `{"id":"`+harchA+`"}`)
	if res.Code != 0 || !strings.Contains(res.Out, `"name":"Report.pdf"`) || !strings.Contains(res.Out, `"have":false`) {
		t.Fatalf("history-parts: %+v", res)
	}
	res = f.command(t, "files", "history-open", `{"id":"`+harchA+`","part":1}`)
	var opened filesOpenBody
	if res.Code != 0 || json.Unmarshal([]byte(res.Out), &opened) != nil || opened.T == "" || opened.N != "Report.pdf" || opened.S != 6 || opened.Path != "" {
		t.Fatalf("history-open: %+v", res)
	}
	if res = f.command(t, "files", "history-open", `{"id":"`+harchA+`","part":0}`); res.Error != "missing" {
		t.Fatalf("a part not kept: %+v", res)
	}
	if res = f.command(t, "files", "history-open", `{"id":"../x","part":0}`); res.Error != "bad-args" {
		t.Fatalf("a bad id: %+v", res)
	}
}

// A Mac whose clock is ahead (the date set forward) clears: nothing made
// after the clear is covered, here or by its saying so again.
func TestHistoryArchiveClearFromAClockAhead(t *testing.T) {
	at, ok, memo := harchClearTime(4600, 4600, 1000, nil)
	if !ok || at != 1000 || len(memo) != 1 {
		t.Fatalf("a clear made now on a Mac an hour ahead: %v %v %v", at, ok, memo)
	}
	if _, ok, memo = harchClearTime(4600, 4700, 1100, memo); ok || len(memo) != 1 {
		t.Fatalf("said again: %v %v", ok, memo)
	}
	if _, ok, _ = harchClearTime(4600, 0, 5000, memo); ok {
		t.Fatal("said again with no clock, once its time has come")
	}
	if at, ok, _ = harchClearTime(4600, 5001, 5000, memo); !ok || at != 4600 {
		t.Fatalf("from a Mac whose clock is like this one: %v %v", at, ok)
	}
	if at, ok, m := harchClearTime(900, 1001, 1000, nil); !ok || at != 900 || len(m) != 0 {
		t.Fatalf("a clear from a clock like this one: %v %v %v", at, ok, m)
	}
	if at, ok, m := harchClearTime(900, 100, 1000, nil); !ok || at != 900 || len(m) != 0 {
		t.Fatalf("a clear from a clock behind: %v %v %v", at, ok, m)
	}
	if at, ok, _ := harchClearTime(4600, 8200, 4600, nil); !ok || at != 1000 {
		t.Fatalf("a clear heard an hour late: %v %v", at, ok)
	}
	if at, ok, m := harchClearTime(4600, 0, 1000, nil); !ok || at != 1000 || len(m) != 1 {
		t.Fatalf("a clear ahead with no clock said: %v %v %v", at, ok, m)
	}

	f := newPrimaryFixture(t)
	hostReset(t)
	f.primaryOn(t)
	now := func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	num := func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
	began := now()
	if _, code := harchPutRecord(t, harchA, harchRecord("copy", began-100, began-100, false, "before", []harchPart{})); code != "" {
		t.Fatalf("put: %q", code)
	}
	ahead := began + 86400
	clear := url.Values{"what": {"copies"}, "at": {num(ahead)}, "now": {num(ahead)}}
	if a, _ := harchDo(t, http.MethodPost, harchClearPath, clear, nil); a.code != "" {
		t.Fatalf("clear: %q", a.code)
	}
	harchState.Lock()
	cleared, _, kept := harchState.cleared.Copies, harchState.cleared.Voice, harchState.items[harchA] != nil
	harchState.Unlock()
	if cleared < began-1 || cleared > now() || kept {
		t.Fatalf("cleared up to %v (now %v), the copy from before kept: %v", cleared, now(), kept)
	}
	made := now() + 1
	if _, code := harchPutRecord(t, harchB, harchRecord("copy", made, made, false, "after", []harchPart{})); code != "" {
		t.Fatalf("a copy made after the clear: %q", code)
	}
	time.Sleep(1100 * time.Millisecond)
	for _, q := range []url.Values{clear, {"what": {"copies"}, "at": {num(ahead)}}} {
		if a, _ := harchDo(t, http.MethodPost, harchClearPath, q, nil); a.code != "" {
			t.Fatalf("clear again: %q", a.code)
		}
	}
	harchState.Lock()
	again, kept := harchState.cleared.Copies, harchState.items[harchB] != nil
	harchState.Unlock()
	if again != cleared || !kept {
		t.Fatalf("said again: cleared up to %v, was %v; the copy made since kept: %v", again, cleared, kept)
	}
	// It is remembered over a start, and the list says the times alone.
	var saved harchCleared
	if err := readJSONFile(filepath.Join(harchDir(), harchClearedName), &saved); err != nil || len(saved.Adjusted) != 1 || saved.Copies != cleared {
		t.Fatalf("as saved: %+v %v", saved, err)
	}
	_, out := harchDo(t, http.MethodGet, harchListPath, url.Values{}, nil)
	var listed struct {
		Cleared map[string]float64 `json:"cleared"`
	}
	if json.Unmarshal(out, &listed) != nil || len(listed.Cleared) != 2 || listed.Cleared["copies"] != cleared {
		t.Fatalf("the list: %s", out)
	}
	// A Mac from before this, which says no clock.
	if a, _ := harchDo(t, http.MethodPost, harchClearPath, url.Values{"what": {"voice"}, "at": {num(ahead + 7)}}, nil); a.code != "" {
		t.Fatalf("clear with no clock: %q", a.code)
	}
	harchState.Lock()
	voice := harchState.cleared.Voice
	harchState.Unlock()
	if voice < began || voice > now() {
		t.Fatalf("voice records cleared up to %v, now %v", voice, now())
	}
}
