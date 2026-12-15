package main

// shelf_list_test.go — the primary's copy of out's Shelf list: what it keeps,
// its removals, and what is past its time.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"subnsubmonitor/transport"
	"tailscale.com/types/key"
)

const (
	shelfA = "33333333-aaaa-4bbb-8ccc-00000000000a"
	shelfB = "33333333-aaaa-4bbb-8ccc-00000000000b"
)

func shelfDo(t *testing.T, method, path string, q url.Values, body []byte) (string, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	a := shelfServeAsk(method, path, q, rd, int64(len(body)), "macA", nil)
	if a.code != "" {
		return a.code, nil
	}
	defer a.body.Close()
	out, err := io.ReadAll(a.body)
	if err != nil || int64(len(out)) != a.size {
		t.Fatalf("%s %s: read %d of %d: %v", method, path, len(out), a.size, err)
	}
	return "", out
}

func shelfPutCard(t *testing.T, id string, expires float64, name string) string {
	t.Helper()
	card, _ := json.Marshal(map[string]any{"id": id, "kind": "text", "name": name})
	code, _ := shelfDo(t, http.MethodPost, shelfItemPath,
		url.Values{"id": {id}, "at": {strconv.FormatFloat(expires, 'f', -1, 64)}}, card)
	return code
}

type shelfListed struct {
	Items [][]any  `json:"items"`
	Gone  []string `json:"gone"`
}

func shelfListNow(t *testing.T) shelfListed {
	t.Helper()
	code, out := shelfDo(t, http.MethodGet, shelfListPath, url.Values{}, nil)
	if code != "" {
		t.Fatalf("list: %q", code)
	}
	var l shelfListed
	if err := json.Unmarshal(out, &l); err != nil {
		t.Fatalf("list %q: %v", out, err)
	}
	return l
}

func shelfForget() {
	shelfState.Lock()
	shelfState.loaded = false
	shelfState.Unlock()
}

func TestShelfListKeepsItemsAndRemovals(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	shelfForget()
	later := float64(time.Now().Add(time.Hour).Unix())
	if code := shelfPutCard(t, shelfA, later, "a"); code != "not-primary" {
		t.Fatalf("a put where there is no primary: %q", code)
	}
	f.primaryOn(t)
	if code := shelfPutCard(t, shelfA, later, "a"); code != "" {
		t.Fatal(code)
	}
	text := []byte("what was put on the Shelf")
	q := url.Values{"id": {shelfA}, "what": {"body"}, "size": {strconv.Itoa(len(text))}}
	if code, _ := shelfDo(t, http.MethodPost, shelfBlobPath, q, text); code != "" {
		t.Fatal(code)
	}
	if code, _ := shelfDo(t, http.MethodPost, shelfBlobPath, url.Values{"id": {shelfB}, "what": {"body"}, "size": {"1"}}, []byte("x")); code != "missing" {
		t.Fatalf("a text for an item that is not there: %q", code)
	}
	// Read again from the disk, as after a restart.
	shelfForget()
	l := shelfListNow(t)
	if len(l.Items) != 1 || l.Items[0][0] != shelfA || l.Items[0][2] != float64(0) || l.Items[0][3] != float64(1) {
		t.Fatalf("list: %v", l.Items)
	}
	code, out := shelfDo(t, http.MethodGet, shelfItemPath, url.Values{"id": {shelfA}}, nil)
	var rec shelfRec
	if code != "" || json.Unmarshal(out, &rec) != nil || rec.Body != int64(len(text)) || !bytes.Contains(rec.Item, []byte(`"name":"a"`)) {
		t.Fatalf("item: %q %s", code, out)
	}
	if code, out := shelfDo(t, http.MethodGet, shelfBlobPath, url.Values{"id": {shelfA}, "what": {"body"}}, nil); code != "" || !bytes.Equal(out, text) {
		t.Fatalf("text: %q %q", code, out)
	}
	// A removal holds: the item is not taken back.
	ids, _ := json.Marshal(map[string]any{"ids": []string{shelfA}})
	if code, _ := shelfDo(t, http.MethodPost, shelfRemovePath, url.Values{}, ids); code != "" {
		t.Fatal(code)
	}
	if code := shelfPutCard(t, shelfA, later, "a"); code != "gone" {
		t.Fatalf("a removed item put again: %q", code)
	}
	shelfForget()
	if l := shelfListNow(t); len(l.Items) != 0 || len(l.Gone) != 1 || l.Gone[0] != shelfA {
		t.Fatalf("after the removal: %v %v", l.Items, l.Gone)
	}
}

func TestShelfListLetsGoWhatIsPastItsTime(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	shelfForget()
	f.primaryOn(t)
	if code := shelfPutCard(t, shelfA, float64(time.Now().Add(-time.Minute).Unix()), "old"); code != "gone" {
		t.Fatalf("an item past its time: %q", code)
	}
	if code := shelfPutCard(t, shelfB, float64(time.Now().Add(time.Hour).Unix()), "b"); code != "" {
		t.Fatal(code)
	}
	// Its time comes while no Mac is on.
	shelfState.Lock()
	shelfState.items[shelfB].Expires = float64(time.Now().Add(-time.Second).Unix())
	shelfState.Unlock()
	if l := shelfListNow(t); len(l.Items) != 0 || len(l.Gone) != 1 || l.Gone[0] != shelfB {
		t.Fatalf("after its time: %v %v", l.Items, l.Gone)
	}
}

// An approved device reads the Shelf on the primary and writes nothing; a key
// that is not on the allowlist reads nothing.
func TestShelfDoorIsReadByAnApprovedDevice(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	shelfForget()
	get := func(target string, peer key.NodePublic, header ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		for i := 0; i+1 < len(header); i += 2 {
			req.Header.Set(header[i], header[i+1])
		}
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req.WithContext(transport.WithPeer(req.Context(), peer)))
		return rec
	}
	if rec := get(shelfDoorList, f.brows); rec.Code != http.StatusForbidden {
		t.Fatalf("where there is no primary: %d %s", rec.Code, rec.Body)
	}
	f.primaryOn(t)
	later := float64(time.Now().Add(time.Hour).Unix())
	if code := shelfPutCard(t, shelfA, later, "a"); code != "" {
		t.Fatal(code)
	}
	if code := shelfPutCard(t, shelfB, later, "b.png"); code != "" {
		t.Fatal(code)
	}
	text := []byte("what was put on the Shelf")
	q := url.Values{"id": {shelfA}, "what": {"body"}, "size": {strconv.Itoa(len(text))}}
	if code, _ := shelfDo(t, http.MethodPost, shelfBlobPath, q, text); code != "" {
		t.Fatal(code)
	}
	if _, code := hostAccept(shelfB, "b.png", 5, "macA", strings.NewReader("hello"), nil); code != "" {
		t.Fatal(code)
	}
	// A file the primary hosts that is not on the Shelf.
	other := "33333333-aaaa-4bbb-8ccc-00000000000c"
	if _, code := hostAccept(other, "c.png", 5, "macA", strings.NewReader("other"), nil); code != "" {
		t.Fatal(code)
	}

	rec := get(shelfDoorList, f.brows)
	var l shelfListed
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &l) != nil || len(l.Items) != 2 || len(l.Items[0]) != 5 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if rec := get(shelfDoorItem+"?id="+shelfA, f.brows); rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"name":"a"`)) {
		t.Fatalf("item: %d %s", rec.Code, rec.Body)
	}
	if rec := get(shelfDoorBlob+"?id="+shelfA+"&what=body", f.brows); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), text) {
		t.Fatalf("text: %d %q", rec.Code, rec.Body)
	}
	if rec := get(shelfDoorFile+"?id="+shelfB, f.brows); rec.Code != http.StatusOK || rec.Body.String() != "hello" {
		t.Fatalf("file: %d %q", rec.Code, rec.Body)
	}
	if rec := get(shelfDoorFile+"?id="+shelfB, f.brows, "Range", "bytes=1-3"); rec.Code != http.StatusPartialContent || rec.Body.String() != "ell" {
		t.Fatalf("a part of the file: %d %q", rec.Code, rec.Body)
	}
	if rec := get(shelfDoorFile+"?id="+shelfB+"&from=3&n=1048576", f.brows); rec.Code != http.StatusPartialContent || rec.Body.String() != "lo" {
		t.Fatalf("a piece by its offset: %d %q", rec.Code, rec.Body)
	}
	if rec := get(shelfDoorFile+"?id="+shelfB+"&from=5&n=8", f.brows); rec.Code != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("a piece from the end: %d %q", rec.Code, rec.Body)
	}
	// A text has no file; what is hosted but not on the Shelf is not given.
	for _, id := range []string{shelfA, other} {
		if rec := get(shelfDoorFile+"?id="+id, f.brows); rec.Code != http.StatusNotFound {
			t.Fatalf("file %s: %d %q", id, rec.Code, rec.Body)
		}
	}
	// Nothing is written by this door.
	req := httptest.NewRequest(http.MethodPost, shelfDoorItem+"?id="+shelfA+"&at=1", strings.NewReader("{}"))
	post := httptest.NewRecorder()
	f.h.ServeHTTP(post, req.WithContext(transport.WithPeer(req.Context(), f.brows)))
	if post.Code != http.StatusMethodNotAllowed {
		t.Fatalf("a write: %d %s", post.Code, post.Body)
	}
	// A key nobody approved.
	if rec := get(shelfDoorList, key.NewNode().Public()); rec.Code != http.StatusForbidden {
		t.Fatalf("a stranger: %d %s", rec.Code, rec.Body)
	}
	// A card put again is another by its time.
	at := func() float64 {
		var l shelfListed
		json.Unmarshal(get(shelfDoorList, f.brows).Body.Bytes(), &l)
		for _, row := range l.Items {
			if row[0] == shelfA {
				return row[4].(float64)
			}
		}
		t.Fatal("the item is not listed")
		return 0
	}
	was := at()
	if code := shelfPutCard(t, shelfA, later, "renamed"); code != "" {
		t.Fatal(code)
	}
	if now := at(); now <= was {
		t.Fatalf("the time of the card did not move on: %v then %v", was, now)
	}
}
