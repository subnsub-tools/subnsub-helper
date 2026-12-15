package main

// shelf_list_test.go — the primary's copy of out's Shelf list: what it keeps,
// its removals, and what is past its time.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"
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
