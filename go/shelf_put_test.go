package main

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"subnsubmonitor/transport"
	"tailscale.com/types/key"
)

func TestShelfDoorTakesWhatAnApprovedDeviceAdds(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	shelfForget()
	shelfPartsForget()
	do := func(method, target string, peer key.NodePublic, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req.WithContext(transport.WithPeer(req.Context(), peer)))
		return rec
	}
	post := func(target, body string) *httptest.ResponseRecorder {
		return do(http.MethodPost, target, f.brows, body)
	}
	get := func(target string) *httptest.ResponseRecorder { return do(http.MethodGet, target, f.brows, "") }
	add := func(id, kind, name, keep string) string {
		return shelfDoorAdd + "?" + url.Values{"id": {id}, "kind": {kind}, "name": {name}, "origin": {"Dashboard"}, "keep": {keep}}.Encode()
	}
	row := func(id string) []any {
		var l shelfListed
		json.Unmarshal(get(shelfDoorList).Body.Bytes(), &l)
		for _, r := range l.Items {
			if r[0] == id {
				return r
			}
		}
		return nil
	}
	card := func(id string) map[string]any {
		var it struct {
			Item map[string]any `json:"item"`
			From string         `json:"from"`
		}
		rec := get(shelfDoorItem + "?id=" + id)
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &it) != nil || it.From != shelfPutFrom {
			t.Fatalf("item %s: %d %s", id, rec.Code, rec.Body)
		}
		return it.Item
	}

	if rec := post(add(shelfA, "text", "Text.txt", "3600"), "hello"); rec.Code != http.StatusForbidden {
		t.Fatalf("where there is no primary: %d %s", rec.Code, rec.Body)
	}
	f.primaryOn(t)

	// A text: whole in one request, and a card as out writes one.
	if rec := post(add(shelfA, "text", "Text.txt", "3600"), "hello text"); rec.Code != http.StatusOK {
		t.Fatalf("a text: %d %s", rec.Code, rec.Body)
	}
	r := row(shelfA)
	if r == nil || r[2].(float64) != 0 || r[3].(float64) != 1 || math.Abs(r[1].(float64)-float64(time.Now().Unix()+3600)) > 5 {
		t.Fatalf("the text's row: %v", r)
	}
	c := card(shelfA)
	if c["id"] != strings.ToUpper(shelfA) || c["kind"] != "text" || c["name"] != "Text.txt" || c["size"].(float64) != 10 ||
		c["origin"] != "Dashboard" || c["card"] != nil || math.Abs(c["removeAt"].(float64)-c["date"].(float64)-3600) > 0.01 ||
		math.Abs(c["date"].(float64)+shelfApple-float64(time.Now().Unix())) > 5 {
		t.Fatalf("the text's card: %v", c)
	}
	if rec := get(shelfDoorBlob + "?id=" + shelfA + "&what=body"); rec.Code != http.StatusOK || rec.Body.String() != "hello text" {
		t.Fatalf("the text's bytes: %d %q", rec.Code, rec.Body)
	}
	// Asked again (a request the road sent twice): there already, and as it was.
	if rec := post(add(shelfA, "text", "Text.txt", "3600"), "another"); rec.Code != http.StatusConflict || !bytes.Contains(rec.Body.Bytes(), []byte("exists")) {
		t.Fatalf("a text added twice: %d %s", rec.Code, rec.Body)
	}

	// A file: its pieces in order, then the item with its small picture.
	piece := func(id string, off, size int, body string) *httptest.ResponseRecorder {
		return post(shelfDoorFile+"?"+url.Values{"id": {id}, "o": {itoa(off)}, "size": {itoa(size)}}.Encode(), body)
	}
	if rec := piece(shelfB, 5, 10, "world"); rec.Code != http.StatusNotFound {
		t.Fatalf("a piece of a part nobody began: %d %s", rec.Code, rec.Body)
	}
	if rec := piece(shelfB, 0, 10, "hello"); rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"have":5`)) {
		t.Fatalf("the first piece: %d %s", rec.Code, rec.Body)
	}
	if rec := piece(shelfB, 0, 10, "hello"); rec.Code != http.StatusConflict || !bytes.Contains(rec.Body.Bytes(), []byte(`"have":5`)) {
		t.Fatalf("the first piece again: %d %s", rec.Code, rec.Body)
	}
	if rec := post(add(shelfB, "file", "b.txt", "0"), ""); rec.Code != http.StatusConflict || !bytes.Contains(rec.Body.Bytes(), []byte("no-file")) {
		t.Fatalf("an item whose bytes are not all here: %d %s", rec.Code, rec.Body)
	}
	if row(shelfB) != nil {
		t.Fatal("an item that was refused is listed")
	}
	if rec := piece(shelfB, 5, 10, "world!"); rec.Code != http.StatusBadRequest {
		t.Fatalf("a piece past the end: %d %s", rec.Code, rec.Body)
	}
	if rec := piece(shelfB, 5, 10, "world"); rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"have":10`)) {
		t.Fatalf("the last piece: %d %s", rec.Code, rec.Body)
	}
	if rec := post(add(shelfB, "file", "../a/b\x01.txt", "0"), "PIC"); rec.Code != http.StatusOK {
		t.Fatalf("a file: %d %s", rec.Code, rec.Body)
	}
	r = row(shelfB)
	if r == nil || r[2].(float64) != 1 || r[3].(float64) != 0 || r[1].(float64) != shelfForever+shelfApple {
		t.Fatalf("the file's row: %v", r)
	}
	c = card(shelfB)
	if c["kind"] != "file" || c["name"] != "..ab.txt" || c["size"].(float64) != 10 || c["card"] != true || c["removeAt"].(float64) != shelfForever {
		t.Fatalf("the file's card: %v", c)
	}
	if rec := get(shelfDoorFile + "?id=" + shelfB); rec.Code != http.StatusOK || rec.Body.String() != "helloworld" {
		t.Fatalf("the file's bytes: %d %q", rec.Code, rec.Body)
	}
	if rec := get(shelfDoorBlob + "?id=" + shelfB + "&what=thumb"); rec.Code != http.StatusOK || rec.Body.String() != "PIC" {
		t.Fatalf("the file's picture: %d %q", rec.Code, rec.Body)
	}
	shelfParts.Lock()
	left := len(shelfParts.m)
	shelfParts.Unlock()
	if left != 0 {
		// The part is forgotten just after the answer.
		time.Sleep(50 * time.Millisecond)
		shelfParts.Lock()
		left = len(shelfParts.m)
		shelfParts.Unlock()
		if left != 0 {
			t.Fatalf("%d parts are kept after their item was added", left)
		}
	}
	// A piece for an item that is on the Shelf is not taken.
	if rec := piece(shelfB, 0, 10, "hello"); rec.Code != http.StatusConflict || !bytes.Contains(rec.Body.Bytes(), []byte("exists")) {
		t.Fatalf("a piece of what is on the Shelf: %d %s", rec.Code, rec.Body)
	}

	// What is not an item.
	other := "33333333-aaaa-4bbb-8ccc-00000000000c"
	for _, target := range []string{add(other, "folder", "x", "0"), add(other, "text", "x", "5"), add(other, "text", "\x01/", "0"), add("nope", "text", "x", "0")} {
		if rec := post(target, "x"); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", target, rec.Code, rec.Body)
		}
	}
	if rec := post(add(other, "text", "x", "0"), ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("an empty text: %d %s", rec.Code, rec.Body)
	}
	// A key nobody approved writes nothing.
	if rec := do(http.MethodPost, add(other, "text", "x", "0"), key.NewNode().Public(), "x"); rec.Code != http.StatusForbidden {
		t.Fatalf("a stranger: %d %s", rec.Code, rec.Body)
	}

	// Taken off: remembered, its bytes taken down, and what was never there not remembered.
	if rec := post(shelfDoorRemove, `{"ids":["`+strings.ToUpper(shelfB)+`","`+other+`"]}`); rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"removed":1`)) {
		t.Fatalf("remove: %d %s", rec.Code, rec.Body)
	}
	var l shelfListed
	json.Unmarshal(get(shelfDoorList).Body.Bytes(), &l)
	if len(l.Items) != 1 || len(l.Gone) != 1 || l.Gone[0] != shelfB {
		t.Fatalf("after the removal: %+v", l)
	}
	if _, ok := hostFind(shelfB); ok {
		t.Fatal("the bytes of a removed file are still hosted")
	}
	if rec := post(add(shelfB, "text", "x", "0"), "x"); rec.Code != http.StatusGone {
		t.Fatalf("a removed item added again: %d %s", rec.Code, rec.Body)
	}
	if rec := post(shelfDoorRemove, `{"ids":[]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("an empty removal: %d %s", rec.Code, rec.Body)
	}
	// What the primary hosts for another reason is not put on the Shelf by its id.
	if _, code := hostAccept(other, "c.png", 5, "macA", strings.NewReader("other"), nil); code != "" {
		t.Fatal(code)
	}
	if rec := post(add(other, "text", "x", "0"), "x"); rec.Code != http.StatusConflict {
		t.Fatalf("a text under a hosted id: %d %s", rec.Code, rec.Body)
	}
	if rec := piece(other, 0, 5, "hello"); rec.Code != http.StatusConflict {
		t.Fatalf("a piece under a hosted id: %d %s", rec.Code, rec.Body)
	}
	if rec := get(shelfDoorFile + "?id=" + other); rec.Code != http.StatusNotFound {
		t.Fatalf("a hosted file that is not on the Shelf: %d %s", rec.Code, rec.Body)
	}
	// One whose time is over leaves with its bytes, though no Mac ever had it.
	short := "33333333-aaaa-4bbb-8ccc-00000000000e"
	if rec := piece(short, 0, 3, "abc"); rec.Code != http.StatusOK {
		t.Fatalf("a piece: %d %s", rec.Code, rec.Body)
	}
	if rec := post(add(short, "file", "s.bin", "60"), ""); rec.Code != http.StatusOK {
		t.Fatalf("a file kept for a minute: %d %s", rec.Code, rec.Body)
	}
	shelfState.Lock()
	shelfState.items[short].Expires = float64(time.Now().Unix() - 1)
	shelfState.Unlock()
	if row(short) != nil {
		t.Fatal("an item past its time is listed")
	}
	for i := 0; i < 100; i++ {
		if _, ok := hostFind(short); !ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, ok := hostFind(short); ok {
		t.Fatal("the bytes of an item past its time are still hosted")
	}
	// The paths of the door are served on the tailnet road too.
	for _, p := range []string{shelfDoorList, shelfDoorItem, shelfDoorBlob, shelfDoorFile, shelfDoorAdd, shelfDoorRemove, shelfDoorLock} {
		if !tailnetInnerOK(p) {
			t.Fatalf("%s is not served on the tailnet road", p)
		}
	}
}

func TestShelfDoorLetsGoAPartNobodyAdded(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	shelfForget()
	shelfPartsForget()
	f.primaryOn(t)
	post := func(target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req.WithContext(transport.WithPeer(req.Context(), f.brows)))
		return rec
	}
	if rec := post(shelfDoorFile+"?id="+shelfA+"&o=0&size=10", "hello"); rec.Code != http.StatusOK {
		t.Fatalf("the first piece: %d %s", rec.Code, rec.Body)
	}
	shelfParts.Lock()
	p := shelfParts.m[shelfA]
	shelfParts.Unlock()
	if p == nil {
		t.Fatal("no part is kept")
	}
	p.Lock()
	p.at = time.Now().Add(-shelfPutIdle - time.Minute)
	path := p.path
	p.Unlock()
	// The next part to begin sweeps it.
	if rec := post(shelfDoorFile+"?id="+shelfB+"&o=0&size=3", "abc"); rec.Code != http.StatusOK {
		t.Fatalf("another part: %d %s", rec.Code, rec.Body)
	}
	if rec := post(shelfDoorFile+"?id="+shelfA+"&o=5&size=10", "world"); rec.Code != http.StatusNotFound {
		t.Fatalf("a piece of a part let go: %d %s", rec.Code, rec.Body)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("the bytes of a part let go are still on the disk")
	}
	// A part that is whole but waited too long is not added.
	if rec := post(shelfDoorFile+"?id="+shelfB+"&o=0&size=3", "abc"); rec.Code != http.StatusConflict {
		t.Fatalf("the whole part again: %d %s", rec.Code, rec.Body)
	}
	shelfParts.Lock()
	pb := shelfParts.m[shelfB]
	shelfParts.Unlock()
	pb.Lock()
	pb.at = time.Now().Add(-shelfPutIdle - time.Minute)
	pb.Unlock()
	if rec := post(shelfDoorAdd+"?id="+shelfB+"&kind=file&name=b&origin=Dashboard&keep=0", ""); rec.Code != http.StatusConflict {
		t.Fatalf("a part that waited too long, added: %d %s", rec.Code, rec.Body)
	}
	// The list removed (the role ended): the parts go with it.
	if rec := post(shelfDoorFile+"?id="+shelfA+"&o=0&size=10", "hello"); rec.Code != http.StatusOK {
		t.Fatalf("a part begun again: %d %s", rec.Code, rec.Body)
	}
	shelfWipe()
	if rec := post(shelfDoorFile+"?id="+shelfA+"&o=5&size=10", "world"); rec.Code != http.StatusNotFound {
		t.Fatalf("a piece after the list was removed: %d %s", rec.Code, rec.Body)
	}
	// More than the primary keeps is refused before a byte is kept.
	big := "33333333-aaaa-4bbb-8ccc-00000000000d"
	if rec := post(shelfDoorFile+"?id="+big+"&o=0&size=99999999999999", "x"); rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("a file larger than the primary keeps: %d %s", rec.Code, rec.Body)
	}
}

// A device locks an item and unlocks it; the picture the Dashboard's
// background was chosen from is locked for that, one at a time.
func TestShelfDoorLocks(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	shelfForget()
	f.primaryOn(t)
	later := float64(time.Now().Add(time.Hour).Unix())
	for _, id := range []string{shelfA, shelfB} {
		if code := shelfPutCard(t, id, later, "a.png"); code != "" {
			t.Fatal(code)
		}
	}
	post := func(target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req.WithContext(transport.WithPeer(req.Context(), f.brows)))
		return rec
	}
	lock := func(id string, on bool, why string) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"id": id, "on": on, "why": why})
		if rec := post(shelfDoorLock, string(b)); rec.Code != http.StatusOK {
			t.Fatalf("lock %s: %d %s", id, rec.Code, rec.Body)
		}
	}
	state := func(id string) (bool, string) {
		shelfState.Lock()
		defer shelfState.Unlock()
		return shelfState.items[id].Locked, shelfState.items[id].LockWhy
	}
	lock(shelfA, true, shelfForPage)
	lock(shelfB, true, shelfForPage)
	if on, _ := state(shelfA); on {
		t.Fatal("the background before is still locked")
	}
	if on, why := state(shelfB); !on || why != shelfForPage {
		t.Fatalf("the background: %t %q", on, why)
	}
	if rec := post(shelfDoorRemove, `{"ids":["`+shelfB+`"]}`); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "locked") {
		t.Fatalf("a locked item removed: %d %s", rec.Code, rec.Body)
	}
	// Locked by a person before it became the background: it stays locked after.
	time.Sleep(2 * time.Millisecond)
	lock(shelfA, true, "")
	lock(shelfA, true, shelfForPage)
	time.Sleep(2 * time.Millisecond)
	lock(shelfB, true, shelfForPage)
	if on, why := state(shelfA); !on || why != "" {
		t.Fatalf("a lock of the owner's: %t %q", on, why)
	}
	lock(shelfB, false, "")
	if rec := post(shelfDoorRemove, `{"ids":["`+shelfB+`"]}`); rec.Code != http.StatusOK {
		t.Fatalf("an unlocked item: %d %s", rec.Code, rec.Body)
	}
	for body, want := range map[string]int{`{"id":"` + shelfB + `","on":true}`: http.StatusNotFound, `{"id":"x","on":true}`: http.StatusBadRequest,
		`{"id":"` + shelfA + `","on":true,"why":"other"}`: http.StatusBadRequest} {
		if rec := post(shelfDoorLock, body); rec.Code != want {
			t.Fatalf("%s: %d %s", body, rec.Code, rec.Body)
		}
	}
}
