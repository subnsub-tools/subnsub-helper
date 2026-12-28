package main

// shelf_list_test.go — the primary's copy of out's Shelf list: what it keeps,
// its removals, and what is past its time.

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

// The wait a Mac keeps held: answered when the list is another, a removal at
// once, what a Mac puts once its puts have stopped coming; over when its
// asker goes away, and when the role ends here.
func TestShelfListWaitIsAnsweredWhenTheListChanges(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	shelfForget()
	wasMost, wasQuiet, wasLate := shelfWaitMost, shelfNewsQuiet, shelfNewsLate
	shelfWaitMost, shelfNewsQuiet, shelfNewsLate = time.Second, 80*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { shelfWaitMost, shelfNewsQuiet, shelfNewsLate = wasMost, wasQuiet, wasLate })
	type waited struct {
		code, rev string
		took      time.Duration
	}
	wait := func(have string) waited {
		began := time.Now()
		a := shelfWait(context.Background(), have)
		w := waited{code: a.code, took: time.Since(began)}
		if a.code == "" {
			defer a.body.Close()
			var v struct {
				Rev string `json:"rev"`
			}
			if out, err := io.ReadAll(a.body); err != nil || json.Unmarshal(out, &v) != nil || v.Rev == "" {
				w.code = "unreadable"
			}
			w.rev = v.Rev
		}
		return w
	}
	hold := func(have string) <-chan waited {
		ch := make(chan waited, 1)
		go func() { ch <- wait(have) }()
		time.Sleep(60 * time.Millisecond)
		return ch
	}
	within := func(ch <-chan waited, what string) waited {
		t.Helper()
		select {
		case w := <-ch:
			return w
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: the wait is still held", what)
			return waited{}
		}
	}
	if w := wait(""); w.code != "not-primary" {
		t.Fatalf("a wait where there is no primary: %+v", w)
	}
	f.primaryOn(t)
	w := wait("")
	if w.code != "" || w.took > 500*time.Millisecond {
		t.Fatalf("the first wait, with no state to compare: %+v", w)
	}
	r0 := w.rev
	if w := wait("not-this-one"); w.rev != r0 || w.took > 500*time.Millisecond {
		t.Fatalf("a wait with another state: %+v", w)
	}
	// Nothing new: held its time, then the same state.
	if w := wait(r0); w.rev != r0 || w.took < 900*time.Millisecond {
		t.Fatalf("a wait with nothing new: %+v (was %q)", w, r0)
	}
	// A card a Mac puts: said once its puts have stopped coming, not at once.
	later := float64(time.Now().Add(time.Hour).Unix())
	if code := shelfPutCard(t, shelfA, later, "a"); code != "" {
		t.Fatal(code)
	}
	if r, _ := shelfRev(); r != r0 {
		t.Fatalf("a card just put is news at once: %q", r)
	}
	if w = wait(r0); w.rev == r0 {
		t.Fatalf("a wait across a put: %+v", w)
	}
	r1 := w.rev
	// Puts that keep coming are said by shelfNewsLate at the latest.
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(30 * time.Millisecond):
				shelfPutBlob(shelfA, "body", []byte("x"))
			}
		}
	}()
	w = wait(r1)
	close(stop)
	if w.rev == r1 {
		t.Fatalf("puts that keep coming: %+v", w)
	}
	time.Sleep(2 * shelfNewsLate)
	r2, _ := shelfRev()
	// A removal: at once, to a wait that is held.
	ch := hold(r2)
	shelfRemove([]string{shelfA}, nil)
	if w = within(ch, "a removal"); w.rev == r2 || w.code != "" {
		t.Fatalf("a wait across a removal: %+v", w)
	}
	r3 := w.rev
	// Removed again, as every Mac that had it says: nothing new.
	ids, _ := json.Marshal(map[string]any{"ids": []string{shelfA}})
	if code, _ := shelfDo(t, http.MethodPost, shelfRemovePath, url.Values{}, ids); code != "" {
		t.Fatal(code)
	}
	if w := wait(r3); w.rev != r3 {
		t.Fatalf("a removal of what is gone: %+v (was %q)", w, r3)
	}
	// What a browser adds is whole when it is there: at once.
	card, _ := json.Marshal(map[string]any{"id": strings.ToUpper(shelfB), "kind": "text", "name": "Text.txt"})
	if code := shelfAdd(shelfB, later, card, "body", []byte("b"), "page"); code != "" {
		t.Fatal(code)
	}
	r4, _ := shelfRev()
	if r4 == r3 {
		t.Fatal("an item added whole is not news at once")
	}
	// From here on a wait that is not answered is held long.
	shelfWaitMost = 20 * time.Second
	// The request of a member that went away ends its wait.
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	began := time.Now()
	if a := shelfWait(ctx, r4); a.code != "failed" || time.Since(began) > 3*time.Second {
		t.Fatalf("a wait whose asker went away: %q after %v", a.code, time.Since(began))
	}
	// out on this machine asks through put.sock: answered there, and over
	// when out goes away.
	local := func(have string) (net.Conn, <-chan struct{}) {
		mine, theirs := net.Pipe()
		done := make(chan struct{})
		go func() {
			shelfLocal(theirs, bufio.NewReader(theirs), putAsk{Op: "shelf-list", Do: "wait", What: have})
			close(done)
		}()
		return mine, done
	}
	mine, done := local("")
	rd := bufio.NewReader(mine)
	line, err := rd.ReadBytes('\n')
	var said struct {
		OK   bool `json:"ok"`
		Size int  `json:"size"`
	}
	if err != nil || json.Unmarshal(line, &said) != nil || !said.OK || said.Size <= 0 {
		t.Fatalf("out's wait: %q %v", line, err)
	}
	body := make([]byte, said.Size)
	var got struct {
		Rev string `json:"rev"`
	}
	if _, err := io.ReadFull(rd, body); err != nil || json.Unmarshal(body, &got) != nil || got.Rev != r4 {
		t.Fatalf("out's wait: %q %v (the state is %q)", body, err, r4)
	}
	mine.Close()
	<-done
	mine, done = local(r4)
	time.Sleep(60 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("out's wait with nothing new was answered at once")
	default:
	}
	mine.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("out's wait is still held after out went away")
	}
	// The role ends here, the list with it: a held wait hears it, the next is refused.
	ch = hold(r4)
	if res := f.command(t, "primary-off", "", `{}`); res.Code != 0 {
		t.Fatalf("primary-off: %+v", res)
	}
	if w = within(ch, "the role ended"); w.code != "not-primary" {
		t.Fatalf("a wait across the end of the role: %+v", w)
	}
	if w := wait(""); w.code != "not-primary" {
		t.Fatalf("a wait after the role ended: %+v", w)
	}
	// The role given to another machine: the list stays to be moved, and a
	// held wait hears it all the same.
	f.primaryOn(t)
	if w = wait(""); w.code != "" {
		t.Fatalf("a wait with the role back: %+v", w)
	}
	ch = hold(w.rev)
	if res := f.command(t, "primary-off", "", `{"keep":true}`); res.Code != 0 {
		t.Fatalf("primary-off keep: %+v", res)
	}
	if w = within(ch, "the role moved"); w.code != "not-primary" {
		t.Fatalf("a wait across the role's move: %+v", w)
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

// A locked item stays, whoever removes it and whatever its time; of two
// changes of a lock the later one holds.
func TestShelfListKeepsWhatIsLocked(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	shelfForget()
	f.primaryOn(t)
	later := float64(time.Now().Add(time.Hour).Unix())
	for _, id := range []string{shelfA, shelfB} {
		if code := shelfPutCard(t, id, later, "a"); code != "" {
			t.Fatal(code)
		}
	}
	lock := func(id string, on bool, at int64, why string) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"locks": []shelfLockAsk{{ID: id, On: on, At: at, Why: why}}})
		if code, _ := shelfDo(t, http.MethodPost, shelfLockPath, url.Values{}, b); code != "" {
			t.Fatal(code)
		}
	}
	remove := func(id string) []string {
		t.Helper()
		ids, _ := json.Marshal(map[string]any{"ids": []string{id}})
		code, out := shelfDo(t, http.MethodPost, shelfRemovePath, url.Values{}, ids)
		var v struct {
			Kept []string `json:"kept"`
		}
		if code != "" || json.Unmarshal(out, &v) != nil || v.Kept == nil {
			t.Fatalf("remove: %q %s", code, out)
		}
		return v.Kept
	}
	now := time.Now().UnixMilli()
	lock(shelfA, true, now-1000, "")
	if kept := remove(shelfA); len(kept) != 1 || kept[0] != shelfA {
		t.Fatalf("a locked item removed: %v", kept)
	}
	shelfState.Lock()
	shelfState.items[shelfA].Expires = float64(time.Now().Add(-time.Hour).Unix())
	shelfState.Unlock()
	shelfForget()
	l := shelfListNow(t)
	if len(l.Items) != 2 || len(l.Gone) != 0 {
		t.Fatalf("the list: %v %v", l.Items, l.Gone)
	}
	for _, r := range l.Items {
		if held, ok := r[5].([]any); r[0] == shelfA && (!ok || held[0] != float64(1) || held[1] != float64(now-1000)) {
			t.Fatalf("the lock's row: %v", r)
		} else if r[0] == shelfB && r[5] != float64(0) {
			t.Fatalf("a row that never had one: %v", r)
		}
	}
	// An older change comes late; one from a clock that is ahead counts as now.
	lock(shelfA, false, now-5000, "")
	if len(remove(shelfA)) != 1 {
		t.Fatal("an older unlock is taken")
	}
	lock(shelfB, true, now+int64(time.Hour/time.Millisecond), "background")
	shelfState.Lock()
	at := shelfState.items[shelfB].LockAt
	shelfState.Unlock()
	if at > time.Now().UnixMilli() {
		t.Fatalf("a lock from the future: %d", at-now)
	}
	time.Sleep(2 * time.Millisecond)
	lock(shelfB, false, 0, "")
	if len(remove(shelfB)) != 0 {
		t.Fatal("an unlocked item stays")
	}
	// Unlocked past its time, it does not go at once.
	lock(shelfA, false, 0, "")
	if code := shelfPutCard(t, shelfA, float64(time.Now().Add(-time.Hour).Unix()), "a"); code != "" {
		t.Fatalf("just unlocked: %q", code)
	}
	if l := shelfListNow(t); len(l.Items) != 1 {
		t.Fatalf("just unlocked: %v", l.Items)
	}
	// Removed here before this machine heard of its lock: it is let in again,
	// and only with the lock.
	if code := shelfPutCard(t, shelfB, later, "b"); code != "gone" {
		t.Fatalf("a removed item put again: %q", code)
	}
	put := url.Values{"id": {shelfB}, "at": {strconv.FormatFloat(later, 'f', -1, 64)}, "lockAt": {strconv.FormatInt(now-500, 10)}, "lock": {"1"}}
	// Not with a lock from before it was unlocked: that Mac was off meanwhile.
	for range 2 {
		if code, _ := shelfDo(t, http.MethodPost, shelfItemPath, put, []byte(`{"id":"b"}`)); code != "gone" {
			t.Fatalf("a removed item with an old lock: %q", code)
		}
		shelfForget()
	}
	put.Set("lockAt", strconv.FormatInt(time.Now().UnixMilli()+1, 10))
	if code, _ := shelfDo(t, http.MethodPost, shelfItemPath, put, []byte(`{"id":"b"}`)); code != "" {
		t.Fatalf("a removed item that is locked: %q", code)
	}
	shelfForget()
	if l := shelfListNow(t); len(l.Items) != 2 || len(l.Gone) != 0 {
		t.Fatalf("after it came back: %v %v", l.Items, l.Gone)
	}
	// What is locked keeps its bytes too: only the owner's own hand takes them
	// down.
	if code := shelfDrop(shelfB); code != "locked" {
		t.Fatalf("a locked item's bytes: %q", code)
	}
	if kept, left, code := shelfTakeOff([]string{shelfA, shelfB}); code != "" || len(left) != 0 || len(kept) != 1 || kept[0] != shelfB {
		t.Fatalf("taken off: %v %v %q", kept, left, code)
	}
	if code := hostUnhost(shelfB, true); code != "" {
		t.Fatalf("a link taken back by hand: %q", code)
	}
	bad, _ := json.Marshal(map[string]any{"locks": []shelfLockAsk{{ID: shelfA, On: true, Why: "<b>"}}})
	if code, _ := shelfDo(t, http.MethodPost, shelfLockPath, url.Values{}, bad); code != "bad-args" {
		t.Fatalf("a lock for what is no word: %q", code)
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
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &l) != nil || len(l.Items) != 2 || len(l.Items[0]) != 6 {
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
