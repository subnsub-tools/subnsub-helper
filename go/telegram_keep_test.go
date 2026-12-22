package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tgAs(agent string) context.Context {
	return context.WithValue(context.Background(), tgFromKey{}, agent)
}

func tgTestSession(t *testing.T) string {
	t.Helper()
	app := tgReadKept()
	if app == nil || app.profile("123") == nil {
		t.Fatalf("no account in the list: %+v", app)
	}
	b, err := os.ReadFile(filepath.Join(tgDir(), app.profile("123").Dir, tgSessionFile))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestTheTestsHaveAHomeOfTheirOwn(t *testing.T) {
	home, _ := os.UserHomeDir()
	if tmp := filepath.Clean(os.TempDir()); !strings.HasPrefix(home, tmp) {
		t.Fatalf("the tests' home is %s, not in %s", home, tmp)
	}
}

// Off is not signed out: the accounts are there, and on again they work.
func TestTelegramOffKeepsTheAccounts(t *testing.T) {
	log := tgTestPrimary(t)
	before := tgSnapshot()
	if before.Primary != agentID() || before.Copy == nil || before.Copy.Mark == "" || before.Copy.By != "" {
		t.Fatalf("on: %+v", before)
	}
	st, code := tgControl(tgAs("macA"), tgAsk{Do: "off"})
	if code != "" || st.State != "off" || st.Kept == nil || len(*st.Kept) != 1 || (*st.Kept)[0] != "Test" || st.Lost ||
		st.Last == nil || st.Last.Do != "off" || st.Last.By != "macA" || st.AppID != 0 || len(st.Accounts) != 0 {
		t.Fatalf("off: %q %+v", code, st)
	}
	if tgTestSession(t) != "123" {
		t.Fatal("the session changed")
	}
	if _, err := os.Stat(log + ".logout"); !os.IsNotExist(err) {
		t.Fatal("Telegram was told of a logout")
	}
	if st := tgTestDo(t, tgAsk{Do: "status"}); st.State != "off" {
		t.Fatalf("a look turned it on: %+v", st)
	}
	for _, a := range []tgAsk{{Do: "add"}, {Do: "logout", Account: "123"}, {Do: "login"}} {
		if _, code := tgControl(context.Background(), a); code != "off" {
			t.Fatalf("%s while off: %q", a.Do, code)
		}
	}
	// An older Out! asks for the credentials as if there were none.
	if _, code := tgControl(context.Background(), tgAsk{Do: "enable", AppID: 9, AppHash: strings.Repeat("b", 32)}); code != "kept" {
		t.Fatalf("other credentials ended the accounts: %q", code)
	}
	if _, code := tgControl(context.Background(), tgAsk{Do: "enable", AppID: 12345, AppHash: "0123456789abcdef0123456789abcdef"}); code != "" {
		t.Fatalf("the same credentials: %q", code)
	}
	if st := tgWaitState(t, "on"); st.Account != "" && st.Account != "123" {
		t.Fatalf("on again: %+v", st)
	}
	if st := tgSnapshot(); st.Account != "123" || st.Since <= before.Since || st.Kept != nil {
		t.Fatalf("on again: %+v", st)
	}
	tgTestDo(t, tgAsk{Do: "off"})
	tgTestDo(t, tgAsk{Do: "on"})
	tgWaitState(t, "on")
	// Removing them is a step of its own, and works while off.
	tgTestDo(t, tgAsk{Do: "off"})
	if st := tgTestDo(t, tgAsk{Do: "disable"}); st.Kept != nil || st.Lost || st.Last == nil || st.Last.Do != "disable" {
		t.Fatalf("removed: %+v", st)
	}
	if b, err := os.ReadFile(log + ".logout"); err != nil || strings.TrimSpace(string(b)) != "123" {
		t.Fatalf("removed without a logout: %q %v", b, err)
	}
}

// The role ends and comes back: the same sign-in goes on.
func TestTelegramOutlivesTheRole(t *testing.T) {
	log := tgTestPrimary(t)
	if err := os.Remove(primaryPath(primarySignFile)); err != nil {
		t.Fatal(err)
	}
	tgRetire()
	deadline := time.Now().Add(5 * time.Second)
	for {
		tgRun.Lock()
		gone := tgRun.proc == nil && tgRun.done == nil && !tgRun.stopping
		tgRun.Unlock()
		if gone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the client outlived the role")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if tgTestSession(t) != "123" {
		t.Fatal("the session changed")
	}
	if _, err := os.Stat(log + ".logout"); !os.IsNotExist(err) {
		t.Fatal("the role's end logged out")
	}
	if err := tgWrite(primaryPath(primarySignFile), []byte(strings.Repeat("ab", 32))); err != nil {
		t.Fatal(err)
	}
	tgTestDo(t, tgAsk{Do: "status"})
	tgWaitState(t, "on")
}

// What was lost on 2026-12-19: the role ends in one home, and the home
// changes before the goroutine runs.
func TestTelegramRetireLeavesTheNextHomeAlone(t *testing.T) {
	tgTestHome(t)
	real := t.TempDir()
	for i := 0; i < 30; i++ {
		setHome(t, t.TempDir())
		tgRetire()
		setHome(t, real)
		if err := os.MkdirAll(tgDir(), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := tgWrite(filepath.Join(tgDir(), tgAppFile), []byte(`{"api_id":1,"api_hash":"0123456789abcdef0123456789abcdef","version":2}`)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
		if tgReadKept() == nil {
			t.Fatalf("gone at %d", i)
		}
		if n := tgNotes(); n != nil {
			t.Fatalf("written there: %+v", n)
		}
	}
}

type tgTestCopy struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
	Mark  string `json:"mark"`
	Data  []byte `json:"data"`
}

func tgTestAskCopy(t *testing.T, agent string) (c tgTestCopy) {
	t.Helper()
	b := tgDispatch(tgAs(agent), putAsk{Op: tgOp, tgAsk: tgAsk{Do: "copy"}}, nil)
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	return c
}

func TestTelegramCopyComesBack(t *testing.T) {
	tgTestPrimary(t)
	if c := tgTestAskCopy(t, agentID()); c.Error != "bad-args" {
		t.Fatalf("a copy on the same computer: %+v", c)
	}
	c := tgTestAskCopy(t, "macA")
	if !c.OK || len(c.Data) == 0 || c.Mark != tgSnapshot().Copy.Mark || tgSnapshot().Copy.By != "macA" {
		t.Fatalf("copy: %+v", c)
	}
	if other := tgTestAskCopy(t, "macB"); other.Error != "kept" || other.Data != nil {
		t.Fatalf("a second keeper: %+v", other)
	}
	tgRun.Lock()
	app := tgReadKept()
	app.Keeper.At -= tgKeeperAway + 1
	app.save()
	tgRun.Unlock()
	if other := tgTestAskCopy(t, "macB"); !other.OK {
		t.Fatalf("the first keeper is long gone: %+v", other)
	}
	restore := putAsk{Op: tgOp, Size: int64(len(c.Data)), tgAsk: tgAsk{Do: "restore"}}
	try := func(want string) tgState {
		t.Helper()
		var st tgState
		if b := tgDispatch(tgAs("macA"), restore, c.Data); json.Unmarshal(b, &st) != nil || st.Error != want {
			t.Fatalf("restore: %s, want %q", b, want)
		}
		return st
	}
	try("stale") // There is a sign-in already.

	// The folder goes, by nobody's word.
	gone := func() {
		t.Helper()
		tgLife.Lock()
		tgRun.Lock()
		tgDrainLocked()
		tgRun.stopping = false
		tgRun.Unlock()
		tgLife.Unlock()
		if err := os.RemoveAll(tgDir()); err != nil {
			t.Fatal(err)
		}
	}
	tgNoteDown("signed-in", "", "123")
	gone()
	if st := tgTestDo(t, tgAsk{Do: "status"}); st.State != "off" || !st.Lost || st.Last != nil || st.Kept != nil {
		t.Fatalf("lost: %+v", st)
	}
	if b := tgDispatch(tgAs("macA"), restore, []byte("nonsense")); !strings.Contains(string(b), `"bad-args"`) {
		t.Fatalf("nonsense: %s", b)
	}
	try("")
	if st := tgWaitState(t, "on"); st.Error != "" {
		t.Fatalf("back: %+v", st)
	}
	if st := tgSnapshot(); st.Account != "123" || st.Copy == nil || st.Copy.Mark != c.Mark || st.Copy.By != "macA" || st.Since < time.Now().Unix() {
		t.Fatalf("back: %+v", st)
	}
	if tgTestSession(t) != "123" {
		t.Fatal("another session came back")
	}

	// Removed by hand after the copy was made, it stays removed.
	tgTestDo(t, tgAsk{Do: "disable"})
	try("ended")
	if st := tgSnapshot(); st.State != "off" || st.Lost {
		t.Fatalf("removed: %+v", st)
	}
}

// One account signed out by hand since the copy was made is not brought back.
func TestTelegramCopyLeavesOutWhatWasEnded(t *testing.T) {
	tgTestPrimary(t)
	c := tgTestAskCopy(t, "macA")
	tgTestDo(t, tgAsk{Do: "remove", Account: "123"})
	if tgSnapshot().Copy != nil {
		t.Fatal("something to copy with no account left")
	}
	os.RemoveAll(tgDir())
	ask := putAsk{Op: tgOp, Size: int64(len(c.Data)), tgAsk: tgAsk{Do: "restore"}}
	if b := tgDispatch(tgAs("macA"), ask, c.Data); !strings.Contains(string(b), `"error":"ended"`) {
		t.Fatalf("restore: %s", b)
	}
}

// Over put.sock and over the tunnel, with the bytes after the line.
func TestTelegramRestoreBothHops(t *testing.T) {
	tgTestPrimary(t)
	defer putSeen.Store(putSeen.Swap(true))
	h := newDirectHandler()
	post := func(line string, more []byte) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.hostServe(w, httptest.NewRequest(http.MethodPost, tgPath, strings.NewReader(line+"\n"+string(more))), "macA")
		return w
	}
	var c tgTestCopy
	if w := post(`{"op":"telegram-v2","do":"copy"}`, nil); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &c) != nil || !c.OK {
		t.Fatalf("copy: %d %s", w.Code, w.Body.String())
	}
	size, _ := json.Marshal(len(c.Data))
	line := `{"op":"telegram-v2","do":"restore","size":` + string(size) + `}`
	for _, w := range []*httptest.ResponseRecorder{post(line, nil), post(line, c.Data[1:]), post(`{"op":"telegram-v2","do":"status"}`, c.Data)} {
		if w.Code != http.StatusBadRequest {
			t.Fatalf("a body that does not fit its line: %d %s", w.Code, w.Body.String())
		}
	}
	tgTestDo(t, tgAsk{Do: "off"})
	os.RemoveAll(tgDir())
	if w := post(line, c.Data); w.Code != 200 || !strings.Contains(w.Body.String(), `"ok":true`) || !strings.Contains(w.Body.String(), `"state":"off"`) {
		t.Fatalf("restore, off as it was left: %d %s", w.Code, w.Body.String())
	}
	os.RemoveAll(tgDir())
	client, s := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	go servePutLocal(s)
	r := bufio.NewReader(client)
	client.Write([]byte(line + "\n"))
	if b, err := r.ReadString('\n'); err != nil || !strings.Contains(b, `"send":true`) {
		t.Fatalf("socket: %s %v", b, err)
	}
	client.Write(c.Data)
	if b, err := r.ReadString('\n'); err != nil || !strings.Contains(b, `"ok":true`) {
		t.Fatalf("socket: %s %v", b, err)
	}
}

func TestTelegramNotesStaySmall(t *testing.T) {
	tgTestHome(t)
	for i := 0; i < 3000; i++ {
		tgNoteDown("off", "macA", "123")
	}
	st, err := os.Stat(primaryPath(tgNotesFile))
	if err != nil || st.Size() > tgNotesMax+200 {
		t.Fatalf("%v %v", st, err)
	}
	if n := tgNotes(); len(n) < tgNotesKeep || n[len(n)-1].By != "macA" {
		t.Fatalf("%d notes", len(n))
	}
}
