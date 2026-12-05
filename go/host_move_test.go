package main

// host_move_test.go — the primary moves to another machine and what it hosted
// goes with it: links given before the move still open.

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tailscale.com/types/key"
)

func (r *fakeHostRoad) move(ctx context.Context, id, name string, size int64, body io.Reader) (string, string, error) {
	r.mu.Lock()
	down, refuse := r.down, r.refuseMove[id]
	r.mu.Unlock()
	if down {
		return "", "", io.ErrUnexpectedEOF
	}
	if refuse != "" {
		return "", refuse, nil
	}
	link, code, err := r.put(ctx, id, name, size, body)
	if err == nil && code == "" {
		r.mu.Lock()
		r.moved = append(r.moved, id)
		r.mu.Unlock()
	}
	return link, code, err
}

func hostGet(token string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	tailnetServe.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/s/"+token+"/x", nil))
	return rec
}

// primary-off {"keep":true} ends the role and keeps what was hosted, still
// answered at its links; primary-off without it removes it, as before.
func TestPrimaryOffKeepsHosted(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	f.primaryOn(t)
	hostOnTailnet(t)
	a, _ := hostAccept(hostIDA, "a.png", 5, "macA", strings.NewReader("hello"), nil)
	if err := writeJSONFile(primaryPath(hostKeysFile), []hostMember{{Agent: "memberAA"}}); err != nil {
		t.Fatal(err)
	}
	if res := f.command(t, "primary-off", "", `{"keep":true}`); res.Code != 0 {
		t.Fatalf("primary-off keep: %+v", res)
	}
	if primaryIsPrimary() {
		t.Fatal("still the primary")
	}
	if _, err := os.Stat(primaryPath(hostKeysFile)); !os.IsNotExist(err) {
		t.Fatalf("the members' keys outlived the role: %v", err)
	}
	if rec := hostGet(a.Token); rec.Code != 200 || rec.Body.String() != "hello" {
		t.Fatalf("a link after the role ended: %d %q", rec.Code, rec.Body.String())
	}
	if !hostHolding() {
		t.Fatal("not holding what it hosted")
	}
	if res := f.command(t, "primary-off", "", `{"keep":`); res.Error != "bad-args" {
		t.Fatalf("unreadable args: %+v", res)
	}
	// Without keep, as before: everything goes.
	f.primaryOn(t)
	if res := f.command(t, "primary-off", "", ""); res.Code != 0 {
		t.Fatalf("primary-off: %+v", res)
	}
	if rec := hostGet(a.Token); rec.Code != 404 {
		t.Fatalf("a link after a plain primary-off: %d", rec.Code)
	}
	if _, err := os.Stat(hostDir()); !os.IsNotExist(err) {
		t.Fatalf("hosted/ after a plain primary-off: %v", err)
	}
}

// The move: each item goes to the new primary unless it is there already, its
// bytes go from here, and its old link redirects to the new one. One taken
// down there meanwhile goes without a redirect; one the primary has no room
// for stays here, still answered.
func TestHostMove(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	f.primaryOn(t)
	hostOnTailnet(t)
	idC, idD := "11111111-aaaa-4bbb-8ccc-00000000000c", "11111111-aaaa-4bbb-8ccc-00000000000d"
	a, _ := hostAccept(hostIDA, "a.png", 5, "macA", strings.NewReader("hello"), nil)
	b, _ := hostAccept(hostIDB, "b.txt", 3, "macA", strings.NewReader("abc"), nil)
	c, _ := hostAccept(idC, "c.bin", 1, "macA", strings.NewReader("c"), nil)
	d, _ := hostAccept(idD, "d.bin", 1, "macA", strings.NewReader("d"), nil)
	if res := f.command(t, "primary-off", "", `{"keep":true}`); res.Code != 0 {
		t.Fatalf("primary-off keep: %+v", res)
	}
	road := &fakeHostRoad{
		items: map[string][]byte{hostIDB: []byte("abc")}, names: map[string]string{hostIDB: "b.txt"},
		refuseMove: map[string]string{idC: "dropped", idD: "full"},
	}
	was := hostRoadFor
	hostRoadFor = func(addr string) (hostRoad, error) { return road, nil }
	t.Cleanup(func() { hostRoadFor = was })
	// No primary has said where it is yet: nothing moves.
	if !hostMoveRound(context.Background()) || len(road.moved) != 0 {
		t.Fatalf("moved with no primary known: %v", road.moved)
	}
	if res := f.command(t, "host-key", "", `{"a":"`+testPutAddr(t)+`"}`); res.Code != 0 {
		t.Fatalf("host-key: %+v", res)
	}
	if !hostMoveRound(context.Background()) {
		t.Fatal("the item the primary had no room for is not left")
	}
	if len(road.moved) != 1 || road.moved[0] != hostIDA || string(road.items[hostIDA]) != "hello" {
		t.Fatalf("moved %v", road.moved)
	}
	for _, it := range []hostItem{a, b, c} {
		if _, err := os.Stat(filepath.Join(hostDir(), it.Token)); !os.IsNotExist(err) {
			t.Fatalf("%s's bytes are still here: %v", it.Name, err)
		}
	}
	for it, want := range map[hostItem]string{a: road.link(hostIDA), b: road.link(hostIDB)} {
		rec := hostGet(it.Token)
		if rec.Code != http.StatusTemporaryRedirect || rec.Header().Get("Location") != want {
			t.Fatalf("%s's old link: %d %q", it.Name, rec.Code, rec.Header().Get("Location"))
		}
	}
	if rec := hostGet(c.Token); rec.Code != 404 {
		t.Fatalf("the item taken down there: %d", rec.Code)
	}
	if rec := hostGet(d.Token); rec.Code != 200 || rec.Body.String() != "d" {
		t.Fatalf("the item left here: %d", rec.Code)
	}
	// Room again: the rest goes, and nothing is left.
	delete(road.refuseMove, idD)
	if hostMoveRound(context.Background()) || hostHolding() {
		t.Fatal("items left after the primary took them")
	}
	if rec := hostGet(d.Token); rec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("the last item's old link: %d", rec.Code)
	}
	// Made the primary again, it answers what it holds and redirects the rest.
	f.primaryOn(t)
	if hostMoveRound(context.Background()) {
		t.Fatal("a primary moves nothing")
	}
	if rec := hostGet(a.Token); rec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("a moved link on the primary again: %d", rec.Code)
	}
}

// On the primary: an item taken down is refused when a machine that was the
// primary brings it, until out asks for its link again.
func TestHostDroppedNotBroughtBack(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	f.primaryOn(t)
	hostOnTailnet(t)
	if !hostDrop(hostIDA) {
		t.Fatal("drop")
	}
	key := testHostMember(t, f)
	moved := hostPutPath + "?id=" + hostIDA + "&name=a.png&size=5&moved=1"
	if rec := hostDoor(f, key, http.MethodPost, moved, []byte("hello")); rec.Code != http.StatusConflict || hostDoorCode(t, rec) != "dropped" {
		t.Fatalf("a moved item taken down here: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := hostFind(hostIDA); ok {
		t.Fatal("kept")
	}
	// out asks for the link again: kept, and the mark is gone.
	if rec := hostDoor(f, key, http.MethodPost, hostPutPath+"?id="+hostIDA+"&name=a.png&size=5", []byte("hello")); rec.Code != 200 {
		t.Fatalf("out's own put: %d %s", rec.Code, rec.Body.String())
	}
	hostState.Lock()
	marked := hostWasDroppedLocked(hostIDA)
	hostState.Unlock()
	if marked {
		t.Fatal("the mark outlived out's own put")
	}
	if rec := hostDoor(f, key, http.MethodPost, moved, []byte("hello")); rec.Code != 200 {
		t.Fatalf("a moved item already here: %d", rec.Code)
	}
}

// testHostMember is a roster member whose host key the primary admits.
func testHostMember(t *testing.T, f *primaryFixture) (k key.NodePublic) {
	t.Helper()
	addr := testPutAddr(t)
	setDirectAddress(testPutAddr(t))
	t.Cleanup(func() { setDirectAddress("") })
	f.command(t, "primary-roster", "", rosterJSON(t, rosterMember("memberAA", "Member A", addr)))
	k = key.NewNode().Public()
	fa := &fakeMemberConn{agent: "memberAA", caps: []string{"put", "host"}, hostKey: k.String()}
	withFakeMembers(t, map[string]*fakeMemberConn{"memberAA": fa})
	primaryRound(context.Background())
	if _, ok := hostMemberForNode(k); !ok {
		t.Fatal("the member's key was not taken")
	}
	return k
}

// A machine without out that was the primary still learns where the next one
// is, while it has items to move.
func TestHostKeyWhileHolding(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	f.primaryOn(t)
	hostAccept(hostIDA, "a.png", 5, "macA", strings.NewReader("hello"), nil)
	if res := f.command(t, "primary-off", "", `{"keep":true}`); res.Code != 0 {
		t.Fatalf("primary-off keep: %+v", res)
	}
	putSupported = false
	cmd := `{"a":"` + testPutAddr(t) + `"}`
	if res := f.command(t, "host-key", "", cmd); res.Code != 0 {
		t.Fatalf("host-key while holding: %+v", res)
	}
	hostState.Lock()
	hostSaveLocked(nil)
	hostState.Unlock()
	if res := f.command(t, "host-key", "", cmd); res.Error != "unsupported" {
		t.Fatalf("host-key with nothing to move and no out: %+v", res)
	}
}
