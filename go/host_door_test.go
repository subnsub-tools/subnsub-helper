package main

import (
	"context"
	"net/http"
	"testing"

	"tailscale.com/types/key"

	"subnsubmonitor/transport"
)

// The tunnel's door lets a member's writes through to the host door: out's
// settings and its Shelf list are POST, as the copy of History is. The
// settings were refused there as an unknown frame from the day they came.
func TestHostDoorWrites(t *testing.T) {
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
	t.Cleanup(settingsWipe)
	w := hostDoor(f, keyA, http.MethodPost, settingsPath, []byte(`{"id":"","since":0,"entries":{}}`))
	if w.Code != 200 {
		t.Fatalf("settings: %d %s", w.Code, w.Body.String())
	}
	for _, path := range []string{shelfItemPath, shelfBlobPath, shelfRemovePath} {
		if w = hostDoor(f, keyA, http.MethodPost, path, []byte(`{}`)); w.Code == http.StatusMethodNotAllowed {
			t.Fatalf("%s: the write did not reach the host door: %d %s", path, w.Code, w.Body.String())
		}
	}
	// Not a write of anyone's.
	if w = hostDoor(f, keyA, http.MethodPost, "/v1/host/nothing", nil); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("an unknown write: %d %s", w.Code, w.Body.String())
	}
}
