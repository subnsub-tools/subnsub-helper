package main

// primary_ask_test.go — a member the primary had lost comes back to the list:
// the dead connection is given up for a fresh one, and the member asks.

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"subnsubmonitor/transport"

	"tailscale.com/types/key"
)

// silentConn is a connection whose tunnel is gone: nothing comes back.
type silentConn struct {
	mu     sync.Mutex
	asked  int
	closed int
}

func (c *silentConn) hello(ctx context.Context) (string, []string, error) {
	c.mu.Lock()
	c.asked++
	c.mu.Unlock()
	<-ctx.Done()
	return "", nil, ctx.Err()
}

func (c *silentConn) command(ctx context.Context, kind, target, cmd string) (consoleResult, error) {
	<-ctx.Done()
	return consoleResult{}, ctx.Err()
}

func (c *silentConn) Close() { c.mu.Lock(); c.closed++; c.mu.Unlock() }

func cachedConn(agent string) memberConn {
	primaryLinkCache.Lock()
	defer primaryLinkCache.Unlock()
	if e := primaryLinkCache.m[agent]; e != nil {
		return e.conn
	}
	return nil
}

// A connection kept from an earlier round that no longer answers is closed and
// a fresh one is tried in the same round; the others do not wait behind it.
func TestPrimaryRoundRedialsSilent(t *testing.T) {
	f := newPrimaryFixture(t)
	f.primaryOn(t)
	was := primaryReusedWait
	primaryReusedWait = 50 * time.Millisecond
	t.Cleanup(func() { primaryReusedWait = was })
	self := agentID()
	f.command(t, "primary-roster", "", rosterJSON(t,
		rosterMember(self, "This Mac", testPutAddr(t)),
		rosterMember("memberAA", "Member A", testPutAddr(t))))
	sign, err := primarySignKey()
	if err != nil {
		t.Fatal(err)
	}
	var m primaryMember
	for _, e := range readPrimaryRoster() {
		if e.Agent == "memberAA" {
			m = e
		}
	}
	dead := &silentConn{}
	fresh := &fakeMemberConn{agent: "memberAA", caps: []string{transport.CapPut}}
	next := []memberConn{dead, fresh}
	old := primaryDialFor
	dials := 0
	primaryDialFor = func(ctx context.Context, mm primaryMember, s ed25519.PrivateKey) (memberConn, error) {
		dials++
		return next[dials-1], nil
	}
	t.Cleanup(func() { primaryDialFor = old })
	// The earlier round's connection.
	if conn, reused, err := primaryConnFor(context.Background(), m, sign); err != nil || reused || conn != memberConn(dead) {
		t.Fatalf("first connection: %v %v", reused, err)
	}
	primaryRound(context.Background())
	if dead.asked != 1 || dead.closed != 1 {
		t.Fatalf("the silent connection: asked %d, closed %d", dead.asked, dead.closed)
	}
	if dials != 2 || cachedConn("memberAA") != memberConn(fresh) {
		t.Fatalf("no fresh connection in the same round: %d dials", dials)
	}
	pushed := false
	for _, c := range fresh.recorded() {
		pushed = pushed || c.kind == "put-peer" && c.target == self
	}
	if !pushed {
		t.Fatalf("the member was not given the list: %+v", fresh.recorded())
	}
}

// A fresh connection that does not answer is not kept, and a fresh one is
// tried once in a round, not twice.
func TestPrimaryRoundKeepsNoSilent(t *testing.T) {
	f := newPrimaryFixture(t)
	f.primaryOn(t)
	f.command(t, "primary-roster", "", rosterJSON(t, rosterMember("memberAA", "Member A", testPutAddr(t))))
	dials := 0
	old := primaryDialFor
	primaryDialFor = func(ctx context.Context, mm primaryMember, s ed25519.PrivateKey) (memberConn, error) {
		dials++
		return &fakeMemberConn{agent: mm.Agent, helloErr: context.DeadlineExceeded}, nil
	}
	t.Cleanup(func() { primaryDialFor = old })
	primaryRound(context.Background())
	if dials != 1 || cachedConn("memberAA") != nil {
		t.Fatalf("after one round: %d dials, kept %v", dials, cachedConn("memberAA"))
	}
	primaryRound(context.Background())
	if dials != 2 {
		t.Fatalf("after two rounds: %d dials", dials)
	}
}

// A member's ask at the host door wakes a round and gives up the connection
// kept to it; a key that is no member's gets nothing.
func TestPrimarySyncDoor(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	f.primaryOn(t)
	addr, self := testPutAddr(t), testPutAddr(t)
	setDirectAddress(self)
	t.Cleanup(func() { setDirectAddress("") })
	f.command(t, "primary-roster", "", rosterJSON(t, rosterMember("memberAA", "Member A", addr)))
	k := key.NewNode().Public()
	fa := &fakeMemberConn{agent: "memberAA", caps: []string{transport.CapPut, transport.CapHost}, hostKey: k.String()}
	withFakeMembers(t, map[string]*fakeMemberConn{"memberAA": fa})
	primaryRound(context.Background())
	woken := func() bool {
		select {
		case <-primaryWakeCh:
			return true
		default:
			return false
		}
	}
	woken()
	if rec := hostDoor(f, key.NewNode().Public(), http.MethodPost, hostSyncPath, nil); rec.Code != http.StatusForbidden || woken() {
		t.Fatalf("a stranger's ask: %d", rec.Code)
	}
	if rec := hostDoor(f, k, http.MethodGet, hostSyncPath, nil); rec.Code == http.StatusOK || woken() {
		t.Fatalf("a read of the path: %d", rec.Code)
	}
	if rec := hostDoor(f, k, http.MethodPost, hostSyncPath, nil); rec.Code != http.StatusOK || !woken() {
		t.Fatalf("a member's ask: %d %s", rec.Code, rec.Body.String())
	}
	primaryLinkCache.Lock()
	stale := primaryLinkCache.m["memberAA"] != nil && primaryLinkCache.m["memberAA"].stale
	primaryLinkCache.Unlock()
	if !stale {
		t.Fatal("the connection kept to the asker is still the next round's")
	}
	f.command(t, "primary-roster", "", `{"remove":["memberAA"]}`)
	woken()
	if rec := hostDoor(f, k, http.MethodPost, hostSyncPath, nil); rec.Code != http.StatusForbidden || woken() {
		t.Fatalf("after leaving the roster: %d", rec.Code)
	}
}

// The member's side: asked when the tunnel comes up and when the owner opens
// the list, tried again until the primary answers, and not again within the
// gap after it did.
func TestPrimaryAsk(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	waits := primaryAskWaits
	primaryAskWaits = []time.Duration{time.Millisecond, 5 * time.Millisecond, 5 * time.Millisecond, 5 * time.Millisecond}
	road := &fakeHostRoad{items: map[string][]byte{}, names: map[string]string{}, down: true}
	was := hostRoadFor
	dialed := 0
	var dm sync.Mutex
	hostRoadFor = func(addr string) (hostRoad, error) {
		dm.Lock()
		dialed++
		dm.Unlock()
		return road, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() { cancel(); <-done; hostRoadFor, primaryAskWaits = was, waits })
	if res := f.command(t, "host-key", "", `{"a":"`+testPutAddr(t)+`"}`); res.Code != 0 {
		t.Fatalf("host-key: %+v", res)
	}
	go func() { runPrimaryAsk(ctx); close(done) }()
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal(what)
			}
		}
	}
	tries := func() int { dm.Lock(); defer dm.Unlock(); return dialed }
	syncs := func() int { road.mu.Lock(); defer road.mu.Unlock(); return road.syncs }
	until("an ask that went unanswered was not tried again", func() bool { return tries() >= 2 })
	road.mu.Lock()
	road.down = false
	road.mu.Unlock()
	primaryAsk(0)
	until("the primary was not asked", func() bool { return syncs() >= 1 })
	until("the answer was not noted", func() bool {
		primaryAsked.Lock()
		defer primaryAsked.Unlock()
		return !primaryAsked.at.IsZero()
	})
	// Let anything still under way end before counting.
	time.Sleep(50 * time.Millisecond)
	n := syncs()
	got := hostAsk(t, map[string]any{"op": "sync"}, nil)
	if len(got) != 1 || got[0]["ok"] != true || got[0]["primary"] != true {
		t.Fatalf("sync on the socket: %v", got)
	}
	time.Sleep(50 * time.Millisecond)
	if syncs() != n {
		t.Fatal("asked again within the gap")
	}
	primaryAsked.Lock()
	primaryAsked.at = time.Now().Add(-time.Hour)
	primaryAsked.Unlock()
	hostAsk(t, map[string]any{"op": "sync"}, nil)
	until("the owner opened the list and nobody was asked", func() bool { return syncs() == n+1 })
}

// out beginning to run here is told to the primary, once.
func TestPrimaryAskWhenOutBegins(t *testing.T) {
	newPrimaryFixture(t)
	hostReset(t)
	putSeen.Store(false)
	asked := func() bool {
		select {
		case <-primaryAskCh:
			return true
		default:
			return false
		}
	}
	asked()
	hostAsk(t, map[string]any{"op": "peers"}, nil)
	if !asked() {
		t.Fatal("out's first question did not ask the primary")
	}
	hostAsk(t, map[string]any{"op": "peers"}, nil)
	if asked() {
		t.Fatal("asked again for out's second question")
	}
}

// TestE2EPrimaryAfterMemberRestart: the member's tunnel stops and comes back
// at the same address, as it does when its helper restarts or its carrier is
// rebuilt. The round must reach it again (user 2026-12-05: the MacBook Pro
// stayed off m1's list after its tunnel dropped).
func TestE2EPrimaryAfterMemberRestart(t *testing.T) {
	if os.Getenv("MON_E2E") == "" {
		t.Skip("set MON_E2E=1 to run against a real DERP")
	}
	f := newPrimaryFixture(t)
	pub := f.primaryOn(t)
	sign, err := primarySignKey()
	if err != nil {
		t.Fatal(err)
	}
	kid := "a:" + agentID()
	dialPubText, err := primaryDialPubText(kid)
	if err != nil {
		t.Fatal(err)
	}
	dialNode, _ := transport.ParseNodeKey(dialPubText)
	if err := writeDelegatedKeys(delegatedKey{Pub: mustParsePub(t, pub), PubText: pub, Node: dialNode}); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(t.TempDir(), "member-state")
	start := func() *transport.Tailcat {
		tc, err := transport.StartTailcat(transport.TailcatConfig{
			StateDir: state, Port: directPort,
			Allowed: func() []key.NodePublic { return activeDelegateNodes() },
			Handler: f.h,
		})
		if err != nil {
			t.Fatal(err)
		}
		return tc
	}
	tc := start()
	m := primaryMember{Agent: agentID(), Name: "Member", Addr: tc.ConnBlob(), Kid: kid}
	ctx := context.Background()
	if _, _, err := primaryHello(ctx, m, sign); err != nil {
		t.Fatalf("first hello: %v", err)
	}
	tc.Close()
	time.Sleep(3 * time.Second)
	tc = start()
	defer tc.Close()
	if tc.ConnBlob() != m.Addr {
		t.Fatal("the member came back at another address")
	}
	// The connection kept from before is asked first; measured 2026-12-05
	// over the public DERP, it never answered again (20 s), where a fresh
	// one answered in 0.16 s. The round gives it primaryReusedWait.
	began := time.Now()
	if _, _, err := primaryHello(ctx, m, sign); err != nil {
		t.Fatalf("hello after the restart: %v", err)
	}
	t.Logf("the member answered %v after its restart", time.Since(began).Round(time.Millisecond))
}
