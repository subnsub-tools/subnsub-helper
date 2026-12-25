package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"subnsubmonitor/transport"

	"tailscale.com/types/key"
)

// A certificate as the page signs one, by signer, for the machines in scope.
func copyCert(signer ed25519.PrivateKey, id, scope string, iat, exp time.Time) string {
	pub, _, _ := ed25519.GenerateKey(nil)
	nk, _ := key.NewNode().Public().MarshalText()
	c := cloneCert{V: 1, ID: id, SK: base64.StdEncoding.EncodeToString(pub), NK: string(nk),
		IAT: iat.Unix(), EXP: exp.Unix(), Scope: scope, Caps: "sh,pty",
		By: base64.StdEncoding.EncodeToString(signer.Public().(ed25519.PublicKey))}
	c.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(signer, cloneSigningInput(c)))
	return certText(c)
}

func putJSON(p copiesPut) string {
	b, _ := json.Marshal(copiesArgs{Put: &p})
	return string(b)
}

// What the page leaves is held to what a machine would take, and a copy once
// revoked stays revoked.
func TestCopiesPutInto(t *testing.T) {
	_, dash, _ := ed25519.GenerateKey(nil)
	now := time.Unix(1_800_000_000, 0)
	const id = "aaaaaaaaaaaaaaaa"
	cert := copyCert(dash, id, "memberAA,memberBB", now, now.Add(time.Hour))
	bad := func(what string, p copiesPut, why string) {
		t.Helper()
		if _, _, got := copiesPutInto(nil, p, now); got != why {
			t.Errorf("%s: %q, want %q", what, got, why)
		}
	}
	bad("no id", copiesPut{Cert: cert, Agents: []string{"memberAA"}}, "bad-args")
	bad("nobody owed", copiesPut{ID: id, Cert: cert}, "bad-args")
	bad("an id that is no machine's", copiesPut{ID: id, Cert: cert, Agents: []string{"member AA"}}, "bad-args")
	bad("another copy's certificate", copiesPut{ID: "bbbbbbbbbbbbbbbb", Cert: cert, Agents: []string{"memberAA"}}, "bad-clone")
	bad("a copy to admit with no certificate", copiesPut{ID: id, Exp: now.Add(time.Hour).Unix(), Agents: []string{"memberAA"}}, "bad-args")
	bad("only machines the certificate does not name", copiesPut{ID: id, Cert: cert, Agents: []string{"memberCC"}}, "bad-args")
	bad("run out", copiesPut{ID: id, Cert: copyCert(dash, id, "*", now.Add(-2*time.Hour), now.Add(-time.Hour)), Agents: []string{"memberAA"}}, "clone-expired")
	bad("longer than any copy lives", copiesPut{ID: id, Cert: copyCert(dash, id, "*", now, now.Add(30*24*time.Hour)), Agents: []string{"memberAA"}}, "clone-too-long")
	bad("a revocation good for longer than any copy", copiesPut{ID: id, Revoked: true, Exp: now.Add(30 * 24 * time.Hour).Unix(), Agents: []string{"memberAA"}}, "bad-args")
	var c cloneCert
	json.Unmarshal([]byte(cert), &c)
	c.Scope = "*"
	bad("changed after it was signed", copiesPut{ID: id, Cert: certText(c), Agents: []string{"memberAA"}}, "bad-clone")

	list, changed, why := copiesPutInto(nil, copiesPut{ID: id, Cert: cert, Agents: []string{"memberBB", "memberAA", "memberCC", "memberAA"}}, now)
	if why != "" || !changed || len(list) != 1 || !reflect.DeepEqual(list[0].Agents, []string{"memberAA", "memberBB"}) || list[0].Exp != now.Add(time.Hour).Unix() || list[0].Revoked {
		t.Fatalf("taken: %q %+v", why, list)
	}
	// revoked, and told to a machine the certificate never named as well
	// the same word again says nothing new, and starts no round
	if _, changed, why := copiesPutInto(list, copiesPut{ID: id, Cert: cert, Agents: []string{"memberAA"}}, now); why != "" || changed {
		t.Fatalf("the same word again: %q changed=%v", why, changed)
	}
	list, changed, why = copiesPutInto(list, copiesPut{ID: id, Revoked: true, Exp: now.Add(time.Hour).Unix(), Agents: []string{"memberCC"}}, now)
	if why != "" || !changed || len(list) != 1 || !list[0].Revoked || list[0].Cert != cert || !reflect.DeepEqual(list[0].Agents, []string{"memberAA", "memberBB", "memberCC"}) {
		t.Fatalf("revoked: %q %+v", why, list)
	}
	// the certificate again, from a page that has not heard: still revoked
	list, _, why = copiesPutInto(list, copiesPut{ID: id, Cert: cert, Agents: []string{"memberAA"}}, now)
	if why != "" || !list[0].Revoked {
		t.Fatalf("a revoked copy is not admitted again: %q %+v", why, list)
	}
	full := make([]primaryCopy, primaryCopiesMax)
	if _, _, why := copiesPutInto(full, copiesPut{ID: id, Cert: cert, Agents: []string{"memberAA"}}, now); why != "too-many" {
		t.Errorf("past the most kept: %q", why)
	}
	// a revocation in the copy's last minutes, by a browser whose clock is a little behind
	late := copiesPut{ID: id, Revoked: true, Exp: now.Add(-2 * time.Minute).Unix(), Agents: []string{"memberAA"}}
	if _, _, why := copiesPutInto(nil, late, now); why != "" {
		t.Errorf("a revocation within the clocks' slack: %q", why)
	}
	late.Exp = now.Add(-10 * time.Minute).Unix()
	if _, _, why := copiesPutInto(nil, late, now); why != "clone-expired" {
		t.Errorf("and past it: %q", why)
	}

	// what is owed
	one := primaryCopy{ID: id, Agents: []string{"a"}, Done: map[string]string{}}
	if !copyOwed(one, "a") {
		t.Error("a certificate not yet taken is owed")
	}
	one.Done["a"] = "no:clone-not-here"
	if copyOwed(one, "a") {
		t.Error("a certificate refused for good is not offered again")
	}
	one.Revoked = true
	if !copyOwed(one, "a") {
		t.Error("the revocation is owed whatever became of the certificate")
	}
	one.Done["a"] = "unclone"
	if copyOwed(one, "a") {
		t.Error("told once is enough")
	}
}

// copiesConn is a member that answers clone and unclone as told.
type copiesConn struct {
	agent  string
	caps   []string
	answer func(kind, cmd string) (consoleResult, error)
	mu     sync.Mutex
	cmds   []fakeCmd
}

func (c *copiesConn) hello(ctx context.Context) (string, []string, error) {
	return c.agent, c.caps, nil
}

func (c *copiesConn) command(ctx context.Context, kind, target, cmd string) (consoleResult, error) {
	c.mu.Lock()
	c.cmds = append(c.cmds, fakeCmd{kind, target, cmd})
	c.mu.Unlock()
	if c.answer != nil {
		return c.answer(kind, cmd)
	}
	return consoleResult{Code: 0, Out: cmd}, nil
}

func (c *copiesConn) sent() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, x := range c.cmds {
		if x.kind == "clone" || x.kind == "unclone" {
			out = append(out, x.kind)
		}
	}
	return out
}

func copiesDone(t *testing.T, f *primaryFixture) map[string]map[string]string {
	t.Helper()
	res := f.command(t, "primary-copies", "", "")
	if res.Code != 0 {
		t.Fatalf("primary-copies: %+v", res)
	}
	var out struct {
		Copies []struct {
			ID      string            `json:"id"`
			Revoked bool              `json:"revoked"`
			Done    map[string]string `json:"done"`
		} `json:"copies"`
	}
	if err := json.Unmarshal([]byte(res.Out), &out); err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]string{}
	for _, c := range out.Copies {
		got[c.ID] = c.Done
		if got[c.ID] == nil {
			got[c.ID] = map[string]string{}
		}
	}
	return got
}

// The page leaves word of a copy; the round carries the certificate, and
// later the revocation, to each machine owed it and no further.
func TestPrimaryCopiesRound(t *testing.T) {
	t.Setenv("MON_CONSOLE", "1")
	f := newPrimaryFixture(t)
	if err := setDirect(true); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	const id = "cccccccccccccccc"
	self := agentID()
	cert := copyCert(f.priv, id, "*", now, now.Add(time.Hour))
	if res := f.command(t, "primary-copies", "", putJSON(copiesPut{ID: id, Cert: cert, Agents: []string{self}})); res.Error != "not-primary" {
		t.Fatalf("before primary-on: %+v", res)
	}
	f.primaryOn(t)
	f.command(t, "primary-roster", "", rosterJSON(t,
		rosterMember(self, "This Mac", testPutAddr(t)),
		rosterMember("memberAA", "Member A", testPutAddr(t)),
		rosterMember("memberOld", "Old helper", testPutAddr(t)),
		rosterMember("memberOff", "Console off", testPutAddr(t))))
	conns := map[string]*copiesConn{
		"memberAA":  {agent: "memberAA", caps: []string{transport.CapCopies}},
		"memberOld": {agent: "memberOld", caps: []string{transport.CapClone}},
		"memberOff": {agent: "memberOff", caps: []string{transport.CapCopies}, answer: func(kind, cmd string) (consoleResult, error) {
			if kind == "clone" {
				return consoleResult{Code: -1, Error: "console-off"}, nil
			}
			return consoleResult{Code: 0, Out: cmd}, nil
		}},
	}
	oldDial := primaryDialFor
	primaryDialFor = func(ctx context.Context, m primaryMember, s ed25519.PrivateKey) (memberConn, error) {
		if c, ok := conns[m.Agent]; ok {
			return c, nil
		}
		return nil, errors.New("no such member")
	}
	t.Cleanup(func() { primaryDialFor = oldDial; primaryConnsReset() })

	agents := []string{self, "memberAA", "memberOld", "memberOff", "strangerZZ"}
	if res := f.command(t, "primary-copies", "", putJSON(copiesPut{ID: id, Cert: cert, Agents: agents})); res.Code != 0 {
		t.Fatalf("put: %+v", res)
	}
	sign, _ := primarySignKey()
	round := func() { primaryCopiesRound(context.Background(), sign, readPrimaryRoster()) }
	round()
	if got := conns["memberAA"].cmds; len(got) != 1 || got[0].kind != "clone" || got[0].cmd != cert {
		t.Fatalf("a member is sent the certificate as it was signed: %+v", got)
	}
	if got := conns["memberOld"].sent(); len(got) != 0 {
		t.Fatalf("a helper from before takes these from a browser alone: %v", got)
	}
	if _, ok := cloneForNode(func() key.NodePublic { c, _ := parseCloneCert(cert); n, _ := exactNodeKey(c.NK); return n }(), self, time.Now()); !ok {
		t.Fatal("this machine admits it in process")
	}
	done := copiesDone(t, f)[id]
	if !reflect.DeepEqual(done, map[string]string{self: "clone", "memberAA": "clone"}) {
		t.Fatalf("who has it: %v", done)
	}
	round()
	if got := conns["memberAA"].sent(); len(got) != 1 {
		t.Fatalf("admitted once is enough: %v", got)
	}
	if got := conns["memberOff"].sent(); !reflect.DeepEqual(got, []string{"clone", "clone"}) {
		t.Fatalf("a machine whose console is off is asked again: %v", got)
	}

	// revoked: every machine is told, the one that never took it too
	if res := f.command(t, "primary-copies", "", putJSON(copiesPut{ID: id, Revoked: true, Exp: now.Add(time.Hour).Unix(), Agents: agents})); res.Code != 0 {
		t.Fatalf("revoke: %+v", res)
	}
	round()
	if got := conns["memberAA"].cmds; len(got) != 2 || got[1].kind != "unclone" || got[1].cmd != id {
		t.Fatalf("the revocation goes by the copy's id: %+v", got)
	}
	if got := conns["memberOff"].sent(); got[len(got)-1] != "unclone" {
		t.Fatalf("told of the revocation whatever became of the certificate: %v", got)
	}
	if !revokedClones(time.Now())[id] {
		t.Fatal("this machine keeps the revocation")
	}
	done = copiesDone(t, f)[id]
	if !reflect.DeepEqual(done, map[string]string{self: "unclone", "memberAA": "unclone", "memberOff": "unclone"}) {
		t.Fatalf("who has been told: %v", done)
	}
	before := len(conns["memberAA"].cmds)
	round()
	if len(conns["memberAA"].cmds) != before {
		t.Fatal("told once is enough")
	}

	// a certificate a machine refuses for good is not carried round after round
	const id2 = "dddddddddddddddd"
	conns["memberAA"].answer = func(kind, cmd string) (consoleResult, error) {
		return consoleResult{Code: -1, Error: "clone-revoked"}, nil
	}
	cert2 := copyCert(f.priv, id2, "memberAA", now, now.Add(time.Hour))
	if res := f.command(t, "primary-copies", "", putJSON(copiesPut{ID: id2, Cert: cert2, Agents: []string{"memberAA"}})); res.Code != 0 {
		t.Fatalf("put 2: %+v", res)
	}
	round()
	round()
	if n := len(conns["memberAA"].cmds) - before; n != 1 {
		t.Fatalf("refused for good, offered once: %d", n)
	}
	if got := copiesDone(t, f)[id2]["memberAA"]; got != "no:clone-revoked" {
		t.Fatalf("and said so: %q", got)
	}

	// past its expiry a copy is let go
	primaryFileMu.Lock()
	list, _ := primaryCopiesLoad(time.Now().Add(2 * time.Hour))
	primaryFileMu.Unlock()
	if len(list) != 0 {
		t.Fatalf("kept past the expiry: %+v", list)
	}
}

// A member takes clone and unclone under the primary's signature, and still
// admits only a certificate a key pinned there signed.
func TestCopiesUnderThePrimarysSignature(t *testing.T) {
	scratchHome(t)
	t.Setenv("MON_CONSOLE", "1")
	f := newCloneFixture(t, true)
	if err := setDirect(true); err != nil {
		t.Fatal(err)
	}
	primPub, primPriv, _ := ed25519.GenerateKey(nil)
	tr := trust{keys: []ed25519.PublicKey{f.dashPub}, sealed: true, delegated: []ed25519.PublicKey{primPub}}
	agent := agentID()
	now := time.Now()
	for kind, want := range map[string]string{"clone": "", "unclone": "", "sh": "not-delegated", "primary-copies": "not-delegated", "delegate": "not-delegated"} {
		c := signedCmd(t, primPriv, agent, consoleCmd{ID: "cp-" + kind + "-" + primaryCmdID(), Kind: kind, Cmd: "x"})
		if got := verifyCommand(c, agent, tr, now); got != want {
			t.Errorf("%s under the primary's signature: %q, want %q", kind, got, want)
		}
	}
	for _, kind := range []string{"clone", "unclone", "primary-copies"} {
		if got := mailboxRefusal(consoleCmd{Kind: kind}); got != "tunnel-only" {
			t.Errorf("%s through the relay: %q", kind, got)
		}
	}
	// The primary's own key signs no certificate that counts: it is not pinned.
	forged := copyCert(primPriv, "eeeeeeeeeeeeeeee", "*", now, now.Add(time.Hour))
	if r := runClone(consoleCmd{ID: "f1", Kind: "clone", Cmd: forged}); r.Error != "clone-untrusted" {
		t.Fatalf("a certificate the primary signed itself: %+v", r)
	}
	good := copyCert(f.dashPriv, "ffffffffffffffff", "*", now, now.Add(time.Hour))
	if r := runClone(consoleCmd{ID: "g1", Kind: "clone", Cmd: good}); r.Code != 0 {
		t.Fatalf("a certificate the pinned key signed: %+v", r)
	}
	if r := runUnclone(consoleCmd{ID: "g2", Kind: "unclone", Cmd: "ffffffffffffffff"}); r.Code != 0 {
		t.Fatalf("unclone: %+v", r)
	}
	// and carried again after the revocation, it stays out
	if r := runClone(consoleCmd{ID: "g3", Kind: "clone", Cmd: good}); r.Error != "clone-revoked" {
		t.Fatalf("a revoked copy carried again: %+v", r)
	}
	// The primary's word cannot fill the tombstones with copies never held
	// here; a copy held here, and a pinned key's word, are always recorded.
	// (one stands already: the copy revoked above)
	for i := 0; i < clonesRevokedSpare-1; i++ {
		if _, err := revokeCloneAs(fmt.Sprintf("%016x", 0xabc000+i), agent, now, true); err != nil {
			t.Fatalf("stone %d: %v", i, err)
		}
	}
	if r := runUnclone(consoleCmd{ID: "h1", Kind: "unclone", Cmd: "1111111111111111"}); r.Error != "clone-failed" {
		t.Fatalf("one more for a copy never held, on the primary's word: %+v", r)
	}
	if r := runUnclone(signedCmd(t, f.dashPriv, agent, consoleCmd{ID: "h2-" + primaryCmdID(), Kind: "unclone", Cmd: "1111111111111111"})); r.Code != 0 {
		t.Fatalf("the same on a pinned key's word: %+v", r)
	}
	held := copyCert(f.dashPriv, "2222222222222222", "*", now, now.Add(time.Hour))
	if r := runClone(consoleCmd{ID: "h3", Kind: "clone", Cmd: held}); r.Code != 0 {
		t.Fatalf("enrol: %+v", r)
	}
	if r := runUnclone(consoleCmd{ID: "h4", Kind: "unclone", Cmd: "2222222222222222"}); r.Code != 0 || !revokedClones(time.Now())["2222222222222222"] {
		t.Fatalf("a copy held here is always revoked: %+v", r)
	}
	caps := directCaps()
	if !capsHas(caps, transport.CapCopies) {
		t.Errorf("the hello says copies: %v", caps)
	}
}

// The roster follows the room's names, and takes a quiet member's address
// from its card.
func TestPrimaryRosterTending(t *testing.T) {
	f := newPrimaryFixture(t)
	f.primaryOn(t)
	self := agentID()
	addrA, addrB, addrNew := testPutAddr(t), testPutAddr(t), testPutAddr(t)
	f.command(t, "primary-roster", "", rosterJSON(t,
		rosterMember(self, "This Mac", testPutAddr(t)),
		rosterMember("memberAA", "m", addrA),
		rosterMember("memberBB", "b", addrB)))
	names := func() []string {
		var out []string
		for _, m := range readPrimaryRoster() {
			out = append(out, m.Agent+"="+m.Name)
		}
		sort.Strings(out)
		return out
	}
	if primaryRosterNames(map[string]string{"memberAA": "m", "memberBB": "", "strangerZZ": "z"}) {
		t.Fatal("nothing to change")
	}
	if !primaryRosterNames(map[string]string{"memberAA": "m-2", "memberBB": "bad\x07name"}) {
		t.Fatal("the room's name is taken")
	}
	want := []string{"memberAA=m-2", "memberBB=b", self + "=This Mac"}
	sort.Strings(want)
	if got := names(); !reflect.DeepEqual(got, want) {
		t.Fatalf("names: %v, want %v", got, want)
	}
	for _, m := range readPrimaryRoster() {
		if m.Agent == "memberAA" && (m.Kid != "a:memberAA" || m.Addr != addrA) {
			t.Fatalf("only the name moves: %+v", m)
		}
	}

	card := map[string]string{"memberAA": addrNew, "memberBB": "not an address"}
	at := func(agent string) string { return card[agent] }
	if primaryRosterAddrs(nil, at) {
		t.Fatal("a member that answers keeps its address")
	}
	if primaryRosterAddrs(map[string]string{"memberBB": addrB, self: "x", "strangerZZ": "y"}, at) {
		t.Fatal("no card, or one that names no address a tunnel has: nothing changes")
	}
	if primaryRosterAddrs(map[string]string{"memberAA": testPutAddr(t)}, at) {
		t.Fatal("the address tried is not the roster's any more: the one written meanwhile stands")
	}
	if !primaryRosterAddrs(map[string]string{"memberAA": addrA, "memberBB": addrB}, at) {
		t.Fatal("a quiet member is tried where its card says")
	}
	for _, m := range readPrimaryRoster() {
		switch m.Agent {
		case "memberAA":
			if m.Addr != addrNew || m.Name != "m-2" || m.Kid != "a:memberAA" {
				t.Fatalf("memberAA: %+v", m)
			}
		case "memberBB":
			if m.Addr != addrB {
				t.Fatalf("memberBB: %+v", m)
			}
		}
	}
	if primaryRosterAddrs(map[string]string{"memberAA": addrNew}, at) {
		t.Fatal("simply off: the same address, nothing changes")
	}
}
