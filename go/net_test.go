package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/types/key"
)

// netReset forgets the network held in memory, for a test's fresh home.
func netReset() {
	netState.Lock()
	netState.loaded, netState.held, netState.world = false, netHeld{}, netWorld{}
	netState.synced, netState.absent, netState.told = time.Time{}, time.Time{}, false
	netState.applied, netState.nudged = 0, 0
	netState.Unlock()
	netHintSeq.Store(-1)
	netNudge.Store(-1)
	relayClock.Store(0)
	meshState.Lock()
	meshState.net, meshState.netOn = nil, false
	meshState.Unlock()
	putState.Lock()
	putState.net, putState.netOn = nil, false
	putState.Unlock()
}

// netDev is one of the owner's devices: a key that signs policies and
// vouchers.
type netDev struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newNetDev() netDev {
	pub, priv, _ := ed25519.GenerateKey(nil)
	return netDev{pub, priv}
}

func (d netDev) env(version string, doc any) netEnvelope {
	b, _ := json.Marshal(doc)
	sig := ed25519.Sign(d.priv, []byte(version+"\n"+string(b)))
	return netEnvelope{Doc: string(b), By: b64(d.pub), Sig: base64.StdEncoding.EncodeToString(sig)}
}

func (d netDev) policy(p netPolicy) *netEnvelope {
	p.V = 1
	e := d.env(netSigVersion, p)
	return &e
}

// judge takes this device's signature and no other's.
func (d netDev) judge() func(ed25519.PublicKey, json.RawMessage) bool {
	return func(k ed25519.PublicKey, _ json.RawMessage) bool { return k.Equal(d.pub) }
}

// netBox is one of the owner's computers as the others see it.
type netBox struct {
	agent string
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
}

func newNetBox(agent string) netBox {
	pub, priv, _ := ed25519.GenerateKey(nil)
	return netBox{agent, pub, priv}
}

func netNodeText() string {
	t, _ := key.NewNode().Public().MarshalText()
	return string(t)
}

// card is this computer's card with a fresh dial key for each of peers.
func (m netBox) card(at int64, carry bool, peers ...string) netSigned {
	c := netCard{V: 1, Agent: m.agent, Name: "the " + m.agent, At: at, Carry: carry, Keys: map[string]string{}}
	for _, p := range peers {
		c.Keys[p] = netNodeText()
	}
	doc, _ := json.Marshal(c)
	sig := ed25519.Sign(m.priv, append([]byte(cardSigVersion+"\n"), doc...))
	return netSigned{Doc: string(doc), Sig: base64.StdEncoding.EncodeToString(sig)}
}

func netJoinFor(v ed25519.PrivateKey, m netBox) netJoin {
	mk := b64(m.pub)
	return netJoin{K: b64(v.Public().(ed25519.PublicKey)), Agent: m.agent, M: mk,
		Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(v, joinSigningInput(m.agent, mk)))}
}

func entryFor(list []meshPeer, agent string) (meshPeer, bool) {
	i := slices.IndexFunc(list, func(p meshPeer) bool { return p.Agent == agent })
	if i < 0 {
		return meshPeer{}, false
	}
	return list[i], true
}

func TestNetEntriesFollowTheRules(t *testing.T) {
	dev := newNetDev()
	a, b, c, d, e := newNetBox("box-a"), newNetBox("box-b"), newNetBox("box-c"), newNetBox("box-d"), newNetBox("box-e")
	all := []string{"box-a", "box-b", "box-c", "box-d", "box-e"}
	h := &netHeld{}
	bundle := netBundle{Seq: 7, Policy: dev.policy(netPolicy{
		Rev:     1,
		Members: map[string]string{a.agent: b64(a.pub), b.agent: b64(b.pub), c.agent: b64(c.pub), d.agent: b64(d.pub), e.agent: b64(e.pub)},
		Tags:    map[string][]string{b.agent: {"srv"}, d.agent: {"srv"}},
		Rules:   []netRule{{From: "box-a", To: "tag:srv", Svc: []string{"tcp:8080", "ssh"}}},
		Roads:   map[string][]string{"box-a>box-b": {"box-c"}},
	})}
	for _, m := range []netBox{a, b, c, d, e} {
		bundle.Cards = append(bundle.Cards, m.card(100, false, all...))
	}
	// The card names a key for its own id too; a card may not.
	if netMerge(h, bundle, dev.judge()) != true {
		t.Fatal("nothing was taken")
	}
	w := netRead(h, dev.judge())
	if !w.live || len(w.members) != 5 {
		t.Fatalf("live %v, %d members", w.live, len(w.members))
	}
	if len(w.cards) != 0 {
		t.Fatalf("a card naming a key for its own id was taken: %d", len(w.cards))
	}
	bundle.Cards = nil
	for _, m := range []netBox{a, b, c, d, e} {
		var peers []string
		for _, p := range all {
			if p != m.agent {
				peers = append(peers, p)
			}
		}
		bundle.Cards = append(bundle.Cards, m.card(101, false, peers...))
	}
	netMerge(h, bundle, dev.judge())
	w = netRead(h, dev.judge())
	if len(w.cards) != 5 {
		t.Fatalf("%d cards", len(w.cards))
	}

	onB := netEntries(w, "box-b")
	if len(onB) != 3 {
		t.Fatalf("box-b holds %d entries, want a, c and d", len(onB))
	}
	fromA, _ := entryFor(onB, "box-a")
	if strings.Join(fromA.In, ",") != "ssh,tcp:8080" || !fromA.net || fromA.ID != b64(a.pub) || fromA.Name != "the box-a" {
		t.Errorf("box-b's entry for box-a: %+v", fromA)
	}
	if p, _ := entryFor(onB, "box-c"); len(p.In) != 0 {
		t.Errorf("box-b gives the helper in between something: %v", p.In)
	}
	onC := netEntries(w, "box-c")
	if p, ok := entryFor(onC, "box-a"); !ok || strings.Join(p.In, ",") != meshSvcCarry {
		t.Errorf("the helper in between does not carry for box-a: %+v", p)
	}
	if p, ok := entryFor(onC, "box-b"); !ok || len(p.In) != 0 {
		t.Errorf("the helper in between and the far end: %+v", p)
	}
	onA := netEntries(w, "box-a")
	if p, ok := entryFor(onA, "box-b"); !ok || strings.Join(p.Via, ",") != "box-c" || len(p.In) != 0 {
		t.Errorf("box-a's entry for box-b: %+v", p)
	}
	if p, ok := entryFor(onA, "box-d"); !ok || len(p.Via) != 0 {
		t.Errorf("box-a's entry for box-d: %+v", p)
	}
	if got := netEntries(w, "box-e"); got != nil {
		t.Errorf("a computer no rule names holds %d entries", len(got))
	}
	if got := netEntries(w, "box-z"); got != nil {
		t.Errorf("a computer that is not in the network holds %d entries", len(got))
	}

	// A computer that says it carries is held by everyone a rule names.
	bundle.Cards = []netSigned{e.card(102, true, "box-a", "box-b", "box-c", "box-d")}
	netMerge(h, bundle, dev.judge())
	w = netRead(h, dev.judge())
	if got := netEntries(w, "box-e"); len(got) != 4 {
		t.Errorf("a carrying computer holds %d entries, want 4", len(got))
	}
	if _, ok := entryFor(netEntries(w, "box-a"), "box-e"); !ok {
		t.Error("box-a does not hold the carrying computer")
	}

	// Nothing counts once the device's key does not.
	if got := netEntries(netRead(h, newNetDev().judge()), "box-b"); got != nil {
		t.Errorf("%d entries stand on a key that is not the owner's", len(got))
	}
}

func TestNetJoinUnderAVoucher(t *testing.T) {
	dev, other := newNetDev(), newNetDev()
	_, seed, _ := ed25519.GenerateKey(nil)
	vk := b64(seed.Public().(ed25519.PublicKey))
	old, fresh, thief := newNetBox("box-old"), newNetBox("box-new"), newNetBox("box-bad")
	policy := func(rev int64, edit func(*netPolicy)) *netEnvelope {
		p := netPolicy{Rev: rev, Members: map[string]string{old.agent: b64(old.pub)},
			Rules: []netRule{{From: "tag:lab", To: "box-old", Svc: []string{"ssh"}}}}
		if edit != nil {
			edit(&p)
		}
		return dev.policy(p)
	}
	voucher := dev.env(voucherSigVersion, netVoucher{V: 1, K: vk, Name: "Lab box", Tags: []string{"lab"}, Exp: time.Now().Unix() + 3600})
	h := &netHeld{}
	b := netBundle{Seq: 1, Policy: policy(1, nil), Vouchers: []netEnvelope{voucher},
		Joins: []netJoin{netJoinFor(seed, fresh)},
		Cards: []netSigned{fresh.card(5, false, "box-old"), old.card(5, false, "box-new")}}
	netMerge(h, b, dev.judge())
	w := netRead(h, dev.judge())
	m, in := w.members["box-new"]
	if !in || m.Key != b64(fresh.pub) || strings.Join(m.Tags, ",") != "lab" || m.Name != "Lab box" {
		t.Fatalf("the joined computer: %+v (in %v)", m, in)
	}
	if p, ok := entryFor(netEntries(w, "box-old"), "box-new"); !ok || strings.Join(p.In, ",") != "ssh" {
		t.Fatalf("the rule by tag does not reach the joined computer: %+v", p)
	}

	// The same voucher shown with another computer under it: the first stays.
	b2 := b
	b2.Seq, b2.Joins = 2, []netJoin{netJoinFor(seed, thief)}
	netMerge(h, b2, dev.judge())
	w = netRead(h, dev.judge())
	if _, in := w.members["box-bad"]; in {
		t.Fatal("a second computer came in under a voucher already used")
	}
	b.Seq = 3
	netMerge(h, b, dev.judge())
	if _, in := netRead(h, dev.judge()).members["box-new"]; !in {
		t.Fatal("the first computer is not back when the relay shows it again")
	}

	// A voucher signed by a key that is not the owner's lets nobody in.
	_, seed2, _ := ed25519.GenerateKey(nil)
	forged := other.env(voucherSigVersion, netVoucher{V: 1, K: b64(seed2.Public().(ed25519.PublicKey)), Exp: time.Now().Unix() + 3600})
	b3 := b
	b3.Seq, b3.Vouchers, b3.Joins = 4, append([]netEnvelope{forged}, b.Vouchers...), append([]netJoin{netJoinFor(seed2, thief)}, b.Joins...)
	netMerge(h, b3, dev.judge())
	if _, in := netRead(h, dev.judge()).members["box-bad"]; in {
		t.Fatal("a voucher nobody of the owner's signed let a computer in")
	}

	// A second voucher of the owner's does not hand a machine id to another
	// key, whichever join the relay shows.
	second := dev.env(voucherSigVersion, netVoucher{V: 1, K: b64(seed2.Public().(ed25519.PublicKey)), Tags: []string{"lab"}, Exp: time.Now().Unix() + 3600})
	imposter := netBox{agent: "box-new", pub: thief.pub, priv: thief.priv}
	b4 := b
	b4.Seq, b4.Vouchers, b4.Joins = 40, []netEnvelope{second}, []netJoin{netJoinFor(seed2, imposter)}
	netMerge(h, b4, dev.judge())
	if m, in := netRead(h, dev.judge()).members["box-new"]; in {
		t.Fatalf("a machine id went to another key under a second voucher: %+v", m)
	}
	b.Seq = 41
	netMerge(h, b, dev.judge())
	if m := netRead(h, dev.judge()).members["box-new"]; m.Key != b64(fresh.pub) {
		t.Fatal("the id is not with its first key")
	}

	// A join first seen after its voucher ran out is not taken.
	_, seed3, _ := ed25519.GenerateKey(nil)
	late := newNetBox("box-late")
	stale := dev.env(voucherSigVersion, netVoucher{V: 1, K: b64(seed3.Public().(ed25519.PublicKey)), Exp: time.Now().Unix() - 3600})
	b5 := b
	b5.Seq, b5.Vouchers, b5.Joins = 42, append([]netEnvelope{stale}, b.Vouchers...), append([]netJoin{netJoinFor(seed3, late)}, b.Joins...)
	netMerge(h, b5, dev.judge())
	if _, in := netRead(h, dev.judge()).members["box-late"]; in {
		t.Fatal("a computer came in under a voucher that had run out")
	}
	if _, in := netRead(h, dev.judge()).members["box-new"]; !in {
		t.Fatal("a join seen while its voucher was good did not outlast it")
	}

	// Taken back by the policy: the voucher, or the computer.
	b.Seq, b.Policy = 5, policy(2, func(p *netPolicy) { p.Void = []string{vk} })
	netMerge(h, b, dev.judge())
	if _, in := netRead(h, dev.judge()).members["box-new"]; in {
		t.Fatal("a voided voucher still counts")
	}
	b.Seq, b.Policy = 6, policy(3, func(p *netPolicy) { p.Out = []string{"box-new"} })
	netMerge(h, b, dev.judge())
	if _, in := netRead(h, dev.judge()).members["box-new"]; in {
		t.Fatal("a computer the policy took out is in")
	}
	// And gone from the relay's list, gone from here.
	b.Seq, b.Policy, b.Vouchers, b.Joins = 7, policy(4, nil), nil, nil
	netMerge(h, b, dev.judge())
	if len(h.Vouchers) != 0 || len(h.Joins) != 0 {
		t.Fatalf("held %d vouchers and %d joins the relay no longer lists", len(h.Vouchers), len(h.Joins))
	}
}

func TestNetPolicyOnlyEverNewer(t *testing.T) {
	dev, other := newNetDev(), newNetDev()
	a := newNetBox("box-a")
	mk := func(d netDev, rev int64) *netEnvelope {
		return d.policy(netPolicy{Rev: rev, Members: map[string]string{a.agent: b64(a.pub)}})
	}
	h := &netHeld{}
	netMerge(h, netBundle{Seq: 1, Policy: mk(dev, 2)}, dev.judge())
	if h.Rev != 2 {
		t.Fatalf("rev %d", h.Rev)
	}
	netMerge(h, netBundle{Seq: 2, Policy: mk(dev, 1)}, dev.judge())
	netMerge(h, netBundle{Seq: 3, Policy: mk(other, 9)}, dev.judge())
	bent := *mk(dev, 9)
	bent.Doc = strings.Replace(bent.Doc, "\"rev\":9", "\"rev\":10", 1)
	netMerge(h, netBundle{Seq: 4, Policy: &bent}, dev.judge())
	// The relay forgetting it is not this computer forgetting it.
	netMerge(h, netBundle{Seq: 5}, dev.judge())
	if w := netRead(h, dev.judge()); w.rev != 2 || !w.live {
		t.Fatalf("held rev %d (live %v), want the one policy that was newer and the owner's", w.rev, w.live)
	}
	for _, bad := range []netPolicy{
		{V: 1, Rev: 0},
		{V: 2, Rev: 1},
		{V: 1, Rev: 1, Rules: []netRule{{From: "box-a", To: "*", Svc: []string{"carry"}}}},
		{V: 1, Rev: 1, Rules: []netRule{{From: "tag:Bad Tag", To: "*", Svc: []string{"ssh"}}}},
		{V: 1, Rev: 1, Rules: []netRule{{From: "*", To: "*"}}},
		{V: 1, Rev: 1, Members: map[string]string{"box-a": "nokey"}},
		{V: 1, Rev: 1, Roads: map[string][]string{"box-a>box-a": nil}},
		{V: 1, Rev: 1, Roads: map[string][]string{"box-a>box-b": {"box-b"}}},
	} {
		doc, _ := json.Marshal(bad)
		if _, ok := netParsePolicy(doc); ok {
			t.Errorf("a policy out of shape was read: %s", doc)
		}
	}
}

func TestNetCardsNewestAndOwn(t *testing.T) {
	dev := newNetDev()
	a, b := newNetBox("box-a"), newNetBox("box-b")
	h := &netHeld{}
	pol := dev.policy(netPolicy{Rev: 1, Members: map[string]string{a.agent: b64(a.pub), b.agent: b64(b.pub)}})
	newer := a.card(20, false, "box-b")
	netMerge(h, netBundle{Seq: 1, Policy: pol, Cards: []netSigned{newer}}, dev.judge())
	netMerge(h, netBundle{Seq: 2, Policy: pol, Cards: []netSigned{a.card(10, false, "box-b")}}, dev.judge())
	// box-b signing a card that says it is box-a.
	lie := netBox{agent: "box-a", pub: b.pub, priv: b.priv}.card(30, false, "box-b")
	netMerge(h, netBundle{Seq: 3, Policy: pol, Cards: []netSigned{lie}}, dev.judge())
	if len(h.Cards) != 1 || h.Cards[0].Doc != newer.Doc {
		t.Fatalf("held cards: %+v", h.Cards)
	}
}

func TestNetSignerWithAndWithoutAPasskey(t *testing.T) {
	passkeyHome(t)
	plain, _, _ := ed25519.GenerateKey(nil)
	stranger, _, _ := ed25519.GenerateKey(nil)
	if err := trustKey(b64(plain)); err != nil {
		t.Fatal(err)
	}
	if netSignerOK(plain, nil) || netSignerOK(stranger, nil) || netRooted() {
		t.Fatal("with no passkey pinned, somebody signed the network for the owner")
	}
	p := newP256Passkey(t, elliptic.P256())
	if err := pinPasskey(p.line); err != nil {
		t.Fatal(err)
	}
	if netSignerOK(plain, nil) {
		t.Fatal("with a passkey pinned, a key no passkey vouched for signed for the owner")
	}
	vouched, _ := enrolled(t, p, "net-e1")
	if !netSignerOK(vouched, nil) {
		t.Fatal("a key the passkey vouched for does not sign for the owner")
	}
	// A device this machine has never seen, with its enrolment beside it.
	fresh, _, _ := ed25519.GenerateKey(nil)
	cert, _ := json.Marshal(enrollWith(t, p, fresh, "", goodAssertion()))
	if !netSignerOK(fresh, cert) {
		t.Fatal("an enrolment under the pinned passkey was not taken")
	}
	if netSignerOK(stranger, cert) {
		t.Fatal("an enrolment vouched for a key it does not name")
	}
	q := newP256Passkey(t, elliptic.P256())
	foreign, _ := json.Marshal(enrollWith(t, q, stranger, "", goodAssertion()))
	if netSignerOK(stranger, foreign) {
		t.Fatal("an enrolment under a passkey that is not pinned was taken")
	}
}

func TestMachineSignsAndJoins(t *testing.T) {
	f := newMeshFixture(t)
	_ = f
	req, _ := http.NewRequest(http.MethodPost, "https://relay.example/monitor/net?agent=x", nil)
	body := []byte(`{"have":0}`)
	relaySign(req, agentID(), body)
	pub := exactKey(req.Header.Get(relayKeyHeader))
	sig, _ := base64.StdEncoding.DecodeString(req.Header.Get(relaySigHeader))
	at, nonce := req.Header.Get(relayAtHeader), req.Header.Get(relayNonceHeader)
	if pub == nil || b64(pub) != machinePublic() || req.Header.Get(relayAgentHeader) != agentID() {
		t.Fatalf("headers: %v", req.Header)
	}
	if !ed25519.Verify(pub, machineSigningInput("net", agentID(), at, nonce, body), sig) || len(nonce) < 16 {
		t.Fatal("the signature is not over the leg, the id, the time, the nonce and the body")
	}
	if ed25519.Verify(pub, machineSigningInput("push", agentID(), at, nonce, body), sig) {
		t.Fatal("a signature for one leg counts on another")
	}
	// A clock two hours behind the relay's signs by the relay's.
	noteRelayNow(time.Now().Unix() + 7200)
	relaySign(req, agentID(), body)
	if req.Header.Get(relayNonceHeader) == nonce {
		t.Fatal("two requests carry the same nonce")
	}
	n, _ := strconv.ParseInt(req.Header.Get(relayAtHeader), 10, 64)
	if d := n - time.Now().Unix(); d < 7190 || d > 7210 {
		t.Fatalf("signed %d seconds from this clock, want the relay's", d)
	}
	noteRelayNow(time.Now().Unix() + 5)
	if relayClock.Load() != 0 {
		t.Fatal("a few seconds apart was taken for a clock that is off")
	}

	// The install line's seed: one join, and the seed is gone.
	if _, ok := loadJoin(); ok {
		t.Fatal("a join with no seed")
	}
	_, v, _ := ed25519.GenerateKey(nil)
	seedPath := meshPath(joinSeedFile)
	if err := os.WriteFile(seedPath, []byte(base64.RawURLEncoding.EncodeToString(v.Seed())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	takeJoinSeed()
	j, ok := loadJoin()
	if !ok || j.K != b64(v.Public().(ed25519.PublicKey)) || j.M != machinePublic() || j.Agent != agentID() {
		t.Fatalf("join %+v (ok %v)", j, ok)
	}
	if _, err := os.Stat(seedPath); !os.IsNotExist(err) {
		t.Fatal("the seed is still on disk after it signed")
	}
	os.WriteFile(seedPath, []byte("not a seed\n"), 0o600)
	takeJoinSeed()
	if _, err := os.Stat(seedPath); !os.IsNotExist(err) {
		t.Fatal("a seed that cannot be read was kept")
	}
	if _, ok := loadJoin(); !ok {
		t.Fatal("a bad seed took the join away")
	}
}

// fakeNetRelay keeps what one machine hands in and answers a bundle.
type fakeNetRelay struct {
	mu     sync.Mutex
	bundle netBundle
	cards  map[string]netSigned
	joins  []netJoin
	asks   []netAsk
	bad    int
}

func (r *fakeNetRelay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	agent := req.URL.Query().Get("agent")
	pub := exactKey(req.Header.Get(relayKeyHeader))
	sig, _ := base64.StdEncoding.DecodeString(req.Header.Get(relaySigHeader))
	r.mu.Lock()
	defer r.mu.Unlock()
	if pub == nil || req.Header.Get(relayAgentHeader) != agent ||
		!ed25519.Verify(pub, machineSigningInput("net", agent, req.Header.Get(relayAtHeader), req.Header.Get(relayNonceHeader), body), sig) {
		r.bad++
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var ask netAsk
	json.Unmarshal(body, &ask)
	r.asks = append(r.asks, ask)
	moved := false
	if ask.Card != nil {
		r.cards[agent], moved = *ask.Card, true
	}
	if ask.Join != nil {
		r.joins, moved = append(r.joins, *ask.Join), true
	}
	if moved {
		r.bundle.Seq++
	}
	out := r.bundle
	if c, ok := r.cards[agent]; ok {
		at, _ := netParseCard([]byte(c.Doc))
		out.CardAt = at.At
	}
	if !moved && ask.Have == out.Seq {
		json.NewEncoder(w).Encode(netBundle{Seq: out.Seq, Same: true, CardAt: out.CardAt})
		return
	}
	out.Cards = append([]netSigned(nil), r.bundle.Cards...)
	for _, c := range r.cards {
		out.Cards = append(out.Cards, c)
	}
	out.Joins = append(append([]netJoin(nil), r.bundle.Joins...), r.joins...)
	json.NewEncoder(w).Encode(out)
}

// An answer the line cut short is a failure to ask again after, not a relay
// that keeps no network, which is left alone for an hour.
func TestNetPostCutShortIsNoRelaysAnswer(t *testing.T) {
	newMeshFixture(t)
	netReset()
	t.Cleanup(netReset)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "1000")
		io.WriteString(w, `{"seq":`)
	}))
	defer srv.Close()
	if _, _, err := netPost(srv.Client(), srv.URL, "token", agentID(), netAsk{}); err == nil || err == errNoRelayNet {
		t.Fatalf("an answer cut short: %v", err)
	}
}

func TestNetSyncPutsTheRulesInForce(t *testing.T) {
	newMeshFixture(t)
	netReset()
	t.Cleanup(netReset)
	// A passkey pinned here, and a device it vouched for.
	pk := newP256Passkey(t, elliptic.P256())
	if err := pinPasskey(pk.line); err != nil {
		t.Fatal(err)
	}
	dpub, dpriv := enrolled(t, pk, "net-dev")
	dev := netDev{dpub, dpriv}
	self := agentID()
	peer := newNetBox("box-peer")
	relay := &fakeNetRelay{cards: map[string]netSigned{}}
	// The first policy a machine takes from the relay is in force as far as
	// the passkey's approval lets it be.
	okay := netApprove(t, pk, netOkSet{N: 1, Members: map[string]string{self: machinePublic(), peer.agent: b64(peer.pub)},
		Rules: []netRule{{From: peer.agent, To: self, Svc: []string{"ssh"}}}}, goodAssertion())
	relay.bundle = netBundle{Seq: 40, Policy: dev.policy(netPolicy{
		Rev:     1,
		Members: map[string]string{self: machinePublic(), peer.agent: b64(peer.pub)},
		Rules:   []netRule{{From: peer.agent, To: self, Svc: []string{"ssh"}}},
		Ok:      okay,
	}), Cards: []netSigned{peer.card(time.Now().Unix(), false, self)}}
	srv := httptest.NewServer(relay)
	defer srv.Close()

	// A page's entry from before, which the network replaces.
	if meshNetHeld() {
		t.Fatal("a network is held before any was fetched")
	}
	if err := netSync(srv.Client(), srv.URL, "token", true); err != nil {
		t.Fatal(err)
	}
	if relay.bad != 0 {
		t.Fatalf("%d requests were not under this machine's key", relay.bad)
	}
	list := meshPeers()
	p, ok := entryFor(list, peer.agent)
	if !ok || len(list) != 1 || strings.Join(p.In, ",") != "ssh" || !p.net || !p.live() {
		t.Fatalf("entries in force: %+v", list)
	}
	if v := netViewNow(); v.Rev != 1 || !v.Member || v.Print == "" {
		t.Fatalf("view %+v", v)
	}
	// This machine's card went up, with the key it dials the peer from.
	relay.mu.Lock()
	mine, sent := relay.cards[self]
	asks := len(relay.asks)
	relay.mu.Unlock()
	if !sent {
		t.Fatal("this machine's card never reached the relay")
	}
	c, _ := netParseCard([]byte(mine.Doc))
	want, _ := meshKeyFor(peer.agent)
	text, _ := want.Public().MarshalText()
	if c.Keys[peer.agent] != string(text) || !netCardOK(mine, exactKey(machinePublic())) {
		t.Fatalf("card %+v", c)
	}
	// Nothing changed: the next round sends no card and is told "same".
	if err := netSync(srv.Client(), srv.URL, "token", false); err != nil {
		t.Fatal(err)
	}
	relay.mu.Lock()
	last := relay.asks[len(relay.asks)-1]
	more := len(relay.asks) - asks
	relay.mu.Unlock()
	if more != 1 || last.Card != nil || last.Have == 0 {
		t.Fatalf("%d more requests, the last %+v", more, last)
	}

	// A page's mesh-peer is not taken any more.
	if res := runMeshPeer(consoleCmd{ID: "p1", Kind: "mesh-peer", Target: peer.agent}); res.Error != "net-held" {
		t.Fatalf("mesh-peer on a machine holding a network: %+v", res)
	}

	// Kept on disk: a restart with no relay has the same entries.
	netReset()
	netRefresh()
	if _, ok := entryFor(meshPeers(), peer.agent); !ok {
		t.Fatal("the network did not survive a restart")
	}

	// Named under another key than this computer's own (a seed lost, an id
	// reused): it is not the computer the owner let in, and holds nothing.
	other := newNetBox(self)
	relay.mu.Lock()
	relay.bundle.Seq += 10
	relay.bundle.Policy = dev.policy(netPolicy{
		Rev:     2,
		Members: map[string]string{self: b64(other.pub), peer.agent: b64(peer.pub)},
		Rules:   []netRule{{From: peer.agent, To: self, Svc: []string{"ssh"}}},
		Ok:      okay,
	})
	relay.mu.Unlock()
	if err := netSync(srv.Client(), srv.URL, "token", true); err != nil {
		t.Fatal(err)
	}
	if len(meshPeers()) != 0 || netViewNow().Member {
		t.Fatalf("entries under another computer's key: %+v", meshPeers())
	}
	relay.mu.Lock()
	relay.bundle.Seq += 10
	relay.bundle.Policy = dev.policy(netPolicy{
		Rev:     3,
		Members: map[string]string{self: machinePublic(), peer.agent: b64(peer.pub)},
		Rules:   []netRule{{From: peer.agent, To: self, Svc: []string{"ssh"}}},
		Ok:      okay,
	})
	relay.mu.Unlock()
	if err := netSync(srv.Client(), srv.URL, "token", true); err != nil {
		t.Fatal(err)
	}
	if _, ok := entryFor(meshPeers(), peer.agent); !ok {
		t.Fatal("named with its own key again, the entries are not back")
	}

	// The device's key unpinned: nothing stands on it from that moment.
	if err := untrustKey(b64(dpub)); err != nil {
		t.Fatal(err)
	}
	if p, _ := entryFor(meshPeers(), peer.agent); p.live() {
		t.Fatal("an entry stands on a key that was unpinned")
	}
	netRefresh()
	if len(meshPeers()) != 0 || !meshNetHeld() {
		t.Fatalf("after the key went: %d entries, held %v", len(meshPeers()), meshNetHeld())
	}
}

func TestNetHintWakesOnlyOnAChange(t *testing.T) {
	netReset()
	t.Cleanup(netReset)
	for len(netWake) > 0 {
		<-netWake
	}
	netHint(-3)
	netHint(12)
	if len(netWake) != 1 {
		t.Fatal("a new number did not wake the loop")
	}
	<-netWake
	netHint(12)
	if len(netWake) != 0 {
		t.Fatal("the same number woke the loop")
	}
	h := newHintBox()
	absorbHint(h, io.NopCloser(strings.NewReader(`{"ok":true,"net":13,"now":`+strconv.FormatInt(time.Now().Unix()+3600, 10)+"}")))
	if netHintSeq.Load() != 13 || relayClock.Load() < 3500 {
		t.Fatalf("hint %d, clock %d", netHintSeq.Load(), relayClock.Load())
	}
}

// A page that has just saved the network names the relay's number: left for
// the loop as its own word, apart from the push's hint, and the page's
// answer waits for the round that takes it. Anything else in a command's
// target, a number already in force, or no loop to take it, waits for
// nothing.
func TestNetCatchUpLeavesTheLoopAWord(t *testing.T) {
	newMeshFixture(t)
	netReset()
	t.Cleanup(netReset)
	pk := newP256Passkey(t, elliptic.P256())
	if err := pinPasskey(pk.line); err != nil {
		t.Fatal(err)
	}
	for len(netWake) > 0 {
		<-netWake
	}
	quick := func(what, target string) {
		t.Helper()
		at := time.Now()
		netCatchUp(target)
		if len(netWake) != 0 || netNudge.Load() != -1 || time.Since(at) > time.Second {
			t.Fatalf("%s: woke %d, word %d, after %v", what, len(netWake), netNudge.Load(), time.Since(at))
		}
	}
	quick("no loop", "net:9")
	netLoopOn.Store(true)
	t.Cleanup(func() { netLoopOn.Store(false) })
	for _, bad := range []string{"", "net:", "net:-4", "net:x", "seq:9", "net:99999999999999999"} {
		quick(bad, bad)
	}
	netState.Lock()
	netState.held.Seq, netState.applied = 7, 7
	netState.Unlock()
	quick("in force", "net:7")
	// Held and not yet in force is not an answer; a new number neither.
	netState.Lock()
	netState.applied = 6
	netState.Unlock()
	for _, target := range []string{"net:7", "net:9"} {
		took := make(chan int64, 1)
		go func() {
			<-netWake
			took <- netNudge.Swap(-1)
			netNudged()
		}()
		at := time.Now()
		netCatchUp(target)
		if d := time.Since(at); d > time.Second {
			t.Fatalf("%s: waited %v for a round that ended at once", target, d)
		}
		if got := <-took; "net:"+strconv.FormatInt(got, 10) != target {
			t.Fatalf("%s: the loop was left %d", target, got)
		}
	}
	// The push's hint is its own: a page's number does not stand in it.
	if netHintSeq.Load() != -1 {
		t.Fatalf("hint %d", netHintSeq.Load())
	}
	// Nobody takes it: the page is answered all the same.
	at := time.Now()
	netCatchUp("net:11")
	if d := time.Since(at); d < netCatchWait || d > netCatchWait+2*time.Second {
		t.Fatalf("waited %v", d)
	}
}

// The policy as a page writes it (monitor.js netSync; infra/net-page-unit.mjs
// pins the same text with the keys and the two numbers taken out).
func TestNetPolicyAsThePageWritesIt(t *testing.T) {
	k := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	doc := `{"v":1,"rev":1765000000000,"at":1765000000,"members":{"macAlpha01":"` + k(1) + `","vmBeta0001":"` + k(2) + `","vmCarry001":"` + k(3) +
		`"},"tags":{"macAlpha01":["lab","mac"]},"out":[],"void":[],"rules":[{"from":"macAlpha01","to":"vmBeta0001","svc":["ssh","tcp:3000"]}],"roads":{"macAlpha01>vmBeta0001":["vmCarry001"]}}`
	p, ok := netParsePolicy([]byte(doc))
	if !ok {
		t.Fatal("the page's policy is not read")
	}
	if p.Rev != 1765000000000 || len(p.Members) != 3 || p.Members["vmBeta0001"] != k(2) || len(p.Tags["macAlpha01"]) != 2 {
		t.Fatalf("read as %+v", p)
	}
	if len(p.Rules) != 1 || p.Rules[0].From != "macAlpha01" || p.Rules[0].To != "vmBeta0001" || len(p.Rules[0].Svc) != 2 {
		t.Fatalf("rules read as %+v", p.Rules)
	}
	if via := p.Roads["macAlpha01>vmBeta0001"]; len(via) != 1 || via[0] != "vmCarry001" {
		t.Fatalf("roads read as %+v", p.Roads)
	}
}

// An approval's list as a page writes it (monitor.js netOkPlan;
// infra/net-page-unit.mjs pins the same text with the keys and the number
// taken out), and the bytes the approving page has the passkey sign for a
// list (infra/approve-host-unit.mjs pins the same hash).
func TestNetOkAsThePageWritesIt(t *testing.T) {
	k := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	text := `{"n":1765000000000,"members":{"macAlpha01":"` + k(1) + `","vmBeta0001":"` + k(2) + `","vmCarry001":"` + k(3) +
		`"},"tags":{"macAlpha01":["lab","mac"]},"rules":[{"from":"macAlpha01","to":"vmBeta0001","svc":["ssh"]}],"vouch":{"` + k(4) + `":["lab"]},"exp":{"` + k(4) + `":1765086400}}`
	s, ok := netParseOkSet(text)
	if !ok {
		t.Fatal("the page's list is not read")
	}
	if s.N != 1765000000000 || len(s.Members) != 3 || s.Members["vmCarry001"] != k(3) || len(s.Tags["macAlpha01"]) != 2 {
		t.Fatalf("read as %+v", s)
	}
	if len(s.Rules) != 1 || s.Rules[0].From != "macAlpha01" || len(s.Rules[0].Svc) != 1 || len(s.Vouch[k(4)]) != 1 || s.Exp[k(4)] != 1765086400 {
		t.Fatalf("rules and vouchers read as %+v %+v %+v", s.Rules, s.Vouch, s.Exp)
	}
	// One text, one list: nothing a page would read another way is read
	// here at all (netOkStrict), and a voucher has its day or is not one.
	for what, bad := range map[string]string{
		"a name twice":              strings.Replace(text, `"n":1765000000000,`, `"n":1765000000000,"n":1765000000001,`, 1),
		"a name in another case":    strings.Replace(text, `"members":`, `"Members":`, 1),
		"the members twice":         strings.Replace(text, `"tags":`, `"members":{},"tags":`, 1),
		"a name nobody knows":       strings.Replace(text, `"tags":`, `"more":1,"tags":`, 1),
		"a rule's name in capitals": strings.Replace(text, `"svc":`, `"Svc":`, 1),
		"a rule with more to it":    strings.Replace(text, `"svc":`, `"x":1,"svc":`, 1),
		"a voucher with no day":     strings.Replace(text, `,"exp":{"`+k(4)+`":1765086400}`, ``, 1),
		"a day with no voucher":     strings.Replace(text, `"vouch":{"`+k(4)+`":["lab"]}`, `"vouch":{}`, 1),
		"text after the list":       text + `{}`,
	} {
		if bad == text {
			t.Fatalf("%s: the test changed nothing", what)
		}
		if _, ok := netParseOkSet(bad); ok {
			t.Errorf("%s: read as a list", what)
		}
	}
	if got := hex.EncodeToString(netOkChallenge(`{"n":1,"members":{}}`)); got != "d3b66508a43e586d4b80bad6ce867decb4db4e53c42ceee39b9bc01fc5a59333" {
		t.Fatalf("the challenge is %s", got)
	}
}

// netApprove is the owner's passkey approving a list, as the approving page
// has it signed: an assertion over netOkChallenge of the list's text.
func netApprove(t *testing.T, p testPasskey, set netOkSet, a assertion) *netOk {
	t.Helper()
	text, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	ch := a.challenge
	if ch == nil {
		ch = netOkChallenge(string(text))
	}
	fields := map[string]any{
		"type": a.typ, "challenge": base64.RawURLEncoding.EncodeToString(ch),
		"origin": a.origin, "crossOrigin": a.crossOrigin,
	}
	if a.topOrigin != "" {
		fields["topOrigin"] = a.topOrigin
	}
	cd, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte(a.rp))
	ad := append(append([]byte{}, rp[:]...), a.flags, 0, 0, 0, 7)
	cdh := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	return &netOk{Set: string(text), AD: base64.StdEncoding.EncodeToString(ad), CD: base64.StdEncoding.EncodeToString(cd),
		Sig: base64.StdEncoding.EncodeToString(p.sign(digest[:]))}
}

func netMembersOf(boxes ...netBox) map[string]string {
	out := map[string]string{}
	for _, m := range boxes {
		out[m.agent] = b64(m.pub)
	}
	return out
}

func TestNetTheApprovalBoundsThePolicy(t *testing.T) {
	passkeyHome(t)
	pk := newP256Passkey(t, elliptic.P256())
	if err := pinPasskey(pk.line); err != nil {
		t.Fatal(err)
	}
	dev := newNetDev()
	a, b, c := newNetBox("box-a"), newNetBox("box-b"), newNetBox("box-c")
	ssh := []netRule{{From: "box-a", To: "box-b", Svc: []string{"ssh"}}}
	web := []netRule{{From: "box-a", To: "box-b", Svc: []string{"ssh", "tcp:8080"}}}
	h := &netHeld{}
	var seq int64
	take := func(p netPolicy) {
		t.Helper()
		seq++
		netMerge(h, netBundle{Seq: seq, Policy: dev.policy(p)}, dev.judge())
		if h.Rev != p.Rev {
			t.Fatalf("policy %d was not taken (held %d)", p.Rev, h.Rev)
		}
	}
	// What is in force: the services box-a has of box-b, and whether box-c is in.
	now := func() (string, bool) {
		w := netRead(h, dev.judge())
		svc := ""
		for _, p := range netPairs(w) {
			if p.from == "box-a" && p.to == "box-b" {
				svc = strings.Join(p.svc, ",")
			}
		}
		_, in := w.members["box-c"]
		return svc, in
	}
	want := func(what, svc string, in bool) {
		t.Helper()
		if s, c := now(); s != svc || c != in {
			t.Fatalf("%s: in force %q, box-c in %v; want %q, %v", what, s, c, svc, in)
		}
	}

	// A machine that held a policy before it met any approval: as before.
	take(netPolicy{Rev: 1, Members: netMembersOf(a, b, c), Rules: web})
	if h.Allow != nil {
		t.Fatal("a machine holds an approval nobody gave")
	}
	want("before any approval", "ssh,tcp:8080", true)

	// The first approval lists two computers and ssh. The policy says more;
	// no more is in force, with the approval riding or without.
	ok1 := netApprove(t, pk, netOkSet{N: 10, Members: netMembersOf(a, b), Rules: ssh}, goodAssertion())
	take(netPolicy{Rev: 2, Members: netMembersOf(a, b, c), Rules: web, Ok: ok1})
	if h.Allow == nil || h.Allow.N != 10 {
		t.Fatalf("the approval was not taken: %+v", h.Allow)
	}
	want("under the first approval", "ssh", false)
	take(netPolicy{Rev: 3, Members: netMembersOf(a, b, c), Rules: web})
	want("a policy without the approval", "ssh", false)

	// A wider list nobody of the owner's approved: under a passkey not
	// pinned here, on another page, or with an enrolment's signature.
	wide := netOkSet{N: 11, Members: netMembersOf(a, b, c), Rules: web}
	take(netPolicy{Rev: 4, Members: netMembersOf(a, b, c), Rules: web, Ok: netApprove(t, newP256Passkey(t, elliptic.P256()), wide, goodAssertion())})
	elsewhere := goodAssertion()
	elsewhere.origin = "https://dashboard.subnsub.com"
	take(netPolicy{Rev: 5, Members: netMembersOf(a, b, c), Rules: web, Ok: netApprove(t, pk, wide, elsewhere)})
	enrol := goodAssertion()
	enrol.challenge = enrollChallenge(enrollCert{V: 1, SK: b64(dev.pub), IAT: time.Now().Unix()})
	take(netPolicy{Rev: 6, Members: netMembersOf(a, b, c), Rules: web, Ok: netApprove(t, pk, wide, enrol)})
	if h.Allow.N != 10 {
		t.Fatalf("an approval that is not the owner's was taken: %+v", h.Allow)
	}
	want("after approvals that are not the owner's", "ssh", false)

	// The owner's own, newer: it is in force.
	ok2 := netApprove(t, pk, wide, goodAssertion())
	take(netPolicy{Rev: 7, Members: netMembersOf(a, b, c), Rules: web, Ok: ok2})
	want("under the wider approval", "ssh,tcp:8080", true)

	// Taken away with no passkey: a computer put out, a service cut. A
	// device's key cannot put either back under the same approval.
	take(netPolicy{Rev: 8, Members: netMembersOf(a, b), Out: []string{"box-c"}, Rules: web,
		Cut: []string{netCutRule("box-a", "box-b", "tcp:8080"), "box-z>box-y ssh"}, Ok: ok2})
	want("after the owner took two things away", "ssh", false)
	if len(h.Allow.Cut) != 1 || len(h.Allow.Out) != 1 {
		t.Fatalf("remembered as taken away: %+v", h.Allow)
	}
	take(netPolicy{Rev: 9, Members: netMembersOf(a, b, c), Rules: web, Ok: ok2})
	want("a policy that says them again", "ssh", false)
	// Nor does an older approval shown again, which gives nothing of its own either.
	take(netPolicy{Rev: 10, Members: netMembersOf(a, b, c), Rules: web, Ok: ok1})
	if h.Allow.N != 11 {
		t.Fatalf("an older approval replaced a newer one: %+v", h.Allow)
	}
	want("an older approval shown again", "ssh", false)

	// A newer approval gives them back.
	wide.N = 12
	take(netPolicy{Rev: 11, Members: netMembersOf(a, b, c), Rules: web, Ok: netApprove(t, pk, wide, goodAssertion())})
	want("under a third approval", "ssh,tcp:8080", true)

	// The passkey taken off this machine: what it approved is not in force.
	if _, err := unpinPasskey(keyFingerprintOfLine(t, pk.line)); err != nil {
		t.Fatal(err)
	}
	if w := netRead(h, dev.judge()); len(w.members) != 0 || len(netPairs(w)) != 0 {
		t.Fatalf("in force under a passkey that was removed: %d members", len(w.members))
	}
}

func TestNetAVoucherNeedsTheApproval(t *testing.T) {
	passkeyHome(t)
	pk := newP256Passkey(t, elliptic.P256())
	if err := pinPasskey(pk.line); err != nil {
		t.Fatal(err)
	}
	dev := newNetDev()
	old, fresh, thief := newNetBox("box-old"), newNetBox("box-new"), newNetBox("box-bad")
	_, seedA, _ := ed25519.GenerateKey(nil)
	_, seedB, _ := ed25519.GenerateKey(nil)
	vkA, vkB := b64(seedA.Public().(ed25519.PublicKey)), b64(seedB.Public().(ed25519.PublicKey))
	good := time.Now().Unix() + 3600
	vA := dev.env(voucherSigVersion, netVoucher{V: 1, K: vkA, Name: "Lab box", Tags: []string{"admin", "lab"}, Exp: good})
	vB := dev.env(voucherSigVersion, netVoucher{V: 1, K: vkB, Tags: []string{"lab"}, Exp: good})
	ok := netApprove(t, pk, netOkSet{N: 5, Members: netMembersOf(old), Vouch: map[string][]string{vkA: {"lab"}}, Exp: map[string]int64{vkA: good}}, goodAssertion())
	in := func(h *netHeld, agent string) (netMember, bool) {
		m, in := netRead(h, dev.judge()).members[agent]
		return m, in
	}

	// The first policy this machine takes: the voucher the approval lists
	// lets its computer in, with the tags the approval gives it and no more;
	// a voucher a device signed and the passkey did not list lets nobody in.
	h := &netHeld{}
	b := netBundle{Seq: 1, Policy: dev.policy(netPolicy{Rev: 1, Members: netMembersOf(old), Ok: ok}),
		Vouchers: []netEnvelope{vA, vB}, Joins: []netJoin{netJoinFor(seedA, fresh), netJoinFor(seedB, thief)}}
	netTake(h, b, dev.judge(), netGuardOn)
	if m, ok := in(h, "box-new"); !ok || strings.Join(m.Tags, ",") != "lab" || m.Name != "Lab box" {
		t.Fatalf("the computer under the approved voucher: %+v (in %v)", m, ok)
	}
	if _, ok := in(h, "box-bad"); ok {
		t.Fatal("a voucher the passkey did not list let a computer in")
	}

	// Named by the policy afterwards, its voucher voided and gone from the
	// relay: it stays, by the join this machine saw, with the same tags.
	b = netBundle{Seq: 2, Policy: dev.policy(netPolicy{Rev: 2, Members: netMembersOf(old, fresh, thief), Void: []string{vkA},
		Tags: map[string][]string{"box-new": {"admin", "lab"}}, Ok: ok})}
	netTake(h, b, dev.judge(), netGuardOn)
	if m, ok := in(h, "box-new"); !ok || strings.Join(m.Tags, ",") != "lab" {
		t.Fatalf("the joined computer once the policy names it: %+v (in %v)", m, ok)
	}
	if _, ok := in(h, "box-bad"); ok {
		t.Fatal("a computer the policy names and no approval lists is in")
	}

	// Put out, and named again by a device: out.
	netTake(h, netBundle{Seq: 3, Policy: dev.policy(netPolicy{Rev: 3, Members: netMembersOf(old), Out: []string{"box-new"}, Ok: ok})}, dev.judge(), netGuardOn)
	netTake(h, netBundle{Seq: 4, Policy: dev.policy(netPolicy{Rev: 4, Members: netMembersOf(old, fresh), Ok: ok})}, dev.judge(), netGuardOn)
	if _, ok := in(h, "box-new"); ok {
		t.Fatal("a computer the owner put out came back with no approval")
	}

	// A voucher voided before anybody joined under it stays void here,
	// whatever a later policy leaves out.
	h = &netHeld{}
	netTake(h, netBundle{Seq: 1, Policy: dev.policy(netPolicy{Rev: 1, Members: netMembersOf(old), Ok: ok}), Vouchers: []netEnvelope{vA}}, dev.judge(), netGuardOn)
	netTake(h, netBundle{Seq: 2, Policy: dev.policy(netPolicy{Rev: 2, Members: netMembersOf(old), Void: []string{vkA}, Ok: ok}), Vouchers: []netEnvelope{vA}}, dev.judge(), netGuardOn)
	netTake(h, netBundle{Seq: 3, Policy: dev.policy(netPolicy{Rev: 3, Members: netMembersOf(old), Ok: ok}),
		Vouchers: []netEnvelope{vA}, Joins: []netJoin{netJoinFor(seedA, thief)}}, dev.judge(), netGuardOn)
	if _, ok := in(h, "box-bad"); ok {
		t.Fatal("a computer joined under a voucher the owner had voided")
	}

	// A machine that was off while the computer joined and the voucher ran
	// out: the join is taken where the passkey's list names that very
	// computer, and not on a policy's word for it.
	late := dev.env(voucherSigVersion, netVoucher{V: 1, K: vkA, Tags: []string{"lab"}, Exp: time.Now().Unix() - 3600})
	h = &netHeld{}
	netTake(h, netBundle{Seq: 1, Policy: dev.policy(netPolicy{Rev: 1, Members: netMembersOf(old), Ok: ok}),
		Vouchers: []netEnvelope{late}, Joins: []netJoin{netJoinFor(seedA, fresh)}}, dev.judge(), netGuardOn)
	if _, ok := in(h, "box-new"); ok {
		t.Fatal("a join first seen after its voucher ran out was taken with no policy naming it")
	}
	netTake(h, netBundle{Seq: 2, Policy: dev.policy(netPolicy{Rev: 2, Members: netMembersOf(old, fresh), Ok: ok}),
		Vouchers: []netEnvelope{late}, Joins: []netJoin{netJoinFor(seedA, fresh)}}, dev.judge(), netGuardOn)
	if _, ok := in(h, "box-new"); ok {
		t.Fatal("a join first seen after its voucher ran out was taken on a device's word that it was in time")
	}
	named := netApprove(t, pk, netOkSet{N: 6, Members: netMembersOf(old, fresh), Vouch: map[string][]string{vkA: {"lab"}}, Exp: map[string]int64{vkA: good}}, goodAssertion())
	netTake(h, netBundle{Seq: 3, Policy: dev.policy(netPolicy{Rev: 3, Members: netMembersOf(old, fresh), Ok: named}),
		Vouchers: []netEnvelope{late}, Joins: []netJoin{netJoinFor(seedA, fresh)}}, dev.judge(), netGuardOn)
	if _, ok := in(h, "box-new"); !ok {
		t.Fatal("a computer the passkey's list names, joined under an approved voucher, is not in on a machine that was off")
	}

	// The day a voucher runs out is the passkey's: a device's key signing
	// the voucher for longer lets nobody in past it.
	short := netApprove(t, pk, netOkSet{N: 5, Members: netMembersOf(old), Vouch: map[string][]string{vkA: {"lab"}}, Exp: map[string]int64{vkA: time.Now().Unix() - 3600}}, goodAssertion())
	h = &netHeld{}
	netTake(h, netBundle{Seq: 1, Policy: dev.policy(netPolicy{Rev: 1, Members: netMembersOf(old), Ok: short}),
		Vouchers: []netEnvelope{vA}, Joins: []netJoin{netJoinFor(seedA, fresh)}}, dev.judge(), netGuardOn)
	if _, ok := in(h, "box-new"); ok {
		t.Fatal("a voucher let a computer in past the day the passkey gave it")
	}

	// An id the list gives to one key is that key's: a voucher on the same
	// list does not put another computer in its place, named by a policy
	// or not.
	twin := newNetBox("box-new")
	kept := netApprove(t, pk, netOkSet{N: 5, Members: netMembersOf(old, twin), Vouch: map[string][]string{vkA: {"lab"}}, Exp: map[string]int64{vkA: good}}, goodAssertion())
	for _, members := range []map[string]string{netMembersOf(old), netMembersOf(old, fresh)} {
		h = &netHeld{}
		netTake(h, netBundle{Seq: 1, Policy: dev.policy(netPolicy{Rev: 1, Members: members, Ok: kept}),
			Vouchers: []netEnvelope{vA}, Joins: []netJoin{netJoinFor(seedA, fresh)}}, dev.judge(), netGuardOn)
		if m, ok := in(h, "box-new"); ok && m.Key != b64(twin.pub) {
			t.Fatal("a voucher put a computer in the place of one the passkey listed by name")
		}
	}

	// A voucher voided here, and then a policy that names a computer which
	// joins under it: voided is voided, by either way in.
	h = &netHeld{}
	netTake(h, netBundle{Seq: 1, Policy: dev.policy(netPolicy{Rev: 1, Members: netMembersOf(old), Ok: ok}), Vouchers: []netEnvelope{vA}}, dev.judge(), netGuardOn)
	netTake(h, netBundle{Seq: 2, Policy: dev.policy(netPolicy{Rev: 2, Members: netMembersOf(old), Void: []string{vkA}, Ok: ok}), Vouchers: []netEnvelope{vA}}, dev.judge(), netGuardOn)
	netTake(h, netBundle{Seq: 3, Policy: dev.policy(netPolicy{Rev: 3, Members: netMembersOf(old, thief), Ok: ok}),
		Vouchers: []netEnvelope{vA}, Joins: []netJoin{netJoinFor(seedA, thief)}}, dev.judge(), netGuardOn)
	if _, ok := in(h, "box-bad"); ok {
		t.Fatal("a computer a policy names came in under a voucher the owner had voided")
	}

	// A machine's first policy with no approval in it: nothing is in force.
	// One that held a policy before goes on as it did (netMerge).
	h = &netHeld{}
	plain := netBundle{Seq: 1, Policy: dev.policy(netPolicy{Rev: 1, Members: netMembersOf(old, fresh)})}
	netTake(h, plain, dev.judge(), netGuardOn)
	if w := netRead(h, dev.judge()); h.Allow == nil || len(w.members) != 0 {
		t.Fatalf("a first policy with no approval: %d members", len(w.members))
	}
	h = &netHeld{}
	netMerge(h, plain, dev.judge())
	if w := netRead(h, dev.judge()); h.Allow != nil || len(w.members) != 2 {
		t.Fatalf("a machine from before approvals: %d members", len(w.members))
	}
}

// A machine that held a policy before this release is held to what that
// policy gave from its first sync on; one that had only a page's entries, to
// the first policy it takes. Wider needs the passkey either way.
func TestNetAMachineFromBeforeApprovalsIsHeldToWhatItHad(t *testing.T) {
	passkeyHome(t)
	pk := newP256Passkey(t, elliptic.P256())
	if err := pinPasskey(pk.line); err != nil {
		t.Fatal(err)
	}
	dev := newNetDev()
	a, b, c := newNetBox("box-a"), newNetBox("box-b"), newNetBox("box-c")
	ssh := []netRule{{From: "box-a", To: "box-b", Svc: []string{"ssh"}}}
	web := []netRule{{From: "box-a", To: "box-b", Svc: []string{"ssh", "tcp:8080"}}}
	now := func(h *netHeld) (string, bool) {
		w := netRead(h, dev.judge())
		svc := ""
		for _, p := range netPairs(w) {
			if p.from == "box-a" && p.to == "box-b" {
				svc = strings.Join(p.svc, ",")
			}
		}
		_, in := w.members["box-c"]
		return svc, in
	}
	for what, guard := range map[string]netGuard{"held a policy": netGuardOn, "had a page's entries": netGuardCarry} {
		h := &netHeld{}
		first := netBundle{Seq: 1, Policy: dev.policy(netPolicy{Rev: 1, Members: netMembersOf(a, b), Rules: ssh})}
		if guard == netGuardOn {
			netMerge(h, first, dev.judge()) // as the release before took it
		} else {
			netTake(h, first, dev.judge(), guard)
		}
		netTake(h, netBundle{Seq: 2, Policy: dev.policy(netPolicy{Rev: 2, Members: netMembersOf(a, b, c), Rules: web})}, dev.judge(), guard)
		if h.Rev != 2 || h.Allow == nil || h.Allow.N != 0 {
			t.Fatalf("%s: rev %d, allow %+v", what, h.Rev, h.Allow)
		}
		if svc, in := now(h); svc != "ssh" || in {
			t.Fatalf("%s: a device's key widened it to %q, box-c in %v", what, svc, in)
		}
		ok := netApprove(t, pk, netOkSet{N: 1, Members: netMembersOf(a, b, c), Rules: web}, goodAssertion())
		netTake(h, netBundle{Seq: 3, Policy: dev.policy(netPolicy{Rev: 3, Members: netMembersOf(a, b, c), Rules: web, Ok: ok})}, dev.judge(), guard)
		if svc, in := now(h); svc != "ssh,tcp:8080" || !in {
			t.Fatalf("%s: the passkey's list gives %q, box-c in %v", what, svc, in)
		}
	}
	// With neither, nothing without the passkey's list, however it is asked.
	h := &netHeld{}
	netTake(h, netBundle{Seq: 1, Policy: dev.policy(netPolicy{Rev: 1, Members: netMembersOf(a, b), Rules: ssh})}, dev.judge(), netGuardOn)
	if svc, _ := now(h); svc != "" {
		t.Fatalf("a machine new to the network took %q on a device's word", svc)
	}
}

// A passkey a browser's key added from afar vouches for browsers, and says
// nothing of how wide the network may be until it is added at the machine.
func TestNetAPasskeyAddedFromAfarApprovesNothing(t *testing.T) {
	passkeyHome(t)
	pk := newP256Passkey(t, elliptic.P256())
	p, ok := parsePasskey(pk.line)
	if !ok {
		t.Fatal("the test's passkey is not read")
	}
	p.byKey = true
	if err := appendPasskey(p); err != nil {
		t.Fatal(err)
	}
	if ps := loadPasskeys(); len(ps) != 1 || !ps[0].byKey || ps[0].fp != p.fp || netOwned() {
		t.Fatalf("pinned as %+v", ps)
	}
	dev := newNetDev()
	a, b := newNetBox("box-a"), newNetBox("box-b")
	okay := netApprove(t, pk, netOkSet{N: 1, Members: netMembersOf(a, b)}, goodAssertion())
	h := &netHeld{}
	netTake(h, netBundle{Seq: 1, Policy: dev.policy(netPolicy{Rev: 1, Members: netMembersOf(a, b), Ok: okay})}, dev.judge(), netGuardOn)
	if w := netRead(h, dev.judge()); len(w.members) != 0 {
		t.Fatalf("a passkey a browser's key added approved %d members", len(w.members))
	}
	// Added at the machine: the same line, the mark gone, and its word counts.
	if err := pinPasskey(pk.line); err != nil {
		t.Fatal(err)
	}
	if ps := loadPasskeys(); len(ps) != 1 || ps[0].byKey || !netOwned() {
		t.Fatalf("after 'passkey add' here: %+v", ps)
	}
	netTake(h, netBundle{Seq: 2, Policy: dev.policy(netPolicy{Rev: 1, Members: netMembersOf(a, b), Ok: okay})}, dev.judge(), netGuardOn)
	if w := netRead(h, dev.judge()); len(w.members) != 2 {
		t.Fatalf("the owner's passkey approved %d members", len(w.members))
	}
}

func TestNetPutAndHostRequireBidirectionalRules(t *testing.T) {
	newMeshFixture(t)
	wasPut := putSupported
	putSupported = true
	putReset()
	netReset()
	t.Cleanup(func() {
		putSupported = wasPut
		putReset()
		netReset()
	})

	pk := newP256Passkey(t, elliptic.P256())
	if err := pinPasskey(pk.line); err != nil {
		t.Fatal(err)
	}
	dpub, dpriv := enrolled(t, pk, "net-dev-put")
	dev := netDev{dpub, dpriv}
	self := agentID()
	peer := newNetBox("box-peer")
	peerNode := key.NewNode().Public()
	peerAddr := testPutAddr(t)
	cardObj := netCard{V: 1, Agent: peer.agent, Name: "the " + peer.agent, Addr: peerAddr, At: time.Now().Unix(), Keys: map[string]string{self: netNodeText()}}
	cardDoc, _ := json.Marshal(cardObj)
	cardSig := ed25519.Sign(peer.priv, append([]byte(cardSigVersion+"\n"), cardDoc...))
	peerCard := netSigned{Doc: string(cardDoc), Sig: base64.StdEncoding.EncodeToString(cardSig)}

	// Seed a put-peers entry and host-at pointing at peer's tunnel address.
	entryBytes, _ := json.Marshal(putPeerArgs{Name: "Peer Mac", Addr: peerAddr, Key: nodeText(peerNode)})
	if r := runPutPeer(consoleCmd{ID: "pp1", Kind: "put-peer", Target: peer.agent, Cmd: string(entryBytes)}); r.Code != 0 {
		t.Fatalf("seed put-peer: %+v", r)
	}
	hostCmd, _ := json.Marshal(map[string]string{"a": peerAddr})
	if r := runHostKey(consoleCmd{ID: "hk1", Kind: "host-key", Cmd: string(hostCmd)}); r.Code != 0 {
		t.Fatalf("seed host-key: %+v", r)
	}

	members := map[string]string{self: machinePublic(), peer.agent: b64(peer.pub)}
	relay := &fakeNetRelay{cards: map[string]netSigned{}}
	srv := httptest.NewServer(relay)
	defer srv.Close()

	// 1. One-way rule only (peer -> self, without self -> peer): Out! and Main Helper access are refused.
	oneWay := []netRule{{From: peer.agent, To: self, Svc: []string{"ssh"}}}
	ok1 := netApprove(t, pk, netOkSet{N: 1, Members: members, Rules: oneWay}, goodAssertion())
	relay.bundle = netBundle{Seq: 1, Policy: dev.policy(netPolicy{Rev: 1, Members: members, Rules: oneWay, Ok: ok1}), Cards: []netSigned{peerCard}}
	if err := netSync(srv.Client(), srv.URL, "token", true); err != nil {
		t.Fatal(err)
	}
	if !putNetHeld() || len(putPeers()) != 0 {
		t.Fatalf("one-way rule allowed put peers: gated=%v peers=%+v", putNetHeld(), putPeers())
	}
	if _, ok := putPeerForNode(peerNode); ok {
		t.Fatal("one-way rule admitted peer node for put")
	}
	if hostAtRead() != "" || hostAvailable() {
		t.Fatalf("one-way rule allowed host-at: %q available=%v", hostAtRead(), hostAvailable())
	}
	if allowed, gated := netPairMutual(self, peer.agent); !gated || allowed {
		t.Fatalf("netPairMutual on one-way rule: allowed=%v gated=%v", allowed, gated)
	}

	// 2. Mutual rules (peer -> self AND self -> peer): Out! and Main Helper access are allowed.
	bothWays := []netRule{
		{From: peer.agent, To: self, Svc: []string{"ssh"}},
		{From: self, To: peer.agent, Svc: []string{"ssh"}},
	}
	ok2 := netApprove(t, pk, netOkSet{N: 2, Members: members, Rules: bothWays}, goodAssertion())
	relay.mu.Lock()
	relay.bundle = netBundle{Seq: 10, Policy: dev.policy(netPolicy{Rev: 2, Members: members, Rules: bothWays, Ok: ok2}), Cards: []netSigned{peerCard}}
	relay.mu.Unlock()
	if err := netSync(srv.Client(), srv.URL, "token", true); err != nil {
		t.Fatal(err)
	}
	if len(putPeers()) != 1 || putPeers()[0].Agent != peer.agent {
		t.Fatalf("mutual rules did not allow put peer: %+v", putPeers())
	}
	if _, ok := putPeerForNode(peerNode); !ok {
		t.Fatal("mutual rules did not admit peer node for put")
	}
	if hostAtRead() != peerAddr || !hostAvailable() {
		t.Fatalf("mutual rules did not allow host-at: %q available=%v", hostAtRead(), hostAvailable())
	}

	// Track an active Out! stream with peer, then revoke one direction: stream is cut at once.
	aConn, bConn := net.Pipe()
	defer aConn.Close()
	defer bConn.Close()
	untrack := putTrack(peer.agent, aConn)
	defer untrack()

	relay.mu.Lock()
	relay.bundle = netBundle{Seq: 20, Policy: dev.policy(netPolicy{
		Rev: 3, Members: members, Rules: oneWay,
		Cut: []string{netCutRule(self, peer.agent, "ssh")}, Ok: ok2,
	}), Cards: []netSigned{peerCard}}
	relay.mu.Unlock()
	if err := netSync(srv.Client(), srv.URL, "token", true); err != nil {
		t.Fatal(err)
	}
	if len(putPeers()) != 0 || hostAvailable() {
		t.Fatalf("revoking one direction left putPeers=%+v hostAvailable=%v", putPeers(), hostAvailable())
	}
	bConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var buf [1]byte
	if _, err := bConn.Read(buf[:]); err == nil {
		t.Fatal("revoking one direction did not cut the open Out! stream")
	}
}

// The id a voucher's key gives is for the computer that joins under that
// voucher: one let in under another voucher of the owner's does not take it
// (and with it the rules the passkey listed for that id before it came); the
// computer the voucher is for does.
func TestNetAVouchersIDIsItsOwn(t *testing.T) {
	dev := newNetDev()
	_, seedA, _ := ed25519.GenerateKey(nil)
	_, seedB, _ := ed25519.GenerateKey(nil)
	ka, kb := b64(seedA.Public().(ed25519.PublicKey)), b64(seedB.Public().(ed25519.PublicKey))
	idA := voucherAgentID(seedA.Public().(ed25519.PublicKey))
	old := newNetBox("box-old")
	rightful, taker := newNetBox(idA), newNetBox(idA)
	exp := time.Now().Unix() + 3600
	vouchers := []netEnvelope{
		dev.env(voucherSigVersion, netVoucher{V: 1, K: ka, Exp: exp}),
		dev.env(voucherSigVersion, netVoucher{V: 1, K: kb, Exp: exp}),
	}
	policy := dev.policy(netPolicy{Rev: 1, Members: map[string]string{old.agent: b64(old.pub)},
		Rules: []netRule{{From: idA, To: "box-old", Svc: []string{"ssh"}}}})
	h := &netHeld{}
	// Under the other voucher, calling itself the id the first one gives.
	netMerge(h, netBundle{Seq: 1, Policy: policy, Vouchers: vouchers, Joins: []netJoin{netJoinFor(seedB, taker)}}, dev.judge())
	if _, in := netRead(h, dev.judge()).members[idA]; in {
		t.Fatal("a computer under another voucher took the id this voucher gives")
	}
	netMerge(h, netBundle{Seq: 2, Policy: policy, Vouchers: vouchers, Joins: []netJoin{netJoinFor(seedA, rightful)}}, dev.judge())
	m, in := netRead(h, dev.judge()).members[idA]
	if !in || m.Key != b64(rightful.pub) {
		t.Fatalf("the computer the voucher is for did not come in under its id: %+v (in %v)", m, in)
	}
}
