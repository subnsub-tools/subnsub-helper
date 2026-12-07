package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"io"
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
	netState.Unlock()
	netHintSeq.Store(-1)
	relayClock.Store(0)
	meshState.Lock()
	meshState.net, meshState.netOn = nil, false
	meshState.Unlock()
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
	relay.bundle = netBundle{Seq: 40, Policy: dev.policy(netPolicy{
		Rev:     1,
		Members: map[string]string{self: machinePublic(), peer.agent: b64(peer.pub)},
		Rules:   []netRule{{From: peer.agent, To: self, Svc: []string{"ssh"}}},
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
