package main

// net — the owner's network as this computer holds it: who its computers are
// and which may reach which, read from documents the owner's devices signed.
// The relay keeps the documents and hands them out; it can make none of
// them, so it decides nothing.
//
// Until 2026-12-07 a Monitor page had to be open for a rule to reach a
// computer: the page sent each one its entries over that computer's tunnel
// (mesh.go's mesh-peer). A rule taken away while nobody had the page open
// stayed in force, and a phone could change nothing (user 2026-12-07: the
// network must sync its rules and settle who each computer is with no
// browser in use at all).
// Now a device signs once, when the owner changes something, and every
// computer fetches for itself.
//
// THE DOCUMENTS, and who signs each:
//
//	policy   one for the account, numbered (rev): the computers named
//	         outright (members: machine id → key), tags, the computers and
//	         vouchers taken back (out, void), the rules (from and to are a
//	         machine id, "tag:<tag>" or "*"; svc is "ssh" and "tcp:<port>")
//	         and the roads (roads: "<from>><to>" → the helpers in between).
//	         Signed by a device's key.
//	voucher  lets one computer in: the key its install line's seed gives, a
//	         name, tags, an expiry. Signed by the device that made the line.
//	join     a computer's own key, signed by a voucher's key (machine.go).
//	card     what a computer says of itself: its tunnel address, the key it
//	         dials each other computer from, whether it carries and whether
//	         it gives ports. Signed by that computer's key.
//
// WHOSE SIGNATURE COUNTS (netSignerOK): a device key that a passkey pinned on
// this machine vouched for, either pinned here already or shown by the
// enrolment the document carries with it (passkey.go; the same check an
// enrolment gets). A machine with no passkey pinned takes no network from
// the relay at all: the key its install line pinned may be one the account's
// server also holds, and the page's entries over the tunnel are what it
// keeps. Nothing the relay holds is either.
//
// A COMPUTER IS IN THE NETWORK when the policy names it with its key, or a
// voucher this machine takes has signed its key and the policy has taken
// neither back. The first key seen under a voucher is the only one ever
// taken under it (pins). What this computer may dial and whom it answers is
// then worked out here from the rules (netEntries, as the page's meshPlan
// did), and handed to mesh.go in place of the entries a page used to send:
// a machine holding a policy takes no mesh-peer.
//
// A voucher runs out: a join under it is taken the first time only while
// the voucher is good, by this machine's clock set against the relay's. A
// computer that was off the whole time learns of the new one when a device
// next signs a policy naming it (the page and the app do, each time they
// sign), not from a join it can no longer date. A machine id belongs to the
// first key seen for it: a second voucher does not hand an id, and the rules
// and tags written for it, to another key.
//
// WHAT THE RELAY CAN STILL DO is keep a newer document back. A policy with
// a lower number than the one held is never taken, a card older than the
// one held neither, and what is held outlives the relay's forgetting it.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	netFile           = "mesh-net"
	netSigVersion     = "subnsub-net-v1"
	voucherSigVersion = "subnsub-voucher-v1"
	cardSigVersion    = "subnsub-card-v1"

	netDocMax     = 128 << 10
	netVoucherMax = 2 << 10
	netCardMax    = 32 << 10
	netBundleMax  = 8 << 20
	netMaxRules   = 512
	netMaxTags    = 16
	// Computers one account's documents may name. A machine holds entries
	// for no more than meshMaxPeers of them.
	netMaxMembers = 256
	netMaxTaken   = 1024
	netMaxPins    = 4096

	netTick       = time.Minute
	netSafetyWait = 10 * time.Minute
	netAbsentWait = time.Hour
	netAskTimeout = 30 * time.Second
)

var netTagRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,23}$`)

// netEnvelope is a document as it travels: the text that was signed, the
// device key that signed it, and that device's enrolment where it has one.
type netEnvelope struct {
	Doc  string          `json:"doc"`
	By   string          `json:"by"`
	Sig  string          `json:"sig"`
	Cert json.RawMessage `json:"cert,omitempty"`
}

// netSigned is a card: the text and its computer's signature.
type netSigned struct {
	Doc string `json:"doc"`
	Sig string `json:"sig"`
}

type netRule struct {
	From string   `json:"from"`
	To   string   `json:"to"`
	Svc  []string `json:"svc"`
}

type netPolicy struct {
	V       int                 `json:"v"`
	Rev     int64               `json:"rev"`
	At      int64               `json:"at,omitempty"`
	Members map[string]string   `json:"members,omitempty"`
	Tags    map[string][]string `json:"tags,omitempty"`
	Out     []string            `json:"out,omitempty"`
	Void    []string            `json:"void,omitempty"`
	Rules   []netRule           `json:"rules,omitempty"`
	Roads   map[string][]string `json:"roads,omitempty"`
}

type netVoucher struct {
	V    int      `json:"v"`
	K    string   `json:"k"`
	Name string   `json:"name,omitempty"`
	Tags []string `json:"tags,omitempty"`
	Iat  int64    `json:"iat,omitempty"`
	Exp  int64    `json:"exp,omitempty"`
}

type netCard struct {
	V       int               `json:"v"`
	Agent   string            `json:"agent"`
	Name    string            `json:"name,omitempty"`
	Addr    string            `json:"addr,omitempty"`
	At      int64             `json:"at"`
	Keys    map[string]string `json:"keys,omitempty"`
	Carry   bool              `json:"carry,omitempty"`
	Serving bool              `json:"serving,omitempty"`
}

// netBundle is what the relay answers: everything it keeps for the account.
type netBundle struct {
	Seq  int64 `json:"seq"`
	Same bool  `json:"same,omitempty"`
	// The time on this computer's card as the relay holds it, 0 for none.
	CardAt   int64         `json:"card_at"`
	Policy   *netEnvelope  `json:"policy,omitempty"`
	Vouchers []netEnvelope `json:"vouchers,omitempty"`
	Joins    []netJoin     `json:"joins,omitempty"`
	Cards    []netSigned   `json:"cards,omitempty"`
}

type netAsk struct {
	Have int64      `json:"have"`
	Card *netSigned `json:"card,omitempty"`
	Join *netJoin   `json:"join,omitempty"`
}

// netHeld is what this computer keeps (mesh-net, 0600): documents it has
// verified, the number of the newest policy it ever took, and the first
// computer seen under each voucher.
type netHeld struct {
	Seq      int64             `json:"seq"`
	Rev      int64             `json:"rev"`
	Policy   *netEnvelope      `json:"policy,omitempty"`
	Vouchers []netEnvelope     `json:"vouchers,omitempty"`
	Joins    []netJoin         `json:"joins,omitempty"`
	Cards    []netSigned       `json:"cards,omitempty"`
	Pins     map[string]string `json:"pins,omitempty"`
	// This computer's card as the relay last took it.
	Own *netSigned `json:"own,omitempty"`
}

// ── reading one document ─────────────────────────────────────────────────

// netOpen checks an envelope's signature and gives the text and the key.
// Whether that key speaks for the owner is the caller's question.
func netOpen(e netEnvelope, version string, max int) ([]byte, ed25519.PublicKey, bool) {
	if e.Doc == "" || len(e.Doc) > max || len(e.Cert) > enrollCertMax {
		return nil, nil, false
	}
	by := exactKey(e.By)
	sig := exactBase64(e.Sig, ed25519.SignatureSize)
	if by == nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, false
	}
	if !ed25519.Verify(by, []byte(version+"\n"+e.Doc), sig) {
		return nil, nil, false
	}
	return []byte(e.Doc), by, true
}

// netSignerOK: the device key by speaks for the owner on this machine now.
func netSignerOK(by ed25519.PublicKey, cert json.RawMessage) bool {
	if len(by) != ed25519.PublicKeySize || keyRevoked(by) {
		return false
	}
	passkeys := loadPasskeys()
	if len(passkeys) == 0 {
		// No passkey here, no network from the relay. A key pinned by the
		// install line alone may, on an account older than passkeys, be one
		// the account's server also holds (passkey.go): it commands over the
		// tunnel as it always did, and signs nothing that a relay delivers.
		return false
	}
	if vouchedKey(by) {
		return true
	}
	if len(cert) == 0 {
		return false
	}
	c, ok := parseEnrollCert(string(cert))
	if !ok {
		return false
	}
	sk, via, why := checkEnroll(c, passkeys, time.Now())
	return why == "" && sk.Equal(by) && !passkeyRevoked(via.fp)
}

func netTagsOK(tags []string) ([]string, bool) {
	if len(tags) > netMaxTags {
		return nil, false
	}
	out := append([]string(nil), tags...)
	sort.Strings(out)
	out = slices.Compact(out)
	for _, t := range out {
		if !netTagRE.MatchString(t) {
			return nil, false
		}
	}
	return out, true
}

func netSelOK(s string) bool {
	if s == "*" || putAgentRE.MatchString(s) {
		return true
	}
	t, ok := strings.CutPrefix(s, "tag:")
	return ok && netTagRE.MatchString(t)
}

// netRoadKey reads "<from>><to>".
func netRoadKey(k string) (string, string, bool) {
	from, to, ok := strings.Cut(k, ">")
	if !ok || from == to || !putAgentRE.MatchString(from) || !putAgentRE.MatchString(to) {
		return "", "", false
	}
	return from, to, true
}

// netParsePolicy reads a policy and checks its shape. A policy with anything
// out of shape is not taken at all: half a policy is a different policy.
func netParsePolicy(doc []byte) (netPolicy, bool) {
	var p netPolicy
	if json.Unmarshal(doc, &p) != nil || p.V != 1 || p.Rev < 1 {
		return p, false
	}
	if len(p.Members) > netMaxMembers || len(p.Tags) > netMaxMembers || len(p.Rules) > netMaxRules ||
		len(p.Out) > netMaxTaken || len(p.Void) > netMaxTaken || len(p.Roads) > netMaxMembers*netMaxMembers {
		return p, false
	}
	seen := map[string]bool{}
	for a, k := range p.Members {
		if !putAgentRE.MatchString(a) || exactKey(k) == nil || seen[k] {
			return p, false
		}
		seen[k] = true
	}
	for a, tags := range p.Tags {
		t, ok := netTagsOK(tags)
		if !ok || !putAgentRE.MatchString(a) {
			return p, false
		}
		p.Tags[a] = t
	}
	for _, a := range p.Out {
		if !putAgentRE.MatchString(a) {
			return p, false
		}
	}
	for _, k := range p.Void {
		if exactKey(k) == nil {
			return p, false
		}
	}
	for i, r := range p.Rules {
		if !netSelOK(r.From) || !netSelOK(r.To) || len(r.Svc) == 0 || len(r.Svc) >= meshMaxIn {
			return p, false
		}
		svc := append([]string(nil), r.Svc...)
		sort.Strings(svc)
		svc = slices.Compact(svc)
		for _, s := range svc {
			if s == meshSvcCarry || !meshSvcOK(s) {
				return p, false
			}
		}
		p.Rules[i].Svc = svc
	}
	for k, via := range p.Roads {
		from, to, ok := netRoadKey(k)
		if !ok || len(via) > meshMaxCarriers {
			return p, false
		}
		for i, a := range via {
			if !putAgentRE.MatchString(a) || a == from || a == to || slices.Contains(via[:i], a) {
				return p, false
			}
		}
	}
	return p, true
}

func netParseVoucher(doc []byte) (netVoucher, bool) {
	var v netVoucher
	if json.Unmarshal(doc, &v) != nil || v.V != 1 || exactKey(v.K) == nil || !putNameOK(v.Name) || v.Exp <= 0 {
		return v, false
	}
	tags, ok := netTagsOK(v.Tags)
	if !ok {
		return v, false
	}
	v.Tags = tags
	return v, true
}

func netParseCard(doc []byte) (netCard, bool) {
	var c netCard
	if len(doc) > netCardMax || json.Unmarshal(doc, &c) != nil || c.V != 1 || c.At <= 0 {
		return c, false
	}
	if !putAgentRE.MatchString(c.Agent) || !putNameOK(c.Name) || len(c.Addr) > putAddrMax || len(c.Keys) > netMaxMembers {
		return c, false
	}
	for a, k := range c.Keys {
		if !putAgentRE.MatchString(a) || a == c.Agent || len(k) > 128 {
			return c, false
		}
	}
	return c, true
}

func netCardOK(s netSigned, m ed25519.PublicKey) bool {
	sig := exactBase64(s.Sig, ed25519.SignatureSize)
	return len(sig) == ed25519.SignatureSize && ed25519.Verify(m, []byte(cardSigVersion+"\n"+s.Doc), sig)
}

// ── what the documents say ───────────────────────────────────────────────

type netMember struct {
	Agent string
	Key   string
	Tags  []string
	Name  string
	m     ed25519.PublicKey
}

// netWorld is the held documents read under this machine's trust as it
// stands: on while a policy is held at all, live while the key that signed
// it still speaks for the owner here.
type netWorld struct {
	on, live bool
	rev      int64
	by       ed25519.PublicKey
	policy   netPolicy
	members  map[string]netMember
	cards    map[string]netCard
}

func netPin(agent, key string) string { return agent + "\t" + key }

// netIDPin is where the first key seen for a machine id is kept. No voucher
// key reads like it: those are base64.
func netIDPin(agent string) string { return "id:" + agent }

// netRead works out who is in the network and what each says of itself.
// judge is netSignerOK; a test passes its own.
func netRead(h *netHeld, judge func(ed25519.PublicKey, json.RawMessage) bool) netWorld {
	var w netWorld
	if h == nil || h.Policy == nil {
		return w
	}
	doc, by, ok := netOpen(*h.Policy, netSigVersion, netDocMax)
	if !ok {
		return w
	}
	p, ok := netParsePolicy(doc)
	if !ok {
		return w
	}
	w.on, w.rev, w.by, w.policy = true, p.Rev, by, p
	if !judge(by, h.Policy.Cert) {
		return w
	}
	w.live = true
	w.members, w.cards = map[string]netMember{}, map[string]netCard{}
	out := map[string]bool{}
	for _, a := range p.Out {
		out[a] = true
	}
	keys := map[string]bool{}
	for a, k := range p.Members {
		if out[a] {
			continue
		}
		w.members[a] = netMember{Agent: a, Key: k, Tags: p.Tags[a], m: exactKey(k)}
		keys[k] = true
	}
	void := map[string]bool{}
	for _, k := range p.Void {
		void[k] = true
	}
	vouchers := map[string]netVoucher{}
	for _, e := range h.Vouchers {
		vdoc, vby, ok := netOpen(e, voucherSigVersion, netVoucherMax)
		if !ok || !judge(vby, e.Cert) {
			continue
		}
		if v, ok := netParseVoucher(vdoc); ok && !void[v.K] {
			vouchers[v.K] = v
		}
	}
	joins := append([]netJoin(nil), h.Joins...)
	sort.Slice(joins, func(i, j int) bool { return joins[i].Agent < joins[j].Agent })
	for _, j := range joins {
		v, ok := vouchers[j.K]
		if !ok || out[j.Agent] || !joinOK(j) || h.Pins[j.K] != netPin(j.Agent, j.M) || h.Pins[netIDPin(j.Agent)] != j.M {
			continue
		}
		if have, named := w.members[j.Agent]; named {
			// The policy names this computer outright; a voucher adds its
			// name, and nothing else.
			if have.Key == j.M && have.Name == "" {
				have.Name = v.Name
				w.members[j.Agent] = have
			}
			continue
		}
		if keys[j.M] || len(w.members) >= netMaxMembers {
			continue
		}
		tags := v.Tags
		if t, set := p.Tags[j.Agent]; set {
			tags = t
		}
		w.members[j.Agent] = netMember{Agent: j.Agent, Key: j.M, Tags: tags, Name: v.Name, m: exactKey(j.M)}
		keys[j.M] = true
	}
	for _, s := range h.Cards {
		c, ok := netParseCard([]byte(s.Doc))
		if !ok {
			continue
		}
		m, in := w.members[c.Agent]
		if !in || !netCardOK(s, m.m) {
			continue
		}
		if have, dup := w.cards[c.Agent]; !dup || c.At > have.At {
			w.cards[c.Agent] = c
		}
	}
	return w
}

func (m netMember) matches(sel string) bool {
	if sel == "*" {
		return true
	}
	if t, ok := strings.CutPrefix(sel, "tag:"); ok {
		return slices.Contains(m.Tags, t)
	}
	return m.Agent == sel
}

// netName is what a computer is called here: what it calls itself, else what
// its voucher called it.
func (w netWorld) name(agent string) string {
	if c, ok := w.cards[agent]; ok && c.Name != "" {
		return c.Name
	}
	return w.members[agent].Name
}

type netPair struct {
	from, to string
	svc      []string
	via      []string
}

// netPairs spells the rules out: one line for each pair of computers a rule
// lets reach, with every service any rule gives it and the road the policy
// names for it. A road through a computer that is not in the network is no
// road: the pair goes straight.
func netPairs(w netWorld) []netPair {
	agents := make([]string, 0, len(w.members))
	for a := range w.members {
		agents = append(agents, a)
	}
	sort.Strings(agents)
	got := map[string]*netPair{}
	var order []string
	for _, r := range w.policy.Rules {
		for _, f := range agents {
			if !w.members[f].matches(r.From) {
				continue
			}
			for _, t := range agents {
				if t == f || !w.members[t].matches(r.To) {
					continue
				}
				k := f + ">" + t
				p := got[k]
				if p == nil {
					p = &netPair{from: f, to: t}
					got[k] = p
					order = append(order, k)
				}
				p.svc = append(p.svc, r.Svc...)
			}
		}
	}
	sort.Strings(order)
	out := make([]netPair, 0, len(order))
	for _, k := range order {
		p := got[k]
		sort.Strings(p.svc)
		p.svc = slices.Compact(p.svc)
		if len(p.svc) > meshMaxIn-1 {
			p.svc = p.svc[:meshMaxIn-1]
		}
		via := w.policy.Roads[k]
		good := len(via) <= meshMaxCarriers
		for _, a := range via {
			if _, in := w.members[a]; !in || a == p.from || a == p.to {
				good = false
			}
		}
		if good {
			p.via = append([]string(nil), via...)
		}
		out = append(out, *p)
	}
	return out
}

// netEntries is this computer's own row of the network: the entry it holds
// for each other computer the rules tie it to. Who holds whom is what the
// page's meshPlan worked out before this: the computers a rule names (from,
// to, the ones in between) and those that say they carry each hold one
// another; a computer in between takes "carry" from the one just before it.
func netEntries(w netWorld, self string) []meshPeer {
	if !w.live {
		return nil
	}
	if _, in := w.members[self]; !in {
		return nil
	}
	type rel struct {
		in  map[string]bool
		via []string
	}
	rels := map[string]*rel{} // what each other computer is to this one
	at := func(s string) *rel {
		r := rels[s]
		if r == nil {
			r = &rel{in: map[string]bool{}}
			rels[s] = r
		}
		return r
	}
	mem := map[string]bool{}
	for a, c := range w.cards {
		if c.Carry {
			mem[a] = true
		}
	}
	for _, p := range netPairs(w) {
		chain := append(append([]string{p.from}, p.via...), p.to)
		for _, a := range chain {
			mem[a] = true
		}
		if p.to == self {
			for _, s := range p.svc {
				at(p.from).in[s] = true
			}
		}
		if p.from == self {
			at(p.to).via = p.via
		}
		for i := 1; i < len(chain); i++ {
			if chain[i-1] == self {
				at(chain[i])
			}
			if chain[i] == self {
				r := at(chain[i-1])
				if i < len(chain)-1 {
					r.in[meshSvcCarry] = true
				}
			}
		}
	}
	if !mem[self] {
		return nil
	}
	var names []string
	for a := range mem {
		if a != self {
			names = append(names, a)
		}
	}
	// The computers a rule ties to this one first: where there are more than
	// a machine holds, the ones that only carry are the ones left out.
	sort.Slice(names, func(i, j int) bool {
		ri, rj := rels[names[i]] != nil, rels[names[j]] != nil
		if ri != rj {
			return ri
		}
		return names[i] < names[j]
	})
	by := base64.StdEncoding.EncodeToString(w.by)
	var out []meshPeer
	used := map[string]bool{}
	for _, s := range names {
		if len(out) >= meshMaxPeers {
			break
		}
		m, c := w.members[s], w.cards[s]
		key := c.Keys[self]
		if key == "" || used[key] {
			// It has not said which key it comes from: nothing to hold
			// yet. One that has said no address can still be answered.
			continue
		}
		e := meshPeer{Agent: s, Name: w.name(s), Addr: c.Addr, Key: key, ID: m.Key, By: by}
		if r := rels[s]; r != nil {
			for svc := range r.in {
				e.In = append(e.In, svc)
			}
			for _, a := range r.via {
				if a != self && a != s {
					e.Via = append(e.Via, a)
				}
			}
		}
		p, ok := meshParsePeer(e)
		if !ok {
			continue
		}
		p.net = true
		used[key] = true
		out = append(out, p)
	}
	return out
}

// ── taking what the relay hands out ──────────────────────────────────────

// netMerge takes a bundle into what is held, document by document, each on
// its own signature. It reports whether anything held changed.
func netMerge(h *netHeld, b netBundle, judge func(ed25519.PublicKey, json.RawMessage) bool) bool {
	changed := false
	if b.Policy != nil {
		if doc, by, ok := netOpen(*b.Policy, netSigVersion, netDocMax); ok && judge(by, b.Policy.Cert) {
			if p, ok := netParsePolicy(doc); ok && p.Rev > h.Rev {
				e := *b.Policy
				h.Policy, h.Rev, changed = &e, p.Rev, true
			}
		}
	}
	// Vouchers and joins are the relay's list as it stands: a computer that
	// was uninstalled or forgotten is gone from it, and goes from here with
	// it. Leaving one out is the most the relay can do with that (the pins
	// below see to the rest), and a computer it leaves out is only cut off.
	have := map[string]netVoucher{}
	var vouchers []netEnvelope
	now := time.Now().Unix() + relayClock.Load()
	for _, e := range b.Vouchers {
		doc, by, ok := netOpen(e, voucherSigVersion, netVoucherMax)
		if !ok || !judge(by, e.Cert) {
			continue
		}
		v, ok := netParseVoucher(doc)
		if _, dup := have[v.K]; !ok || dup || len(vouchers) >= netMaxMembers {
			continue
		}
		have[v.K] = v
		vouchers = append(vouchers, e)
	}
	var joins []netJoin
	for _, j := range b.Joins {
		v, vouched := have[j.K]
		if !vouched || !joinOK(j) || len(joins) >= netMaxMembers ||
			slices.ContainsFunc(joins, func(x netJoin) bool { return x.K == j.K || x.Agent == j.Agent }) {
			continue
		}
		// An id stays with the first key seen for it.
		if m, set := h.Pins[netIDPin(j.Agent)]; set && m != j.M {
			continue
		}
		// The first computer seen under a voucher is the only one ever
		// taken under it, whatever the relay shows later.
		pin := netPin(j.Agent, j.M)
		if was, set := h.Pins[j.K]; set {
			if was != pin {
				continue
			}
		} else {
			// Seen for the first time: only under a voucher still good.
			if now > v.Exp+int64(commandSkew/time.Second) || len(h.Pins)+2 > netMaxPins {
				continue
			}
			if h.Pins == nil {
				h.Pins = map[string]string{}
			}
			h.Pins[j.K] = pin
			h.Pins[netIDPin(j.Agent)] = j.M
			changed = true
		}
		joins = append(joins, j)
	}
	if !reflect.DeepEqual(h.Vouchers, vouchers) || !reflect.DeepEqual(h.Joins, joins) {
		h.Vouchers, h.Joins, changed = vouchers, joins, true
	}
	// Cards last: whose signature a card needs is known only now.
	w := netRead(h, judge)
	held := map[string]int{}
	kept := h.Cards[:0:0]
	for _, s := range h.Cards {
		c, ok := netParseCard([]byte(s.Doc))
		if !ok {
			changed = true
			continue
		}
		if _, in := w.members[c.Agent]; w.live && !in {
			changed = true
			continue
		}
		held[c.Agent] = len(kept)
		kept = append(kept, s)
	}
	h.Cards = kept
	for _, s := range b.Cards {
		c, ok := netParseCard([]byte(s.Doc))
		if !ok {
			continue
		}
		m, in := w.members[c.Agent]
		if !in || !netCardOK(s, m.m) {
			continue
		}
		if i, dup := held[c.Agent]; dup {
			old, _ := netParseCard([]byte(h.Cards[i].Doc))
			if c.At <= old.At {
				continue
			}
			h.Cards[i] = s
		} else {
			held[c.Agent] = len(h.Cards)
			h.Cards = append(h.Cards, s)
		}
		changed = true
	}
	if b.Seq != h.Seq {
		h.Seq, changed = b.Seq, true
	}
	return changed
}

var netState struct {
	sync.Mutex
	loaded bool
	held   netHeld
	world  netWorld
	synced time.Time
	// Nothing is asked again before an hour past this: set when the relay
	// said it keeps no network, and nearer to now after a request that failed.
	absent time.Time
	told   bool
	// The relay would not keep this computer's card (it keeps one only for
	// a computer it counts in): not offered again before this, or before
	// the relay's number moves.
	cardHold time.Time
}

// netHintSeq is the number the relay last said its documents stand at, -1
// until it has said one.
var netHintSeq atomic.Int64

var netWake = make(chan struct{}, 1)

func init() { netHintSeq.Store(-1) }

// netHint files what a push response said (hint.go): the number alone. It
// selects when this computer asks; what it then takes stands on signatures.
func netHint(seq int64) {
	if seq < 0 {
		return
	}
	if was := netHintSeq.Swap(seq); was == seq {
		return
	} else {
		netState.Lock()
		if was < 0 {
			// The relay keeps the network after all: no waiting out the
			// hour an older relay's answer set.
			netState.absent = time.Time{}
		}
		// Its documents moved: it may count this computer in by now.
		netState.cardHold = time.Time{}
		netState.Unlock()
	}
	select {
	case netWake <- struct{}{}:
	default:
	}
}

func netLoadLocked() {
	if netState.loaded {
		return
	}
	netState.loaded = true
	p := meshPath(netFile)
	if p == "" {
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var h netHeld
	if json.Unmarshal(b, &h) != nil {
		warnf("net: %s is unreadable; this computer asks the relay for the network again", p)
		return
	}
	netState.held = h
}

func netSaveLocked() error {
	p := meshPath(netFile)
	if p == "" {
		return errNoRelayNet
	}
	b, err := json.Marshal(netState.held)
	if err != nil {
		return err
	}
	tmp := p + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return renameOver(tmp, p)
}

// netRefresh reads what is held under the trust this machine has now and
// hands mesh.go the entries: on start, after every answer from the relay,
// and every minute, since a key unpinned here changes what counts.
func netRefresh() netWorld {
	netState.Lock()
	netLoadLocked()
	w := netRead(&netState.held, netSignerOK)
	netState.world = w
	netState.Unlock()
	self := agentID()
	var entries []meshPeer
	if m, in := w.members[self]; in && m.Key == machinePublic() {
		// Only as the computer the documents mean: an id that now has
		// another key (a seed lost, an id given to a second machine) is
		// not the one the owner let in.
		entries = netEntries(w, self)
	}
	meshSetNet(entries, w.on)
	if w.on {
		// What pages sent before is over for good: a policy once held is
		// never un-held, so the old list could only come back by mistake.
		meshDropPageList()
	}
	return w
}

// netRooted: a passkey is pinned here, which is what a network document's
// signature is traced back to.
func netRooted() bool { return len(loadPasskeys()) > 0 }

// netLive: a policy is held and its signer still speaks for the owner here.
// Asked on every stream, so a key unpinned ends what stood on it at once.
func netLive() bool {
	netState.Lock()
	netLoadLocked()
	e := netState.held.Policy
	w := netState.world
	netState.Unlock()
	return e != nil && w.on && netSignerOK(w.by, e.Cert)
}

// netView is the network as the command line and a page are told of it.
//
// Print is the fingerprint of this computer's key, not the key: the command
// line is told no key and no address (mesh_local.go).
type netView struct {
	Rev    int64  `json:"rev"`
	Member bool   `json:"member"`
	Print  string `json:"print"`
}

func netViewNow() netView {
	netState.Lock()
	netLoadLocked()
	w := netState.world
	netState.Unlock()
	var v netView
	mine := machinePublic()
	if raw := exactKey(mine); raw != nil {
		v.Print = keyFingerprint(raw)
	}
	if w.live {
		v.Rev = w.rev
		m, in := w.members[agentID()]
		v.Member = in && m.Key == mine
	}
	return v
}

// netOwnCard is this computer's card as it stands now, for the computers
// the held documents name. changed: it differs from the one the relay took.
func netOwnCard(w netWorld) (netSigned, bool) {
	self := agentID()
	priv, err := machineKey()
	if self == "" || err != nil {
		return netSigned{}, false
	}
	c := netCard{V: 1, Agent: self, Name: agentLabel(), Addr: directAddress(), Keys: map[string]string{},
		Carry: meshCarrying(), Serving: meshServing()}
	var dests []string
	for a := range w.members {
		dests = append(dests, a)
	}
	sort.Strings(dests)
	for _, a := range dests {
		if a == self || len(c.Keys) >= netMaxMembers {
			continue
		}
		k, err := meshKeyFor(a)
		if err != nil {
			return netSigned{}, false
		}
		text, _ := k.Public().MarshalText()
		c.Keys[a] = string(text)
	}
	netState.Lock()
	own := netState.held.Own
	netState.Unlock()
	// By the relay's clock where this one is off: the relay takes no card
	// from the future.
	c.At = time.Now().Unix() + relayClock.Load()
	if own != nil {
		if was, ok := netParseCard([]byte(own.Doc)); ok {
			same := was
			same.At = 0
			now := c
			now.At = 0
			a, _ := json.Marshal(same)
			b, _ := json.Marshal(now)
			if bytes.Equal(a, b) {
				return *own, false
			}
			if c.At <= was.At {
				c.At = was.At + 1
			}
		}
	}
	doc, err := json.Marshal(c)
	if err != nil || len(doc) > netCardMax {
		return netSigned{}, false
	}
	sig := ed25519.Sign(priv, append([]byte(cardSigVersion+"\n"), doc...))
	return netSigned{Doc: string(doc), Sig: base64.StdEncoding.EncodeToString(sig)}, true
}

// netJoinOwed is this computer's join while the documents held do not
// show it yet.
func netJoinOwed() (netJoin, bool) {
	j, ok := loadJoin()
	if !ok {
		return j, false
	}
	netState.Lock()
	defer netState.Unlock()
	for _, have := range netState.held.Joins {
		if have.K == j.K && have.M == j.M && have.Agent == j.Agent {
			return j, false
		}
	}
	return j, true
}

func netPost(client *http.Client, base, token, agent string, ask netAsk) (netBundle, int, error) {
	var out netBundle
	body, err := json.Marshal(ask)
	if err != nil {
		return out, 0, err
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(base, "/")+"/net?agent="+url.QueryEscape(agent), bytes.NewReader(body))
	if err != nil {
		return out, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "subnsub-helper")
	relaySign(req, agent, body)
	resp, err := client.Do(req)
	if err != nil {
		return out, 0, err
	}
	defer resp.Body.Close()
	noteRelayDate(resp.Header)
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return out, resp.StatusCode, errStatus(resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, netBundleMax+1))
	if err != nil || len(raw) > netBundleMax {
		return out, resp.StatusCode, errNoRelayNet
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, resp.StatusCode, err
	}
	return out, resp.StatusCode, nil
}

// netSync asks the relay, takes what it answers, and sends this computer's
// card and join where the relay does not hold them as they are. A roster
// that grew changes the card (a key for each computer), so it goes round
// again, a few times at most. full asks for every document whatever number
// this computer holds: what it would not take last time (a device key not
// yet vouched for here) may count by now.
func netSync(client *http.Client, base, token string, full bool) error {
	agent := agentID()
	if agent == "" || token == "" {
		return errNoRelayNet
	}
	for round := 0; round < 3; round++ {
		w := netRefresh()
		card, cardNew := netOwnCard(w)
		join, joinOwed := netJoinOwed()
		netState.Lock()
		ask := netAsk{Have: netState.held.Seq}
		if cardNew && time.Now().Before(netState.cardHold) && !full {
			cardNew = false
		}
		netState.Unlock()
		if full && round == 0 {
			ask.Have = -1
		}
		if cardNew {
			ask.Card = &card
		}
		if joinOwed {
			ask.Join = &join
		}
		b, status, err := netPost(client, base, token, agent, ask)
		if err != nil {
			if status == http.StatusNotFound || status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented {
				return errNoRelayNet
			}
			if status == http.StatusLocked {
				netState.Lock()
				told := netState.told
				netState.told = true
				netState.Unlock()
				if !told {
					warnf("net: the relay does not take this computer's key for its machine id; remove this computer's card in the Dashboard and run its install line again")
				}
			}
			return err
		}
		netState.Lock()
		netState.told = false
		changed := false
		taken := true
		switch own := netState.held.Own; {
		case cardNew:
			// Taken when the relay holds it as sent, and only then: it
			// stores no card for an id it has not yet seen push.
			if at, ok := netParseCard([]byte(card.Doc)); ok && b.CardAt == at.At {
				netState.held.Own, changed = &card, true
			} else {
				taken = false
				netState.cardHold = time.Now().Add(netSafetyWait)
			}
		case own != nil:
			if at, ok := netParseCard([]byte(own.Doc)); !ok || b.CardAt != at.At {
				// The relay no longer has it: it goes again.
				netState.held.Own, changed = nil, true
			}
		}
		if !b.Same && netMerge(&netState.held, b, netSignerOK) {
			changed = true
		}
		var saveErr error
		if changed {
			saveErr = netSaveLocked()
		}
		netState.synced = time.Now()
		netState.Unlock()
		if saveErr != nil {
			warnf("net: could not keep the network's documents: %v", saveErr)
		}
		if !taken {
			// Not again at once: when the relay's number moves, or in ten
			// minutes.
			return nil
		}
		if _, again := netOwnCard(netRefresh()); !again {
			return nil
		}
	}
	return nil
}

// netLoop keeps this computer's copy of the network: on start, when a push
// response says the relay's documents moved, when this computer's own card
// changed, and every ten minutes whatever happens. A join the relay or this
// machine does not take yet rides those requests; it is no reason for one.
func netLoop(base string, tok *tokenBox) {
	if !meshSupported {
		return
	}
	takeJoinSeed()
	client := &http.Client{
		Timeout:   netAskTimeout,
		Transport: relayTransport(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	fails := 0
	for {
		if meshOff() || !netRooted() {
			// Nobody whose documents would count, or the switch is off:
			// nothing is asked, and nothing held is in force (meshOn).
			time.Sleep(netTick)
			continue
		}
		_, cardNew := netOwnCard(netRefresh())
		netState.Lock()
		seq, synced, absent := netState.held.Seq, netState.synced, netState.absent
		if time.Now().Before(netState.cardHold) {
			cardNew = false
		}
		netState.Unlock()
		hint := netHintSeq.Load()
		full := synced.IsZero() || time.Since(synced) >= netSafetyWait
		due := full || cardNew || (hint >= 0 && hint != seq)
		if !absent.IsZero() && time.Since(absent) < netAbsentWait {
			due = false
		}
		if due {
			err := netSync(client, base, tok.get(), full)
			netState.Lock()
			switch {
			case err == nil:
				fails = 0
				netState.absent = time.Time{}
			case err == errNoRelayNet:
				netState.absent = time.Now()
			default:
				fails++
				// Not again before the backoff, whatever the ticks in
				// between find due.
				netState.absent = time.Now().Add(-netAbsentWait + time.Duration(min(fails, 10))*netTick)
			}
			netState.Unlock()
		}
		select {
		case <-netWake:
		case <-time.After(netTick):
		}
	}
}
