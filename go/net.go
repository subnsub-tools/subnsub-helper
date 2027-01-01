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
// HOW WIDE THE NETWORK MAY BE is the owner's passkey's to say (2026-12-07).
// A device key is used by whatever runs in its browser: an extension, malware,
// a proxy that rewrites the page. So a policy may carry an approval (ok): a
// list of members, tags, rules and vouchers not yet used, numbered, with the
// passkey's signature over its hash, made on the approving page where the
// owner pressed a button for it. A machine that has taken one lets a policy
// give only what the newest approval it has seen lists; anything more a
// policy says is not in force here. Taking away needs no passkey: a computer
// put out, a voucher voided, and what the policy lists as cut are remembered
// here until a newer approval, so that a device key cannot put back what the
// owner took away. (A machine that was off when something was taken away
// has not seen it go: it can be shown the approval it last took, with the
// policy as it was. No signature of a device's can be told from another.)
// A machine that held a policy before it met any approval goes on as it
// did until it meets one; one that takes its first policy from the relay
// (netSync) takes nothing without one.
//
// WHAT THE RELAY CAN STILL DO is keep a newer document back. A policy with
// a lower number than the one held is never taken, a card older than the
// one held neither, and what is held outlives the relay's forgetting it.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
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
	"strconv"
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
	netOkSigVersion   = "subnsub-net-ok-v1"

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
	// What an approval lists, as text, and what a policy says was taken away
	// since: one line for each service of a rule and each tag.
	netOkSetMax = 96 << 10
	netMaxCut   = 4096
	netCutMax   = 200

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
	// The passkey's word on how wide the network may be, and what the owner
	// has taken away since it was given (netCutRule, netCutTag).
	Ok  *netOk   `json:"ok,omitempty"`
	Cut []string `json:"cut,omitempty"`
}

// netOk is an approval as a policy carries it: the list, as the text whose
// hash the passkey signed, and the assertion.
type netOk struct {
	Set string `json:"set"`
	AD  string `json:"ad"`
	CD  string `json:"cd"`
	Sig string `json:"sig"`
}

// netOkSet is what an approval lists. N numbers it: the device's clock, as a
// policy's rev is. Vouch is the vouchers nobody has joined under yet, by
// their key, each with the tags its computer may take.
type netOkSet struct {
	N       int64               `json:"n"`
	Members map[string]string   `json:"members,omitempty"`
	Tags    map[string][]string `json:"tags,omitempty"`
	Rules   []netRule           `json:"rules,omitempty"`
	Vouch   map[string][]string `json:"vouch,omitempty"`
	// Exp is the day each of those vouchers runs out, as the passkey was
	// shown it: a device's key cannot give one a longer life.
	Exp map[string]int64 `json:"exp,omitempty"`
}

// netAllow is the newest approval this machine has taken, and what has been
// taken away since. By is the passkey that signed it; "" with nothing
// listed is a machine that has met no approval and takes nothing without.
type netAllow struct {
	N       int64               `json:"n"`
	By      string              `json:"by,omitempty"`
	Members map[string]string   `json:"members,omitempty"`
	Tags    map[string][]string `json:"tags,omitempty"`
	Rules   []netRule           `json:"rules,omitempty"`
	Vouch   map[string][]string `json:"vouch,omitempty"`
	Exp     map[string]int64    `json:"exp,omitempty"`
	Out     []string            `json:"out,omitempty"`
	Void    []string            `json:"void,omitempty"`
	Cut     []string            `json:"cut,omitempty"`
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
	// It measures the roads to the other computers that say the same
	// (mesh_probe.go), and may be measured by them.
	Measure bool `json:"measure,omitempty"`
	// The base networks it is on (Tailscale for now), each with the door it
	// answers at there. Two computers that name the same one reach each
	// other by that network's own rules, whatever the policy says of the
	// pair (netBasePeers).
	Nets []netCardNet `json:"nets,omitempty"`
	// A computer with no base network of its own, whose router is on one:
	// the computers whose doors there it gets to (put_tailnet.go,
	// putTnReachNow). It is on that network for them, by the router.
	Reach []string `json:"reach,omitempty"`
}

// netCardNet is one base network on a card: its kind (privroad.go's names),
// which one of that kind, and this computer's door on it.
type netCardNet struct {
	Kind string `json:"k"`
	ID   string `json:"id"`
	Addr string `json:"a,omitempty"`
}

// netCardNets is how many base networks one card may name.
const netCardNets = 8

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
	// How wide the passkey lets the network be here; nil on a machine that
	// held a policy before it met any approval.
	Allow *netAllow `json:"allow,omitempty"`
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
	if len(p.Out) > netMaxTaken || len(p.Void) > netMaxTaken || len(p.Roads) > netMaxMembers*netMaxMembers || len(p.Cut) > netMaxCut {
		return p, false
	}
	if !netGrantsOK(&p) {
		return p, false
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
	for _, c := range p.Cut {
		if c == "" || len(c) > netCutMax {
			return p, false
		}
	}
	if ok := p.Ok; ok != nil {
		// Its shape; whose signature it is, and what it lists, is read where
		// it is taken (netRatchet).
		if ok.Set == "" || len(ok.Set) > netOkSetMax || exactBase64(ok.AD, enrollAuthDataMax) == nil ||
			exactBase64(ok.CD, enrollClientDataMax) == nil || exactBase64(ok.Sig, 1024) == nil {
			return p, false
		}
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

// netGrantsOK checks the members, tags and rules of a policy, or of an
// approval read as one, and puts tags and services in order.
func netGrantsOK(p *netPolicy) bool {
	if len(p.Members) > netMaxMembers || len(p.Tags) > netMaxMembers || len(p.Rules) > netMaxRules {
		return false
	}
	seen := map[string]bool{}
	for a, k := range p.Members {
		if !putAgentRE.MatchString(a) || exactKey(k) == nil || seen[k] {
			return false
		}
		seen[k] = true
	}
	for a, tags := range p.Tags {
		t, ok := netTagsOK(tags)
		if !ok || !putAgentRE.MatchString(a) {
			return false
		}
		p.Tags[a] = t
	}
	for i, r := range p.Rules {
		if !netSelOK(r.From) || !netSelOK(r.To) || len(r.Svc) == 0 || len(r.Svc) >= meshMaxIn {
			return false
		}
		svc := append([]string(nil), r.Svc...)
		sort.Strings(svc)
		svc = slices.Compact(svc)
		for _, s := range svc {
			if s == meshSvcCarry || !meshSvcOK(s) {
				return false
			}
		}
		p.Rules[i].Svc = svc
	}
	return true
}

// ── the passkey's word ───────────────────────────────────────────────────

// netCutRule and netCutTag are how a policy names one thing taken away: a
// service of a rule, a tag of a computer. No selector holds a space or ">",
// no machine id a "#".
func netCutRule(from, to, svc string) string { return from + ">" + to + " " + svc }
func netCutTag(agent, tag string) string     { return agent + "#" + tag }

// netOkChallenge is the 32 bytes the passkey must have been asked to sign
// for an approval of this text: the text's hash, in base64 as the approving
// page is handed it, as one length-prefixed field under a version line of
// its own (passkey.go, enrollChallenge).
func netOkChallenge(set string) []byte {
	d := sha256.Sum256([]byte(set))
	f := base64.StdEncoding.EncodeToString(d[:])
	sum := sha256.Sum256([]byte(netOkSigVersion + "\n" + strconv.Itoa(len(f)) + ":" + f + "\n"))
	return sum[:]
}

// netParseOkSet reads what an approval lists and checks its shape, as a
// policy's is checked.
func netParseOkSet(text string) (netOkSet, bool) {
	var s netOkSet
	if text == "" || len(text) > netOkSetMax || !netOkStrict(text) || json.Unmarshal([]byte(text), &s) != nil || s.N < 1 {
		return s, false
	}
	p := netPolicy{Members: s.Members, Tags: s.Tags, Rules: s.Rules}
	if !netGrantsOK(&p) || len(s.Vouch) > netMaxMembers || len(s.Exp) != len(s.Vouch) {
		return s, false
	}
	for k, tags := range s.Vouch {
		t, ok := netTagsOK(tags)
		if !ok || exactKey(k) == nil || s.Exp[k] <= 0 {
			return s, false
		}
		s.Vouch[k] = t
	}
	return s, true
}

// netOkStrict: the text names each thing once and by its exact name. Go's
// decoder takes "Members" for "members" and the last of two fields of one
// name; a page reads neither that way, and one text must not be two lists.
func netOkStrict(text string) bool {
	dec := json.NewDecoder(strings.NewReader(text))
	var walk func(where string) bool
	walk = func(where string) bool {
		t, err := dec.Token()
		if err != nil {
			return false
		}
		d, open := t.(json.Delim)
		if !open {
			return true
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				k, str := kt.(string)
				if err != nil || !str || seen[k] {
					return false
				}
				seen[k] = true
				switch where {
				case "":
					if !slices.Contains([]string{"n", "members", "tags", "rules", "vouch", "exp"}, k) {
						return false
					}
				case "rules[]":
					if k != "from" && k != "to" && k != "svc" {
						return false
					}
				}
				next := k
				if where != "" {
					next = where + "." + k
				}
				if !walk(next) {
					return false
				}
			}
		case '[':
			for dec.More() {
				if !walk(where + "[]") {
					return false
				}
			}
		default:
			return false
		}
		_, err = dec.Token() // the closing delimiter
		return err == nil
	}
	if !walk("") {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}

// netOkBy: the passkey pinned here, and not removed, whose signature an
// approval carries.
func netOkBy(ok netOk) (string, bool) {
	ad := exactBase64(ok.AD, enrollAuthDataMax)
	cd := exactBase64(ok.CD, enrollClientDataMax)
	sig := exactBase64(ok.Sig, 1024)
	if ad == nil || cd == nil || sig == nil {
		return "", false
	}
	// A passkey a browser's key added from afar (runPasskey) may vouch for
	// browsers; it does not say how wide the network may be. Otherwise the
	// key this is meant to hold back could name its own approver.
	var pinned []passkey
	for _, p := range loadPasskeys() {
		if !p.byKey && !passkeyRevoked(p.fp) {
			pinned = append(pinned, p)
		}
	}
	p, why := assertedBy(ad, cd, sig, netOkChallenge(ok.Set), pinned)
	return p.fp, why == ""
}

// netAllowStands: the passkey that gave this approval is still pinned here.
// One that is not approved nothing: what it listed is not in force.
func netAllowStands(a *netAllow) bool {
	if a.By == "" {
		return true
	}
	for _, p := range loadPasskeys() {
		if p.fp == a.By {
			return !p.byKey && !passkeyRevoked(p.fp)
		}
	}
	return false
}

// netOwned: a passkey that may say how wide the network is is pinned here.
func netOwned() bool {
	for _, p := range loadPasskeys() {
		if !p.byKey && !passkeyRevoked(p.fp) {
			return true
		}
	}
	return false
}

// netFrozen is what a machine that held a policy before it met any approval
// is held to from then on: what that policy gave, and the vouchers it knew.
// Nothing wider counts until a passkey says so.
func netFrozen(h *netHeld) *netAllow {
	a := &netAllow{}
	if h.Policy == nil {
		return a
	}
	doc, _, ok := netOpen(*h.Policy, netSigVersion, netDocMax)
	if !ok {
		return a
	}
	p, ok := netParsePolicy(doc)
	if !ok {
		return a
	}
	a.Members, a.Tags, a.Rules = map[string]string{}, p.Tags, p.Rules
	for id, k := range p.Members {
		if !slices.Contains(p.Out, id) {
			a.Members[id] = k
		}
	}
	for _, e := range h.Vouchers {
		vdoc, _, ok := netOpen(e, voucherSigVersion, netVoucherMax)
		if !ok {
			continue
		}
		if v, ok := netParseVoucher(vdoc); ok && !slices.Contains(p.Void, v.K) {
			if a.Vouch == nil {
				a.Vouch, a.Exp = map[string][]string{}, map[string]int64{}
			}
			a.Vouch[v.K], a.Exp[v.K] = v.Tags, v.Exp
		}
	}
	return a
}

// netRatchet brings what is allowed here up to the policy held: a newer
// approval replaces the one kept, and what the policy takes away is
// remembered against the one kept. first: this policy is the first this
// machine ever took from the relay; with no approval in it, nothing is.
// It reports whether what is kept changed.
func netRatchet(h *netHeld, first bool) bool {
	if h.Policy == nil {
		return false
	}
	doc, _, ok := netOpen(*h.Policy, netSigVersion, netDocMax)
	if !ok {
		return false
	}
	p, ok := netParsePolicy(doc)
	if !ok {
		return false
	}
	changed := false
	var n int64
	if p.Ok != nil {
		if set, good := netParseOkSet(p.Ok.Set); good {
			n = set.N
			if h.Allow == nil || set.N > h.Allow.N {
				if fp, signed := netOkBy(*p.Ok); signed {
					h.Allow = &netAllow{N: set.N, By: fp, Members: set.Members, Tags: set.Tags, Rules: set.Rules, Vouch: set.Vouch, Exp: set.Exp}
					changed = true
				}
			}
		}
	}
	if h.Allow == nil {
		if !first {
			return changed
		}
		h.Allow, changed = &netAllow{}, true
	}
	a := h.Allow
	// Only what the approval lists is remembered as gone: a policy cannot
	// fill these with names that mean nothing here.
	for _, id := range p.Out {
		if slices.Contains(a.Out, id) || len(a.Out) >= netMaxTaken {
			continue
		}
		_, in := a.Members[id]
		for k := range a.Vouch {
			in = in || strings.HasPrefix(h.Pins[k], id+"\t")
		}
		if in {
			a.Out, changed = append(a.Out, id), true
		}
	}
	for _, k := range p.Void {
		// A voucher somebody joined under here has done its work: the
		// computer it let in stays (netRead), and no other comes under it.
		if _, in := a.Vouch[k]; !in || h.Pins[k] != "" || slices.Contains(a.Void, k) || len(a.Void) >= netMaxTaken {
			continue
		}
		a.Void, changed = append(a.Void, k), true
	}
	// What a policy says was cut is cut from the approval it rides with:
	// said of an older one, it says nothing of what this one gave since.
	if n == a.N && len(p.Cut) > 0 {
		listed := map[string]bool{}
		for _, r := range a.Rules {
			for _, s := range r.Svc {
				listed[netCutRule(r.From, r.To, s)] = true
			}
		}
		for id, tags := range a.Tags {
			for _, t := range tags {
				listed[netCutTag(id, t)] = true
			}
		}
		for k, tags := range a.Vouch {
			if id, _, ok := strings.Cut(h.Pins[k], "\t"); ok {
				for _, t := range tags {
					listed[netCutTag(id, t)] = true
				}
			}
		}
		for _, c := range p.Cut {
			if listed[c] && !slices.Contains(a.Cut, c) && len(a.Cut) < netMaxCut {
				a.Cut, changed = append(a.Cut, c), true
			}
		}
	}
	return changed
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
	if len(c.Nets) > netCardNets {
		return c, false
	}
	for _, n := range c.Nets {
		if len(n.Kind) > 16 || len(n.ID) > 160 || len(n.Addr) > 64 {
			return c, false
		}
	}
	if len(c.Reach) > netMaxMembers {
		return c, false
	}
	for _, a := range c.Reach {
		if !putAgentRE.MatchString(a) || a == c.Agent {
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
	// With an approval taken, the policy gives only what it lists and
	// nothing taken away since. tagsOf and the rules below see to the tags
	// and the services; who is a member is settled here.
	allow := h.Allow
	if allow != nil && !netAllowStands(allow) {
		allow = &netAllow{}
	}
	gone, cut := map[string]bool{}, map[string]bool{}
	if allow != nil {
		for _, a := range allow.Out {
			gone[a] = true
		}
		for _, c := range allow.Cut {
			cut[c] = true
		}
		for _, c := range p.Cut {
			cut[c] = true
		}
	}
	// The voucher of the approval's under which this machine saw a computer
	// join, by that computer and its key; "" for none.
	under := func(agent, key string) string {
		if allow == nil {
			return ""
		}
		for k := range allow.Vouch {
			if h.Pins[k] == netPin(agent, key) && h.Pins[netIDPin(agent)] == key {
				return k
			}
		}
		return ""
	}
	tagsOf := func(agent string, tags, may []string) []string {
		if allow == nil {
			return tags
		}
		var out []string
		for _, t := range tags {
			if slices.Contains(may, t) && !cut[netCutTag(agent, t)] {
				out = append(out, t)
			}
		}
		return out
	}
	out := map[string]bool{}
	for _, a := range p.Out {
		out[a] = true
	}
	keys := map[string]bool{}
	unlisted := map[string]string{} // named by the policy, and not let in by it
	for a, k := range p.Members {
		if out[a] {
			continue
		}
		tags := p.Tags[a]
		if allow != nil {
			may, listed := allow.Tags[a], allow.Members[a] == k
			if _, named := allow.Members[a]; !listed && !named {
				// Not on the list by name: the computer that joined under
				// a voucher on it, as this machine saw. An id the list
				// gives to another key is that key's alone.
				v := under(a, k)
				may, listed = allow.Vouch[v], v != ""
			}
			if !listed || gone[a] {
				unlisted[a] = k
				continue
			}
			tags = tagsOf(a, tags, may)
		}
		w.members[a] = netMember{Agent: a, Key: k, Tags: tags, m: exactKey(k)}
		keys[k] = true
	}
	void := map[string]bool{}
	for _, k := range p.Void {
		void[k] = true
	}
	if allow != nil {
		for _, k := range allow.Void {
			void[k] = true
		}
	}
	vouchers := map[string]netVoucher{}
	for _, e := range h.Vouchers {
		vdoc, vby, ok := netOpen(e, voucherSigVersion, netVoucherMax)
		if !ok || !judge(vby, e.Cert) {
			continue
		}
		v, ok := netParseVoucher(vdoc)
		if !ok || void[v.K] {
			continue
		}
		if allow != nil {
			if _, listed := allow.Vouch[v.K]; !listed {
				continue
			}
		}
		vouchers[v.K] = v
	}
	joins := append([]netJoin(nil), h.Joins...)
	sort.Slice(joins, func(i, j int) bool { return joins[i].Agent < joins[j].Agent })
	for _, j := range joins {
		v, ok := vouchers[j.K]
		if !ok || out[j.Agent] || gone[j.Agent] || !joinOK(j) || h.Pins[j.K] != netPin(j.Agent, j.M) || h.Pins[netIDPin(j.Agent)] != j.M {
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
		if k, other := unlisted[j.Agent]; other && k != j.M {
			// The policy names another key for this id: not this one.
			continue
		}
		if allow != nil {
			// Nor where the approval does: no voucher takes a listed
			// computer's place.
			if k, named := allow.Members[j.Agent]; named && k != j.M {
				continue
			}
		}
		if keys[j.M] || len(w.members) >= netMaxMembers {
			continue
		}
		tags := v.Tags
		if t, set := p.Tags[j.Agent]; set {
			tags = t
		}
		if allow != nil {
			tags = tagsOf(j.Agent, tags, allow.Vouch[j.K])
		}
		w.members[j.Agent] = netMember{Agent: j.Agent, Key: j.M, Tags: tags, Name: v.Name, m: exactKey(j.M)}
		keys[j.M] = true
	}
	if allow != nil {
		// The rules: each service the approval lists for the same two ends.
		may := map[string]bool{}
		for _, r := range allow.Rules {
			for _, s := range r.Svc {
				may[netCutRule(r.From, r.To, s)] = true
			}
		}
		var rules []netRule
		for _, r := range p.Rules {
			var svc []string
			for _, s := range r.Svc {
				if c := netCutRule(r.From, r.To, s); may[c] && !cut[c] {
					svc = append(svc, s)
				}
			}
			if len(svc) > 0 {
				rules = append(rules, netRule{From: r.From, To: r.To, Svc: svc})
			}
		}
		w.policy.Rules = rules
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
// Those that say they measure hold one another the same way, with no service
// in the entry: enough to come to the door and be pinged (mesh_probe.go).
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
		if c.Carry || c.Measure {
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
		p.net, p.meas = true, c.Measure
		used[key] = true
		out = append(out, p)
	}
	return out
}

// ── taking what the relay hands out ──────────────────────────────────────

// netMerge takes a bundle into what is held, document by document, each on
// its own signature. It reports whether anything held changed.
func netMerge(h *netHeld, b netBundle, judge func(ed25519.PublicKey, json.RawMessage) bool) bool {
	return netTake(h, b, judge, netGuardOff)
}

// netGuard is how a machine without an approval stands when it takes what
// the relay holds. netGuardOn: held to what its policy gave before (one that
// held none takes nothing). netGuardCarry: the same, and a machine that held
// no policy and had entries from a page is held to the first policy it
// takes: it was in a network on a browser key's word already, and goes on as
// it was. netGuardOff holds it to nothing (the tests of everything else).
type netGuard int

const (
	netGuardOff netGuard = iota
	netGuardOn
	netGuardCarry
)

// netTake is netMerge; first: this machine has never held a policy, so the
// one it takes now is in force only as far as an approval lets it be
// (netRatchet).
func netTake(h *netHeld, b netBundle, judge func(ed25519.PublicKey, json.RawMessage) bool, guard netGuard) bool {
	changed := false
	first := guard != netGuardOff
	carry := guard == netGuardCarry && h.Policy == nil && h.Rev == 0 && h.Allow == nil
	// A machine that held a policy before it met any approval is held to
	// what that policy gave (netFrozen); one that held none takes nothing
	// without an approval (netRatchet).
	if first && h.Policy != nil && h.Allow == nil {
		h.Allow, changed = netFrozen(h), true
	}
	if b.Policy != nil {
		if doc, by, ok := netOpen(*b.Policy, netSigVersion, netDocMax); ok && judge(by, b.Policy.Cert) {
			if p, ok := netParsePolicy(doc); ok && p.Rev > h.Rev {
				e := *b.Policy
				h.Policy, h.Rev, changed = &e, p.Rev, true
			}
		}
	}
	if carry && h.Policy != nil {
		h.Allow, changed = netFrozen(h), true
	}
	// Vouchers and joins are the relay's list as it stands: a computer that
	// was uninstalled or forgotten is gone from it, and goes from here with
	// it. Leaving one out is the most the relay can do with that (the pins
	// below see to the rest), and a computer it leaves out is only cut off.
	have := map[string]netVoucher{}
	var vouchers []netEnvelope
	now := time.Now().Unix() + relayClock.Load()
	namedNow := map[string]string{}
	if h.Policy != nil {
		if doc, _, ok := netOpen(*h.Policy, netSigVersion, netDocMax); ok {
			if p, ok := netParsePolicy(doc); ok {
				namedNow = p.Members
			}
		}
	}
	// The approval first: which join may be pinned below is the passkey's
	// to say, and a policy's own word (namedNow) only where there is none.
	if netRatchet(h, first && h.Policy != nil) {
		changed = true
	}
	allow := h.Allow
	if (allow == nil && first) || (allow != nil && !netAllowStands(allow)) {
		// No policy yet, or the approving passkey gone from here: no join
		// is pinned on a device's word.
		allow = &netAllow{}
	}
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
	// The id a voucher's key gives (agent.go voucherAgentID) is for the
	// computer that joins under that voucher: the passkey's list may hold
	// rules that name it before it has come, and no computer let in under
	// another voucher takes them by calling itself that.
	given := map[string]string{}
	for k := range have {
		if pub := exactKey(k); pub != nil {
			given[voucherAgentID(pub)] = k
		}
	}
	if h.Allow != nil {
		for k := range h.Allow.Vouch {
			if pub := exactKey(k); pub != nil {
				given[voucherAgentID(pub)] = k
			}
		}
	}
	var joins []netJoin
	for _, j := range b.Joins {
		v, vouched := have[j.K]
		if !vouched || !joinOK(j) || len(joins) >= netMaxMembers ||
			slices.ContainsFunc(joins, func(x netJoin) bool { return x.K == j.K || x.Agent == j.Agent }) {
			continue
		}
		if k, is := given[j.Agent]; is && k != j.K {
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
			// Seen for the first time: only under a voucher still good; or,
			// past that, where this very computer is named: it joined in
			// time, says the passkey's list (or, with no approval ever
			// met, the policy held), to a machine that was off then.
			exp, named := v.Exp, namedNow[j.Agent] == j.M
			if allow != nil {
				// Under an approval: a voucher on its list, not voided
				// since, no later than the day the list gives it, and
				// never for an id the list gives to another key.
				e, listed := allow.Exp[j.K]
				if _, in := allow.Vouch[j.K]; !in || !listed || slices.Contains(allow.Void, j.K) {
					continue
				}
				k, reserved := allow.Members[j.Agent]
				if reserved && k != j.M {
					continue
				}
				exp, named = min(exp, e), reserved
			}
			if (now > exp+int64(commandSkew/time.Second) && !named) || len(h.Pins)+2 > netMaxPins {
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
	// What the passkey allows, now that the joins this machine saw are known.
	if netRatchet(h, first && h.Policy != nil) {
		changed = true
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
	// The number of the documents the entries in force were worked out
	// from (the loop's own refresh), and how many rounds that took a
	// page's word have ended (netCatchUp waits for the next).
	applied int64
	nudged  uint64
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

// netMutualPeers are the computers mutually allowed with self in both
// directions (self -> peer and peer -> self, each with at least one allowed
// service). Out! interconnects two Macs only while both directions stand.
func netMutualPeers(w netWorld, self string) map[string]bool {
	if !w.live || self == "" {
		return nil
	}
	if _, ok := w.members[self]; !ok {
		return nil
	}
	outTo := map[string]bool{}
	inFrom := map[string]bool{}
	for _, p := range netPairs(w) {
		if len(p.svc) == 0 {
			continue
		}
		if p.from == self {
			outTo[p.to] = true
		}
		if p.to == self {
			inFrom[p.from] = true
		}
	}
	allowed := map[string]bool{}
	for peer := range outTo {
		if peer != self && inFrom[peer] {
			allowed[peer] = true
		}
	}
	return allowed
}

func netMutualInWorld(w netWorld, a, b string) bool {
	if !w.live || a == "" || b == "" || a == b {
		return false
	}
	if _, ok := w.members[a]; !ok {
		return false
	}
	if _, ok := w.members[b]; !ok {
		return false
	}
	var ab, ba bool
	for _, p := range netPairs(w) {
		if len(p.svc) == 0 {
			continue
		}
		if p.from == a && p.to == b {
			ab = true
		} else if p.from == b && p.to == a {
			ba = true
		}
		if ab && ba {
			return true
		}
	}
	return false
}

// ── the base networks ────────────────────────────────────────────────────
//
// A base network is one the computers are on apart from this one: a tailnet
// today. Where two of the owner's computers are on the same one, that
// network's own rules say whether they reach each other, and the policy's
// rules are not asked for the pair: Out! goes between them by the door on
// that network alone (put_tailnet.go), so a connection that arrives there
// is one the network let through, and nothing of its rules is read, kept
// or brought up to date here. The policy's rules go on standing for every
// pair, as what lets two computers reach each other through the tunnel:
// the only way for a pair on no common network, and one more for a pair
// that is. Who the computers are is the documents' to say either way: a
// base network adds no member and proves no key.
//
// A computer may be on a base network by its router alone: nothing of the
// network runs on it, and what it sends there leaves from the router's
// address. It has no door, and no name of a network to give. Its card
// says instead whose doors it gets to (Reach), and for those computers it
// is on their network. What the network lets through is still found out by
// going through it: the keyed knock at the door (put_tailnet.go, the
// proof), which such a computer's peers take from any address of the
// network's. While that proof is fresh the pair is as one the rules allow,
// tunnel included, since the computer behind a router can be reached by
// nothing else.

// netBasePeer is a computer on a base network with this one: its door
// there, and the tunnel address its card gives.
type netBasePeer struct {
	door string
	addr string
}

// netOwnNets are the base networks this computer is on now, as its card
// says them: the tailnet its road is up on, with the door there.
func netOwnNets() []netCardNet {
	id, door := tailnetNetNow(), putTnSelf()
	if id == "" || door == "" {
		return nil
	}
	return []netCardNet{{Kind: netTailnet, ID: id, Addr: door}}
}

// netNetsOf are a computer's base networks: this one's as they are now,
// another's as its card says.
func netNetsOf(w netWorld, agent string) []netCardNet {
	if agent == agentID() {
		return netOwnNets()
	}
	return w.cards[agent].Nets
}

// netReachOf are the doors a computer behind a router says it gets to:
// this one's as they are now, another's as its card says.
func netReachOf(w netWorld, agent string) []string {
	if agent == agentID() {
		return netOwnReach()
	}
	return w.cards[agent].Reach
}

// netOwnReach: with no base network of its own, the peers whose doors
// this computer got to a moment ago.
func netOwnReach() []string {
	if len(netOwnNets()) > 0 {
		return nil
	}
	return putTnReachNow()
}

// netTailnetDoor is the door on a tailnet among a card's networks, or "".
func netTailnetDoor(nets []netCardNet) string {
	for _, n := range nets {
		if n.Kind == netTailnet && n.ID != "" {
			if d := putTnValid(n.Addr); d != "" {
				return d
			}
		}
	}
	return ""
}

// netPairBase: the two computers are on one base network, each itself or
// one of them by its router (it says it gets to the other's door).
func netPairBase(w netWorld, a, b string) bool {
	na, nb := netNetsOf(w, a), netNetsOf(w, b)
	if _, same := netSharedDoor(na, nb); same {
		return true
	}
	if netTailnetDoor(nb) != "" && slices.Contains(netReachOf(w, a), b) {
		return true
	}
	return netTailnetDoor(na) != "" && slices.Contains(netReachOf(w, b), a)
}

// netSharedDoor is the second computer's door on a base network both are
// on, and whether there is such a network.
func netSharedDoor(mine, theirs []netCardNet) (string, bool) {
	for _, m := range mine {
		if m.Kind == "" || m.ID == "" {
			continue
		}
		for _, t := range theirs {
			if m.Kind == t.Kind && m.ID == t.ID {
				return t.Addr, true
			}
		}
	}
	return "", false
}

// netBasePeers are the members on a base network with self, which is this
// computer, each with a door that is an address there.
func netBasePeers(w netWorld, self string) map[string]netBasePeer {
	if !w.live || self == "" {
		return nil
	}
	mine := netOwnNets()
	reach := netOwnReach()
	out := map[string]netBasePeer{}
	for a := range w.members {
		if a == self {
			continue
		}
		c, ok := w.cards[a]
		if !ok {
			continue
		}
		if len(mine) == 0 {
			// By the router: the peers whose doors this computer gets to.
			if d := netTailnetDoor(c.Nets); d != "" && slices.Contains(reach, a) {
				out[a] = netBasePeer{door: d, addr: c.Addr}
			}
			continue
		}
		if door, same := netSharedDoor(mine, c.Nets); same {
			if d := putTnValid(door); d != "" {
				out[a] = netBasePeer{door: d, addr: c.Addr}
			}
		} else if slices.Contains(c.Reach, self) {
			// It comes by its router and has no door: it is waited for.
			out[a] = netBasePeer{addr: c.Addr}
		}
	}
	return out
}

// netPairOpen is netPairMutual, or the two computers being on one base
// network: whether a primary hands each the other's key at all. Whether
// bytes then pass is the tunnel's list for a pair the rules allow, and the
// base network's own rules for a pair on one.
func netPairOpen(a, b string) (allowed, gated bool) {
	allowed, gated = netPairMutual(a, b)
	if allowed || !gated {
		return allowed, gated
	}
	netState.Lock()
	e := netState.held.Policy
	w := netState.world
	netState.Unlock()
	if e == nil || !w.live || !netSignerOK(w.by, e.Cert) {
		return false, true
	}
	if _, ok := w.members[a]; !ok {
		return false, true
	}
	if _, ok := w.members[b]; !ok {
		return false, true
	}
	return netPairBase(w, a, b), true
}

// netEnsureLoaded loads mesh-net from disk once before put or host reads the
// policy, so a query right at startup never races ahead of netLoop.
func netEnsureLoaded() {
	netState.Lock()
	loaded := netState.loaded
	netState.Unlock()
	if !loaded {
		netRefresh()
	}
}

// netPairMutual reports whether computers a and b mutually allow each other in
// the held SUB&SUB network policy. gated is false when no signed policy is held.
func netPairMutual(a, b string) (allowed, gated bool) {
	netEnsureLoaded()
	netState.Lock()
	e := netState.held.Policy
	w := netState.world
	netState.Unlock()
	if !w.on {
		return true, false
	}
	if e == nil || !w.live || !netSignerOK(w.by, e.Cert) {
		return false, true
	}
	if a == b {
		return true, true
	}
	return netMutualInWorld(w, a, b), true
}

// netAllowedCardAddrs returns the tunnel addresses of computers mutually
// allowed with this machine under the held policy. gated is false when no
// signed policy is held.
func netAllowedCardAddrs() (addrs []string, gated bool) {
	netEnsureLoaded()
	netState.Lock()
	e := netState.held.Policy
	w := netState.world
	netState.Unlock()
	if !w.on {
		return nil, false
	}
	if e == nil || !w.live || !netSignerOK(w.by, e.Cert) {
		return nil, true
	}
	self := agentID()
	m, in := w.members[self]
	if !in || m.Key != machinePublic() {
		return nil, true
	}
	for peer := range netMutualPeers(w, self) {
		if c, ok := w.cards[peer]; ok && c.Addr != "" {
			addrs = append(addrs, c.Addr)
		}
	}
	return addrs, true
}

// netRefresh reads what is held under the trust this machine has now and
// hands mesh.go and put.go the entries: on start, after every answer from the
// relay, and every minute, since a key unpinned here changes what counts.
func netRefresh() netWorld {
	netState.Lock()
	netLoadLocked()
	w := netRead(&netState.held, netSignerOK)
	netState.world = w
	netState.Unlock()
	self := agentID()
	var entries []meshPeer
	var putAllowed map[string]bool
	var putBase map[string]netBasePeer
	if m, in := w.members[self]; in && m.Key == machinePublic() {
		// Only as the computer the documents mean: an id that now has
		// another key (a seed lost, an id given to a second machine) is
		// not the one the owner let in.
		entries = netEntries(w, self)
		putAllowed = netMutualPeers(w, self)
		putBase = netBasePeers(w, self)
		if w.live && len(netOwnNets()) == 0 {
			// No base network of this computer's own: the others' doors are
			// kept and tried, to find the ones its router gets it to.
			for a, c := range w.cards {
				if _, member := w.members[a]; member && a != self {
					putTnLearn(a, netTailnetDoor(c.Nets))
				}
			}
		}
	}
	meshSetNet(entries, w.on)
	putSetNet(putAllowed, w.on)
	putSetBase(putBase)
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
		Carry: meshCarrying(), Serving: meshServing(), Measure: meshMeasuring(), Nets: netOwnNets()}
	for _, a := range netOwnReach() {
		if _, member := w.members[a]; member && a != self {
			c.Reach = append(c.Reach, a)
		}
	}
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
	req.Header.Set("User-Agent", "subnsub")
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
	if err != nil {
		// The line broke during the answer, which says nothing of whether the
		// relay keeps the network: asked again soon, not in an hour.
		return out, resp.StatusCode, err
	}
	if len(raw) > netBundleMax {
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
		// Asked before the lock below: the two lists have a lock each.
		guard := netGuardOn
		if meshPageEntries() > 0 {
			guard = netGuardCarry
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
		if !b.Same && netTake(&netState.held, b, netSignerOK, guard) {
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

// netRoads are the base networks this computer is on and the doors it gets
// to by its router, as its card says them, as one text to compare.
func netRoads() string {
	b, _ := json.Marshal(netOwnNets())
	return string(b) + " " + strings.Join(netOwnReach(), ",")
}

// netLoop keeps this computer's copy of the network: on start, when a push
// response says the relay's documents moved, when this computer's own card
// changed, and every ten minutes whatever happens. A join the relay or this
// machine does not take yet rides those requests; it is no reason for one.
// How long a page that has just saved the network is kept waiting for this
// computer to have fetched it, before it is told how things stand. Its
// command holds the gate every command goes through meanwhile (cmdGate), so
// it is short: a fetch is a request and an answer.
const netCatchWait = 2 * time.Second

// A page's word that the relay's documents moved (netCatchUp): its number,
// -1 for none. Apart from what a push response said (netHintSeq), which it
// must not replace: a page's number that the relay does not agree with is
// used for one request and gone, where a hint stands until the next push.
var netNudge atomic.Int64

// netLoopOn: the loop below is running, so somebody takes a nudge.
var netLoopOn atomic.Bool

func init() { netNudge.Store(-1) }

// netCatchUp is for the page that says the relay's documents are at seq
// (mesh-key's target, "net:<seq>"): this computer asks the relay now rather
// than at its next push, and the page's answer waits a moment for that. The
// number selects when this computer asks, as a push response's does, and
// what it then takes stands on signatures. Fetching and putting in force
// stay the loop's alone; this waits for a round of it that began after the
// word was left, so that the answer is not one from before.
func netCatchUp(target string) {
	text, ok := strings.CutPrefix(target, "net:")
	if !ok || !netLoopOn.Load() || meshOff() || !netRooted() {
		return
	}
	seq, err := strconv.ParseInt(text, 10, 64)
	if err != nil || seq < 0 || seq >= 1e15 {
		return
	}
	netState.Lock()
	in, was := netState.applied == seq && netState.held.Seq == seq, netState.nudged
	netState.Unlock()
	if in {
		return
	}
	netNudge.Store(seq)
	select {
	case netWake <- struct{}{}:
	default:
	}
	for end := time.Now().Add(netCatchWait); time.Now().Before(end); {
		time.Sleep(25 * time.Millisecond)
		netState.Lock()
		done := netState.nudged != was
		netState.Unlock()
		if done {
			return
		}
	}
}

// netNudged: a round that took a page's word is over, and what it found is
// in force. Waiters are let go.
func netNudged() {
	netState.Lock()
	netState.nudged++
	netState.Unlock()
}

// netNap waits out a tick, or less where the loop is woken.
func netNap() {
	select {
	case <-netWake:
	case <-time.After(netTick):
	}
}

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
	roads := netRoads()
	netLoopOn.Store(true)
	for {
		if meshOff() || !netRooted() {
			// Nobody whose documents would count, or the switch is off:
			// nothing is asked, and nothing held is in force (meshOn). A
			// passkey pinned meanwhile is found when a page's word wakes
			// this, not a minute on.
			if netNudge.Swap(-1) >= 0 {
				netNudged()
			}
			netNap()
			continue
		}
		// A page's word, taken before anything is read: a round that began
		// before it was left does not answer it.
		nudge := netNudge.Swap(-1)
		_, cardNew := netOwnCard(netRefresh())
		now := netRoads()
		netState.Lock()
		if now != roads {
			// Another way to the others than a moment ago (Tailscale turned
			// off here, with a router that is on it): they refuse this
			// computer until they hold the card that says so, and what
			// failed before was asked on the way that is gone.
			roads, fails = now, 0
			netState.absent, netState.cardHold = time.Time{}, time.Time{}
		}
		netState.applied = netState.held.Seq
		seq, synced, absent := netState.held.Seq, netState.synced, netState.absent
		if time.Now().Before(netState.cardHold) {
			cardNew = false
		}
		netState.Unlock()
		hint := netHintSeq.Load()
		full := synced.IsZero() || time.Since(synced) >= netSafetyWait
		due := full || cardNew || (hint >= 0 && hint != seq) || (nudge >= 0 && nudge != seq)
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
			// What was taken is in force by now (netSync's last step).
			netState.applied = netState.held.Seq
			netState.Unlock()
		}
		if nudge >= 0 {
			netNudged()
		}
		netNap()
	}
}
