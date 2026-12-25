package main

// primary_names.go — the names, kept by the primary helper.
//
// No two of the account's computers by one name, and none by the name of
// ANOTHER device on the owner's Tailscale network: a computer that arrives
// under a name in use takes it with -2, -3 …, and takes its own name back
// once the tailnet no longer has the device. An open Monitor page saw to
// both (monitor.js namesSweep, namesTsSweep), so neither happened while no
// page was open (user 2026-12-25: 为什么很多事情不是应该由 main helper 来做的吗
// 为什么总要管理面板来做). The primary does now, as it keeps put's lists: every
// namesRoundEvery, for as long as this machine is the primary.
//
// WHERE THE NAMES ARE: what a computer is called is the room's word, kept
// by the relay and shown by every page; the name a machine came with is its
// own. The relay's door for this (POST /names, monitor-worker _namesDoor)
// answers only the machine a page named as the primary, under the key the
// owner's network holds for it; it gives the names, the account's
// computers, and which names were given in place of another (`why`), and
// takes a few names to give, each as a rename from a page is.
//
// WHAT THE TAILNET HOLDS is asked of each member over its tunnel, under the
// primary's signature: the ts-names kind (delegatedKinds), which answers a
// machine's own node, the names and addresses its Tailscale sees, and
// whether there is any Tailscale on it at all (tsview.go, tspresent.go) and
// nothing else of the tailnet frame. It is compared here and stays on the
// owner's machines: the relay is told a name, as for any rename, and the
// name it replaces.
//
// WHICH DEVICE A COMPUTER IS: its own Tailscale names its own node. One that
// named its node once is that node from then on, also while its Tailscale
// does not answer (seen). One whose helper says there is no Tailscale on it
// is not on the tailnet, and a device of its name there is another, online
// or not. One whose Tailscale is there and stopped is another only if the
// device is online meanwhile. One that could not ask (an Android phone, a
// tailscaled in userspace, a helper from before ts-names) is not known to be
// another, and its name is left alone. The rules are monitor.js's
// (nameTsPlan and beside it), held equal by the tests of both.
//
// WHAT IS KEPT: here (primary-names, 0600), which node each computer named.
// WHICH names were given, and each one's name before, is the relay's `why`,
// so that another machine made the primary later, or a page, can give them
// back; with it goes a word made from the tailnet's name that does not say
// it (namesWord, monitor.js nameTsWord), which is how whoever reads it tells
// whether the tailnet the other device was on is one it hears from now. A
// name on record without that word is given back only when every computer
// of the account has said for certain what its Tailscale sees.
//
// WHAT A COMPUTER IS CALLED is asked of it too (the answer's `own`): the
// relay cannot read the name of a machine whose readings are sealed to the
// owner's browsers, and a name the primary does not know is one it can
// neither number nor keep clear of.
//
// The name is also written to the machine itself (the rename kind, which a
// primary may already sign), as a page does on its 30-second tick: a
// computer set up again with the name it was installed with would otherwise
// keep saying that name of itself until a page was opened.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"subnsubmonitor/transport"
)

const (
	namesRoundEvery = 2 * time.Minute  // the room's names are read, and what they want is done
	namesAskEvery   = 5 * time.Minute  // each computer is asked what its Tailscale sees
	namesViewOld    = 20 * time.Minute // what a computer said of its Tailscale counts this long
	namesTSWait     = 10 * time.Minute // a tailnet clash, or its end, is acted on once it has stood this long
	namesSameWait   = 20 * time.Second // two computers under one name: the same ones a round later
	namesGaveEvery  = 10 * time.Minute // a computer is named of this machine's own accord once in this long
	namesCallTime   = 20 * time.Second
	namesFile       = "primary-names"
	namesSetMax     = 8    // the relay's NAMES_SET_MAX
	namesWhyMax     = 32   // the relay's NAMES_WHY_MAX
	namesNodesMax   = 1024 // the devices one answer names
	namesSeenMax    = 64
)

// ── what a machine says of its Tailscale, for names ────────────────────

type tsNamesNode struct {
	ID   string `json:"id,omitempty"`
	IP   string `json:"ip"`
	Name string `json:"name"`
	On   bool   `json:"on,omitempty"`
}

// tsNamesRoad is where the machine's hello puts it on a tailnet when its
// helper cannot ask its Tailscale: the address its tailnet road answers on
// and the name Tailscale's resolver gave that address (monitor.js netTsRoad).
type tsNamesRoad struct {
	Net  string `json:"net"`
	IP   string `json:"ip"`
	Name string `json:"name"`
}

type tsNamesView struct {
	V int `json:"v"`
	// Own is what the machine calls itself (its name file, else the name it
	// was installed with).
	Own   string        `json:"own,omitempty"`
	State string        `json:"state"`
	Has   string        `json:"has,omitempty"`
	Net   string        `json:"net,omitempty"`
	Self  *tsNamesNode  `json:"self,omitempty"`
	Nodes []tsNamesNode `json:"nodes,omitempty"`
	Cut   bool          `json:"cut,omitempty"`
	Road  *tsNamesRoad  `json:"road,omitempty"`
}

var (
	namesRoadIPRe   = regexp.MustCompile(`^[0-9.]{7,15}$`)
	namesRoadHostRe = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)
)

func tsNamesRoadOf(r *transport.TailnetRoad) *tsNamesRoad {
	if r == nil || !namesRoadIPRe.MatchString(r.IP) || len(r.Host) > 253 {
		return nil
	}
	h := strings.ToLower(r.Host)
	dot := strings.IndexByte(h, '.')
	if dot < 1 || !namesRoadHostRe.MatchString(h) {
		return nil
	}
	return &tsNamesRoad{Net: h[dot+1:], IP: r.IP, Name: h[:dot]}
}

func tsNamesOf(b *tsViewBody, road *transport.TailnetRoad) *tsNamesView {
	out := &tsNamesView{V: 1, State: "error", Road: tsNamesRoadOf(road)}
	if b == nil {
		return out
	}
	out.State, out.Has, out.Net = b.State, b.Has, b.Net
	if b.Self != nil {
		out.Self = &tsNamesNode{ID: b.Self.ID, IP: b.Self.IP, Name: b.Self.Name, On: true}
	}
	for _, p := range b.Peers {
		if len(out.Nodes) >= namesNodesMax {
			out.Cut = true
			break
		}
		out.Nodes = append(out.Nodes, tsNamesNode{ID: p.ID, IP: p.IP, Name: p.Name, On: p.On})
	}
	return out
}

// tsNamesLocal is this machine's own answer; a test puts another in its place.
var tsNamesLocal = func() *tsNamesView {
	v := tsNamesOf(tsViewNow(), tailnetRoadNow())
	v.Own = agentLabel()
	return v
}

// runTSNames answers the ts-names kind: over the tunnel alone
// (mailboxRefusal), under a pinned key or the primary's.
func runTSNames(c consoleCmd) consoleResult {
	res := consoleResult{ID: c.ID, Kind: "ts-names", Code: -1}
	if !loadTrust().sealed {
		res.Error = "unpinned"
		return res
	}
	b, err := json.Marshal(tsNamesLocal())
	if err != nil {
		res.Error = "ts-names-failed"
		return res
	}
	res.Code, res.Out = 0, string(b)
	return res
}

// ── what was heard, and whose a name is ────────────────────────────────

type namesNode struct {
	id, ip, name string
	on           bool
}

// namesEntry is what one computer's answer says as far as names go. state
// "on": on a tailnet, with its own node and those it sees; "none": no
// Tailscale on the machine at all; "absent": none answered, and whether
// there is one is not known; "stopped"; "error".
type namesEntry struct {
	at    time.Time
	state string
	net   string
	self  namesNode
	nodes []namesNode
	// cut: the tailnet has more devices than the answer named, so a name
	// not among them is not known to be free.
	cut bool
}

// namesWord is the word a tailnet is kept as on the relay: the same from
// the same text here and on every page (monitor.js nameTsWord, over UTF-16
// units as there), and not the text.
func namesWord(s string) string {
	a, b := uint32(0x811c9dc5), uint32(0x9747b28c)
	for _, c := range utf16.Encode([]rune(s)) {
		a = (a ^ uint32(c)) * 0x01000193
		b = (b ^ uint32(c)) * 0x5bd1e995
		b ^= b >> 13
	}
	return fmt.Sprintf("%08x%08x", a, b)
}

func namesNet(s string) string {
	if len(s) > 255 {
		s = s[:255]
	}
	return strings.TrimSuffix(strings.ToLower(s), ".")
}

func namesHear(v *tsNamesView, now time.Time) *namesEntry {
	if v == nil || v.State == "" {
		return nil
	}
	node := func(n *tsNamesNode) (namesNode, bool) {
		if n == nil || n.ID == "" || len(n.ID) > 64 || n.IP == "" || len(n.IP) > 64 || n.Name == "" || len(n.Name) > 63 {
			return namesNode{}, false
		}
		return namesNode{id: n.ID, ip: n.IP, name: strings.ToLower(n.Name), on: n.On}, true
	}
	none := func(state string) *namesEntry { return &namesEntry{at: now, state: state} }
	if v.State == "ok" || v.State == "denied" {
		me, ok := node(v.Self)
		if !ok {
			return none("error")
		}
		me.on = true
		// A tailnet with no name of its own (no MagicDNS) cannot be told from another such: not judged.
		if namesNet(v.Net) == "" {
			return none("error")
		}
		e := &namesEntry{at: now, state: "on", net: namesNet(v.Net), self: me, cut: v.Cut}
		ids := map[string]bool{me.id: true}
		for i := range v.Nodes {
			if i >= 4096 {
				break
			}
			if n, ok := node(&v.Nodes[i]); ok && !ids[n.id] {
				ids[n.id] = true
				e.nodes = append(e.nodes, n)
			}
		}
		return e
	}
	if v.State == "absent" && v.Road != nil && v.Road.IP != "" && len(v.Road.IP) <= 64 && v.Road.Name != "" && len(v.Road.Name) <= 63 && namesNet(v.Road.Net) != "" {
		return &namesEntry{at: now, state: "on", net: namesNet(v.Road.Net), self: namesNode{ip: v.Road.IP, name: strings.ToLower(v.Road.Name), on: true}}
	}
	switch {
	case v.State == "absent" && v.Has == "no":
		return none("none")
	case v.State == "absent":
		return none("absent")
	case v.State == "stopped":
		return none("stopped")
	}
	return none("error")
}

func namesFresh(e *namesEntry, now time.Time) bool {
	return e != nil && now.Sub(e.at) < namesViewOld
}

// namesAgents is said's computers in one order, so that what is worked out
// from a map is the same each time.
func namesAgents(said map[string]*namesEntry) []string {
	out := make([]string, 0, len(said))
	for a := range said {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

type namesHolder struct {
	net, id, ip string
	on          bool
	at          time.Time
}

// namesHolders is the devices that go by name k (lower case) on the tailnets
// heard: each once, by its address there, online or not as the computer
// that looked last saw it.
func namesHolders(said map[string]*namesEntry, k string, now time.Time) []namesHolder {
	out := map[string]*namesHolder{}
	var order []string
	for _, a := range namesAgents(said) {
		e := said[a]
		if !namesFresh(e, now) || e.state != "on" {
			continue
		}
		for _, n := range append([]namesNode{e.self}, e.nodes...) {
			if n.name != k {
				continue
			}
			key := e.net + " " + n.ip
			had := out[key]
			if had == nil {
				out[key] = &namesHolder{net: e.net, id: n.id, ip: n.ip, on: n.on, at: e.at}
				order = append(order, key)
				continue
			}
			switch {
			case e.at.After(had.at):
				had.on = n.on
			case e.at.Equal(had.at):
				had.on = had.on || n.on
			}
			if had.id == "" {
				had.id = n.id
			}
			if e.at.After(had.at) {
				had.at = e.at
			}
		}
	}
	res := make([]namesHolder, 0, len(order))
	for _, key := range order {
		res = append(res, *out[key])
	}
	return res
}

// namesAll is every name in use on the tailnets heard, lower case.
func namesAll(said map[string]*namesEntry, now time.Time) map[string]bool {
	out := map[string]bool{}
	for _, e := range said {
		if !namesFresh(e, now) || e.state != "on" {
			continue
		}
		out[e.self.name] = true
		for _, n := range e.nodes {
			out[n.name] = true
		}
	}
	return out
}

// namesIs says whether device d is computer y: "same", "other" or "unknown".
func namesIs(said map[string]*namesEntry, seen map[string]string, y string, d namesHolder, now time.Time) string {
	e := said[y]
	if !namesFresh(e, now) {
		e = nil
	}
	if e != nil && e.state == "on" {
		if e.net != d.net {
			return "unknown"
		}
		if e.self.ip == d.ip || (e.self.id != "" && e.self.id == d.id) {
			return "same"
		}
		return "other"
	}
	if d.id != "" && seen[y] != "" && seen[y] == d.id+" "+d.net {
		return "same"
	}
	if e == nil {
		return "unknown"
	}
	if e.state == "none" {
		return "other"
	}
	// online as seen since this computer said its own was stopped: not one seen before it stopped
	if e.state == "stopped" {
		if d.on && !d.at.Before(e.at) {
			return "other"
		}
		return "unknown"
	}
	return "unknown"
}

// ── the record ─────────────────────────────────────────────────────────

type namesState struct {
	V    int               `json:"v"`
	Seen map[string]string `json:"seen,omitempty"` // computer → "<node id> <tailnet>"
}

func namesLoad() *namesState {
	st := &namesState{}
	if p := primaryPath(namesFile); p != "" {
		readJSONFile(p, st)
	}
	st.V = 1
	if st.Seen == nil {
		st.Seen = map[string]string{}
	}
	return st
}

func namesSave(st *namesState) {
	p := primaryPath(namesFile)
	if p == "" || st == nil {
		return
	}
	next, err := json.Marshal(st)
	if err != nil {
		return
	}
	// written when it differs from what is there, and not otherwise
	var had namesState
	if readJSONFile(p, &had) == nil {
		if cur, err := json.Marshal(&had); err == nil && bytes.Equal(cur, next) {
			return
		}
	}
	writeJSONFile(p, st)
}

// ── what the room says ─────────────────────────────────────────────────

type namesMachine struct {
	ID    string  `json:"id"`
	Own   string  `json:"own"`
	First float64 `json:"first"`
	Seen  float64 `json:"seen"`
}

type namesWhy struct {
	Was string `json:"was"`
	Now string `json:"now"`
	Net string `json:"net,omitempty"` // namesWord("net " + the tailnet the other device is on)
}

type namesRoom struct {
	OK       bool                `json:"ok"`
	Done     []bool              `json:"done"`
	Names    map[string]string   `json:"names"`
	Why      map[string]namesWhy `json:"why"`
	Machines []namesMachine      `json:"machines"`
}

type namesSet struct {
	Agent string  `json:"agent"`
	Name  string  `json:"name"`
	Was   *string `json:"was,omitempty"`
	Net   string  `json:"net,omitempty"`
}

// namesRelayDo asks the relay's door: the names as they stand, and with
// sets, those given first. It answers the room, or none and the status the
// relay gave (0 where it could not be asked). A test puts another in its place.
var namesRelayDo = func(ctx context.Context, sets []namesSet) (*namesRoom, int) {
	ref := speedNetRelayAt.Load()
	if ref == nil || ref.tok == nil || ref.base == "" {
		return nil, 0
	}
	body := []byte("{}")
	if len(sets) > 0 {
		b, err := json.Marshal(struct {
			Set []namesSet `json:"set"`
		}{sets})
		if err != nil {
			return nil, 0
		}
		body = b
	}
	ctx, cancel := context.WithTimeout(ctx, namesCallTime)
	defer cancel()
	tr := relayTransport()
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	agent := agentID()
	status := 0
	// Twice at most: a 401 is also what a clock that is off gets, and the
	// answer carries the relay's (noteRelayDate), by which the second is signed.
	for try := 0; try < 2; try++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(ref.base, "/")+"/names?agent="+agent, bytes.NewReader(body))
		if err != nil {
			return nil, 0
		}
		req.Header.Set("Authorization", "Bearer "+ref.tok.get())
		req.Header.Set("User-Agent", "subnsub-helper")
		req.Header.Set("Content-Type", "application/json")
		relaySign(req, agent, body)
		resp, err := client.Do(req)
		if err != nil {
			return nil, 0
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		noteRelayDate(resp.Header)
		status = resp.StatusCode
		if status == http.StatusUnauthorized {
			continue
		}
		if status != http.StatusOK || err != nil {
			return nil, status
		}
		var room namesRoom
		if json.Unmarshal(raw, &room) != nil || !room.OK {
			return nil, status
		}
		return &room, status
	}
	return nil, status
}

// ── what the names want done ───────────────────────────────────────────

// namesOwn is one of the account's computers as the room has it: the name
// shown ("" for one without), and whether that is the room's word for it or
// only the name the machine came with.
type namesOwn struct {
	id, name string
	typed    bool
	first    float64
}

func namesOwnOf(room *namesRoom) []namesOwn {
	out := make([]namesOwn, 0, len(room.Machines))
	for _, m := range room.Machines {
		o := namesOwn{id: m.ID, name: m.Own, first: m.First}
		if v, ok := room.Names[m.ID]; ok {
			o.name, o.typed = v, true
		}
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

func namesLow(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// namesNext is base with -2, -3 …: the first not in use, 24 characters at most.
func namesNext(base string, used map[string]bool) string {
	for n := 2; n < 1000; n++ {
		suf := "-" + itoa(n)
		r := []rune(base)
		if keep := 24 - len(suf); len(r) > keep {
			r = r[:keep]
		}
		v := strings.TrimSpace(string(r)) + suf
		if !used[strings.ToLower(v)] {
			return v
		}
	}
	return ""
}

// namesMem is what a primary remembers between rounds and nowhere else: how
// long each clash has stood, and when it last named each computer.
type namesMem struct {
	own   map[string]string // a computer → what it last said it is called
	said  map[string]*namesEntry
	asked map[string]time.Time
	stood map[string]time.Time
	gave  map[string]time.Time
	same  map[string]namesSame
	wrote map[string]time.Time
	quiet int
}

type namesSame struct {
	at  time.Time
	ids string
}

func newNamesMem() *namesMem {
	return &namesMem{own: map[string]string{}, said: map[string]*namesEntry{}, asked: map[string]time.Time{}, stood: map[string]time.Time{},
		gave: map[string]time.Time{}, same: map[string]namesSame{}, wrote: map[string]time.Time{}}
}

// namesDo is one name to give, and why: in place of the name another device
// has on the tailnet (clash), the name before again (free), or neither:
// another computer of the account has the name it came with.
type namesDo struct {
	set   namesSet
	clash bool
	free  bool
}

// namesDecide works out what the names want done now. It changes st.Seen to
// what was heard, mem's clocks, and nothing else: what it answers is still
// to be sent.
func namesDecide(own []namesOwn, room *namesRoom, st *namesState, mem *namesMem, now time.Time) []namesDo {
	var todo []namesDo
	said := mem.said
	by := map[string]*namesOwn{}
	for i := range own {
		by[own[i].id] = &own[i]
	}
	shown := func(o *namesOwn) string { return strings.TrimSpace(o.name) }

	// ── the nodes named, as they stand now ──
	// the tailnets heard from whole: a computer on one named its own node and every device it sees
	heard := map[string]bool{}
	for _, y := range namesAgents(said) {
		e := said[y]
		if !namesFresh(e, now) || e.state != "on" {
			continue
		}
		id := e.self.id
		if id != "" {
			if !e.cut {
				heard[namesWord("net "+e.net)] = true
			}
		} else {
			// one that named no node (where its hello puts it): the node the others of its tailnet see at its address
			for _, w := range namesAgents(said) {
				o := said[w]
				if o == e || !namesFresh(o, now) || o.state != "on" || o.net != e.net {
					continue
				}
				for _, n := range o.nodes {
					if n.ip == e.self.ip {
						id = n.id
						break
					}
				}
				if id != "" {
					break
				}
			}
		}
		if id != "" && by[y] != nil {
			st.Seen[y] = id + " " + e.net
		}
	}
	if len(st.Seen) > namesSeenMax {
		keys := make([]string, 0, len(st.Seen))
		for k := range st.Seen {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if len(st.Seen) <= namesSeenMax {
				break
			}
			if by[k] == nil {
				delete(st.Seen, k)
			}
		}
		for _, k := range keys[min(len(keys), namesSeenMax):] {
			if len(st.Seen) > namesSeenMax {
				delete(st.Seen, k)
			}
		}
	}
	busy := func(id string) bool { return now.Sub(mem.gave[id]) < namesGaveEvery }
	used := namesAll(said, now)
	for i := range own {
		if k := namesLow(own[i].name); k != "" {
			used[k] = true
		}
	}

	// ── two of the account's computers under one name ──
	same := map[string][]*namesOwn{}
	for i := range own {
		if k := namesLow(own[i].name); k != "" {
			same[k] = append(same[k], &own[i])
		}
	}
	for k := range mem.same {
		if len(same[k]) < 2 {
			delete(mem.same, k)
		}
	}
	names := make([]string, 0, len(same))
	for k := range same {
		names = append(names, k)
	}
	sort.Strings(names)
	renamed := map[string]bool{}
	for _, k := range names {
		ms := same[k]
		if len(ms) < 2 {
			continue
		}
		// nothing is counted of a clash that cannot be settled yet: a first hearing still to come
		unknown := false
		ids := make([]string, 0, len(ms))
		for _, m := range ms {
			if !(m.first > 0) {
				unknown = true
			}
			ids = append(ids, m.id)
		}
		if unknown {
			delete(mem.same, k)
			continue
		}
		sort.Strings(ids)
		key := strings.Join(ids, " ")
		if seen, ok := mem.same[k]; !ok || seen.ids != key {
			mem.same[k] = namesSame{at: now, ids: key}
			continue
		} else if now.Sub(seen.at) < namesSameWait {
			continue
		}
		// the one the room itself has under this name goes before one that only says it of itself;
		// then the one the relay has known longest
		sort.SliceStable(ms, func(i, j int) bool {
			a, b := ms[i], ms[j]
			if a.typed != b.typed {
				return a.typed
			}
			if a.first != b.first {
				return a.first < b.first
			}
			return a.id < b.id
		})
		base := shown(ms[0])
		for _, m := range ms[1:] {
			if busy(m.id) {
				continue
			}
			v := namesNext(base, used)
			if v == "" {
				break
			}
			used[strings.ToLower(v)] = true
			renamed[m.id] = true
			todo = append(todo, namesDo{set: namesSet{Agent: m.id, Name: v}})
		}
		delete(mem.same, k)
	}

	// ── a name another device has on the tailnet ──
	type whose struct {
		d  namesHolder
		is string
	}
	holders := func(id, k string) []whose {
		var out []whose
		for _, d := range namesHolders(said, k, now) {
			out = append(out, whose{d, namesIs(said, st.Seen, id, d, now)})
		}
		return out
	}
	anySame := func(hs []whose) bool {
		for _, h := range hs {
			if h.is == "same" {
				return true
			}
		}
		return false
	}
	// every computer of the account has said for certain what its Tailscale sees: for a name on record
	// without its tailnet's word, which could be any tailnet's
	certain := len(own) > 0
	for i := range own {
		e := said[own[i].id]
		if !namesFresh(e, now) || !(e.state == "none" || (e.state == "on" && !e.cut && e.self.id != "")) {
			certain = false
		}
	}
	// a name before that one computer takes again this round is not another's to take as well
	claimed := map[string]bool{}
	taken := func(k, but string) bool {
		if claimed[k] {
			return true
		}
		for i := range own {
			if own[i].id != but && namesLow(own[i].name) == k {
				return true
			}
		}
		return false
	}
	whys := len(room.Why)
	stands := map[string]bool{}
	due := func(key, id string) bool {
		stands[key] = true
		if _, ok := mem.stood[key]; !ok {
			mem.stood[key] = now
			return false
		}
		return now.Sub(mem.stood[key]) >= namesTSWait && !busy(id)
	}
	for i := range own {
		o := &own[i]
		if renamed[o.id] {
			continue
		}
		k := namesLow(o.name)
		w, given := room.Why[o.id]
		mine := given && namesLow(w.Now) == k
		if mine {
			// Whether the name it had before is its own to take again: the device that has it is this
			// computer after all, or no device has it on a tailnet heard from now; and no other
			// computer of the account does. The name before comes first: a computer is not numbered
			// again while its own name is free.
			was := namesLow(w.Was)
			hs := holders(o.id, was)
			free := anySame(hs)
			if !free && len(hs) == 0 {
				if w.Net != "" {
					free = heard[w.Net]
				} else {
					free = certain
				}
			}
			if free && !taken(was, o.id) {
				if due("free "+o.id+" "+was, o.id) {
					claimed[was], used[was] = true, true
					todo = append(todo, namesDo{set: namesSet{Agent: o.id, Name: w.Was}, free: true})
				}
				continue
			}
		}
		if k == "" {
			continue
		}
		hs := holders(o.id, k)
		if anySame(hs) {
			continue
		}
		var other *namesHolder
		for j := range hs {
			if hs[j].is == "other" {
				other = &hs[j].d
				break
			}
		}
		if other == nil {
			continue
		}
		base, word := shown(o), namesWord("net "+other.net)
		if mine {
			// numbered again from the name it had first, for the tailnet that one's device is on
			base, word = w.Was, w.Net
		}
		if !due("clash "+o.id+" "+k+" "+word, o.id) {
			continue
		}
		// no name is given that the room has no room to say why of: it could never be given back
		if !given {
			if whys >= namesWhyMax {
				continue
			}
			whys++
		}
		v := namesNext(base, used)
		if v == "" {
			continue
		}
		used[strings.ToLower(v)] = true
		was := base
		todo = append(todo, namesDo{set: namesSet{Agent: o.id, Name: v, Was: &was, Net: word}, clash: true})
	}
	for k := range mem.stood {
		if !stands[k] {
			delete(mem.stood, k)
		}
	}
	return todo
}

// ── the round ──────────────────────────────────────────────────────────

var primaryNames = struct {
	sync.Mutex
	mem *namesMem
}{}

// namesAsk asks every member that is due what its Tailscale sees, all at
// once, and this machine itself.
func namesAsk(ctx context.Context, sign ed25519.PrivateKey, roster []primaryMember, mem *namesMem, now time.Time) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	note := func(agent string, v *tsNamesView) {
		mu.Lock()
		defer mu.Unlock()
		if n := cleanLabel(v.Own); n != "" {
			mem.own[agent] = n
		}
		if e := namesHear(v, now); e != nil {
			mem.said[agent] = e
		}
	}
	self := agentID()
	if now.Sub(mem.asked[self]) >= namesAskEvery {
		mem.asked[self] = now
		note(self, tsNamesLocal())
	}
	for _, m := range roster {
		if m.Agent == self || now.Sub(mem.asked[m.Agent]) < namesAskEvery {
			continue
		}
		mem.asked[m.Agent] = now
		wg.Add(1)
		go func(m primaryMember) {
			defer wg.Done()
			// a member that does not answer holds up neither the others nor the round
			ctx, cancel := context.WithTimeout(ctx, namesCallTime)
			defer cancel()
			conn, caps, err := primaryHello(ctx, m, sign)
			if err != nil || !capsHas(caps, transport.CapTSNames) {
				return
			}
			res, err := conn.command(ctx, "ts-names", "", "")
			if err != nil || res.Code != 0 || res.Error != "" {
				return
			}
			var v tsNamesView
			if json.Unmarshal([]byte(res.Out), &v) != nil || v.V != 1 {
				return
			}
			note(m.Agent, &v)
		}(m)
	}
	wg.Wait()
	for a, e := range mem.said {
		if !namesFresh(e, now) {
			delete(mem.said, a)
		}
	}
}

// namesWriteBack writes the room's name for a computer to the machine
// itself where the machine still says another of itself: its own file here,
// the rename kind for a member, all at once. A computer is tried once in
// namesGaveEvery, sooner again where it did not take the name.
func namesWriteBack(ctx context.Context, sign ed25519.PrivateKey, roster []primaryMember, room *namesRoom, mem *namesMem, now time.Time) {
	members := map[string]primaryMember{}
	for _, m := range roster {
		members[m.Agent] = m
	}
	self := agentID()
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, m := range room.Machines {
		want, ok := room.Names[m.ID]
		// only a name: a name taken away is the owner's to carry
		if !ok || want == "" || utf8.RuneCountInString(want) > 96 || now.Sub(mem.wrote[m.ID]) < namesGaveEvery {
			continue
		}
		if m.ID == self {
			// what this machine calls itself is read here, whatever the relay can read of it
			if want != agentLabel() {
				mem.wrote[m.ID] = now
				if setLabel(want) == nil {
					wakePush()
				}
			}
			continue
		}
		// and only over a name: a machine whose own name is not known is not known to say another
		if m.Own == "" || want == m.Own {
			continue
		}
		mem.wrote[m.ID] = now
		mm, in := members[m.ID]
		if !in {
			continue
		}
		wg.Add(1)
		go func(id, want string) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(ctx, namesCallTime)
			defer cancel()
			took := false
			if conn, caps, err := primaryHello(ctx, mm, sign); err == nil && capsHas(caps, transport.CapRename) {
				res, err := conn.command(ctx, "rename", "", want)
				took = err == nil && res.Code == 0 && res.Error == ""
			}
			mu.Lock()
			defer mu.Unlock()
			if took {
				mem.own[id] = want
			} else {
				// again in two rounds, not in ten minutes
				mem.wrote[id] = now.Add(2*namesRoundEvery - namesGaveEvery)
			}
		}(m.ID, want)
	}
	wg.Wait()
}

// namesOwnFill puts in the name a machine came with where the relay could
// not read it: what the machine itself said over its tunnel, and this
// machine's own.
func namesOwnFill(room *namesRoom, mem *namesMem) {
	self := agentID()
	for i := range room.Machines {
		m := &room.Machines[i]
		if m.Own != "" {
			continue
		}
		if m.ID == self {
			m.Own = agentLabel()
		} else {
			m.Own = mem.own[m.ID]
		}
	}
}

// primaryNamesRound is one round of the names: the room read, the members
// asked, what the names want done, and the record kept.
func primaryNamesRound(ctx context.Context, now time.Time) {
	sign, err := primarySignKey()
	if err != nil || sign == nil {
		return
	}
	primaryNames.Lock()
	defer primaryNames.Unlock()
	if primaryNames.mem == nil {
		primaryNames.mem = newNamesMem()
	}
	mem := primaryNames.mem
	room, status := namesRelayDo(ctx, nil)
	if room == nil {
		// Not this machine's to keep (no page has named it the primary yet, or the owner's
		// network does not hold its key), or a relay from before the door: said once.
		if status != 0 && mem.quiet != status {
			mem.quiet = status
			warnf("primary: the names are not kept from here (the relay answered %d)", status)
		}
		return
	}
	if mem.quiet != 0 {
		mem.quiet = 0
		warnf("primary: the names are kept from here again")
	}
	roster := readPrimaryRoster()
	namesAsk(ctx, sign, roster, mem, now)
	namesOwnFill(room, mem)
	st := namesLoad()
	todo := namesDecide(namesOwnOf(room), room, st, mem, now)
	for len(todo) > 0 {
		n := min(len(todo), namesSetMax)
		batch := todo[:n]
		todo = todo[n:]
		sets := make([]namesSet, 0, n)
		for _, d := range batch {
			sets = append(sets, d.set)
		}
		after, _ := namesRelayDo(ctx, sets)
		if after == nil {
			break
		}
		for i, d := range batch {
			mem.gave[d.set.Agent] = now
			if i >= len(after.Done) || !after.Done[i] {
				continue
			}
			switch {
			case d.clash:
				warnf("primary: %s is now %s: another device on the tailnet has the name %s", d.set.Agent, d.set.Name, *d.set.Was)
			case d.free:
				warnf("primary: %s is %s again: no device on the tailnet has the name now", d.set.Agent, d.set.Name)
			default:
				warnf("primary: %s is now %s: another computer of the account has the name it came with", d.set.Agent, d.set.Name)
			}
		}
		room = after
		namesOwnFill(room, mem)
	}
	namesSave(st)
	namesWriteBack(ctx, sign, roster, room, mem, now)
	// The roster calls each member what the room does: the Macs are told
	// the names by the round this wakes (primary_copies.go).
	if primaryRosterNames(room.Names) {
		primaryWake()
	}
}
