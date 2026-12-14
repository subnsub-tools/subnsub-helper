package main

/* ── Linode (Akamai Cloud), read and changed with a personal access token ──

   A port of the site's functions/_lib/linode.js (2026-11-30 to 2026-12-14),
   answering in its shapes. Two cards use it: Linode (the account's Linodes,
   what each sent out this month, the account's transfer pool, what the
   month has cost so far) and Firewalls (the Cloud Firewalls each Linode is
   behind and their inbound rules, a rule added or taken away).

   The token goes to api.linode.com alone, never across a redirect. Linode's
   own error text is not passed on, only which kind of refusal it was: 401 a
   token refused, 403 one without the scope a call needs, 429 too many calls.
   A token is the account's, of no one region: the answers name none.

   API reference: https://techdocs.akamai.com/linode-api/reference/api (API
   v4). What is read:
     Linodes    GET /v4/linode/instances: plan, vCPUs, memory (MB), status,
                region, addresses.
     traffic    GET /v4/linode/instances/<id>/transfer, for at most ten
                Linodes: used, the bytes it sent this month.
     pool       GET /v4/account/transfer: the pool's used and quota, in GB.
     bill       GET /v4/account: balance_uninvoiced, the current estimated
                invoice in US dollars; and company, the card's label.
     rules      GET /v4/networking/firewalls: each firewall with its rules
                and what it protects; a Rule Set one of them refers to, GET
                /v4/networking/firewalls/rulesets/<id>.
     one        GET /v4/linode/instances/<id>, its disks, volumes and
                configuration profiles (or its interfaces, where it has
                Linode interfaces), and the VPC it is in, GET /v4/vpcs/<id>.
     readings   GET /v4/linode/instances/<id>/stats: its last 24 hours as
                five-minute averages.
   What is changed: the inbound rules of one firewall, read with GET
   /v4/networking/firewalls/<id>/rules and written whole with PUT to the same
   path. What is started and stopped: a Linode, with POST
   /v4/linode/instances/<id>/boot, /shutdown or /reboot, each a job Linode
   then carries out on its own. */

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const linAPI = "https://api.linode.com/v4"

var (
	linTokenRe = regexp.MustCompile(`^[a-f0-9]{64}$`)
	// Linodes, firewalls and Rule Sets are numbered; a Linode's ref is its ID
	linIDRe = regexp.MustCompile(`^[1-9]\d{0,11}$`)
	// Linode writes its private addresses among the public ones
	linPriv4Re  = regexp.MustCompile(`^(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|169\.254\.)`)
	linWhenRe   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$`)
	linProtoNRe = regexp.MustCompile(`^(?:0|[1-9]\d{0,2})$`)
	linPieceRe  = regexp.MustCompile(`^(\d{1,5})(?:-(\d{1,5}))?$`)
	linPlRe     = regexp.MustCompile(`(?i)^pl:`)
	// the label of a rule this card added
	linMineRe   = regexp.MustCompile(`^dash-[0-9a-f]{8}$`)
	linRootRe   = regexp.MustCompile(`^/dev/(sd[a-z]{1,2})$`)
	linRemoveRe = regexp.MustCompile(`^p:(tcp|udp|icmp|icmp6):(\d{0,5}):(\d{0,5})\|([0-9a-f.:]{2,39}/\d{1,3})$`)
	// a protocol as the card names it: Linode's words, or an IANA number
	linProtos = map[string]string{"TCP": "tcp", "UDP": "udp", "ICMP": "icmp", "IPENCAP": "ipencap", "ALL": "all", "6": "tcp", "17": "udp", "1": "icmp", "58": "icmp6", "4": "ipencap", "132": "sctp"}
	// the protocols a rule gives ports for, and those the card may write
	linPorted = map[string]bool{"tcp": true, "udp": true, "sctp": true}
	linEdit   = map[string]bool{"tcp": true, "udp": true, "icmp": true, "icmp6": true}
	linPower  = map[string]string{"start": "boot", "stop": "shutdown", "reboot": "reboot"}
	// linHex: the eight hex digits of a new rule's label (the tests set it)
	linHex = func() string {
		b := make([]byte, 4)
		rand.Read(b)
		return hex.EncodeToString(b)
	}
)

func init() {
	cloudProviders["lin"] = &cloudProvider{
		Name:   "Linode",
		Max:    4,
		Check:  func(f map[string]string) (map[string]string, string, string) { return cloudTokCheck(f, linTokenRe) },
		Public: []string{"tail"},
		Read: func(ctx context.Context, k cloudKey, q cloudQuery) any {
			if q.Svc != "" || q.Region != "" {
				return cloudFail("bad-request")
			}
			x := &linX{ctx: ctx, token: k.F["token"], now: restNow()}
			switch q.Op {
			case "summary":
				return cloudTold(linSummary(x))
			case "firewall":
				return cloudTold(linFirewall(x))
			case "detail":
				if !cloudRefOK(q.Ref) {
					return cloudFail("bad-request")
				}
				return cloudTold(cloudBare(linDetail(x, q.Ref)))
			}
			return cloudFail("bad-request")
		},
		Change: func(ctx context.Context, k cloudKey, c cloudChange) map[string]any {
			if c.Svc != "" || c.Region != "" {
				return cloudFail("bad-request")
			}
			return cloudTold(linChange(&linX{ctx: ctx, token: k.F["token"], now: restNow()}, c.Set, c.Kind, c.Add, c.Remove))
		},
		Power: func(ctx context.Context, k cloudKey, q cloudQuery) map[string]any {
			if q.Svc != "" || q.Region != "" || !cloudPowerAction[q.Action] || !cloudRefOK(q.Ref) {
				return cloudFail("bad-request")
			}
			return cloudTold(linPowerDo(&linX{ctx: ctx, token: k.F["token"], now: restNow()}, q.Ref, q.Action))
		},
	}
}

type linX struct {
	ctx   context.Context
	token string
	now   time.Time
}

// linR: an answer's body (an object), or the refusal with its status.
type linR struct {
	data   map[string]any
	fail   map[string]any
	status int
}

func (x *linX) call(method, path string, body any) linR {
	r := restDo(x.ctx, method, linAPI+path, restBearer(x.token), body, "", false)
	if r.status == 0 {
		return linR{fail: cloudFail("unreachable")}
	}
	if r.status >= 200 && r.status < 300 {
		if m, ok := r.j.(map[string]any); ok {
			return linR{data: m}
		}
		return linR{fail: cloudFail("refused"), status: r.status}
	}
	e := "refused"
	switch r.status {
	case 429:
		e = "rate-limited"
	case 401:
		e = "bad-key"
	case 403:
		e = "no-access"
	}
	return linR{fail: cloudFail(e), status: r.status}
}

func (x *linX) calm(method, path string, body any) linR {
	r := x.call(method, path, body)
	if r.fail == nil || r.fail["error"] != "rate-limited" {
		return r
	}
	cloudPause(x.ctx, restWait)
	return x.call(method, path, body)
}

// pages: a list, 100 to a page, at most three pages; more: a page was left
// unread.
func (x *linX) pages(path string) ([]any, bool, map[string]any) {
	items := []any{}
	more := false
	for page := 1; page <= 3; page++ {
		r := x.calm("GET", path+"?page="+strconv.Itoa(page)+"&page_size=100", nil)
		if r.fail != nil {
			return nil, false, r.fail
		}
		items = append(items, jArr(r.data["data"])...)
		more = jFin(r.data["pages"]) > float64(page)
		if !more {
			break
		}
	}
	return items, more, nil
}

// linWhen: a time as Linode writes it, without a zone ("2018-01-01T00:01:01",
// a few "2025-09-15 00:01:01"): UTC.
func linWhen(v any) int64 {
	s, ok := v.(string)
	if !ok {
		return 0
	}
	t := strings.Replace(jsTrim(s), " ", "T", 1)
	if linWhenRe.MatchString(t) {
		t += "Z"
	}
	return cloudWhen(t)
}

type linode struct {
	id, name, state, zone, typ string
	cpu, mem                   float64
	ip4, ip6, priv             []string
	created                    int64
}

func linLinodes(x *linX) ([]*linode, bool, map[string]any) {
	items, more, fail := x.pages("/linode/instances")
	if fail != nil {
		return nil, false, fail
	}
	list := []*linode{}
	for _, v := range items {
		l := jObj(v)
		id := jsID(l["id"])
		if !linIDRe.MatchString(id) {
			continue
		}
		v4 := []string{}
		for _, a := range jArr(l["ipv4"]) {
			if s, ok := a.(string); ok && s != "" {
				v4 = append(v4, cloudCut(s, 60))
			}
		}
		sp := jObj(l["specs"])
		name := jText(l["label"], 80)
		if name == "" {
			name = id
		}
		i := &linode{id: id, name: name, state: strings.ToLower(jText(l["status"], 20)), zone: jText(l["region"], 40), typ: jText(l["type"], 40),
			cpu: jFin(sp["vcpus"]), mem: cloudR1(jFin(sp["memory"]) / 1024), ip4: []string{}, ip6: []string{}, priv: []string{}, created: linWhen(l["created"])}
		for _, a := range v4 {
			if linPriv4Re.MatchString(a) {
				i.priv = append(i.priv, a)
			} else {
				i.ip4 = append(i.ip4, a)
			}
		}
		// its own IPv6 address, which Linode writes as a block of one
		if s, ok := l["ipv6"].(string); ok && s != "" {
			i.ip6 = []string{cloudCut(strings.TrimSuffix(s, "/128"), 60)}
		}
		list = append(list, i)
	}
	return list, more, nil
}

// linTransfer: what each Linode sent out this month, for at most ten of
// them. Only outbound transfer counts, inbound is free.
func linTransfer(x *linX, list []*linode) (map[string]float64, map[string]any) {
	if len(list) > 10 {
		list = list[:10]
	}
	got := map[string]float64{}
	var fail map[string]any
	var mu sync.Mutex
	cloudEach(len(list), len(list), func(n int) {
		i := list[n]
		r := x.calm("GET", "/linode/instances/"+i.id+"/transfer", nil)
		mu.Lock()
		defer mu.Unlock()
		if r.fail == nil && jsNumOrText(r.data["used"]) {
			got[i.id] = maxF(0, jsRound(jFin(r.data["used"])))
		} else if fail == nil {
			fail = r.fail
			if fail == nil {
				fail = cloudFail("refused")
			}
		}
	})
	if len(got) > 0 || fail == nil {
		return got, nil
	}
	return nil, fail
}

func linSummary(x *linX) map[string]any {
	// Linode bills by the month and the pool starts again with it: the
	// calendar month, taken in UTC
	u := x.now.UTC()
	var (
		ins        []*linode
		more       bool
		insFail    map[string]any
		acct, pool linR
		wg         sync.WaitGroup
	)
	wg.Add(3)
	go func() { defer wg.Done(); ins, more, insFail = linLinodes(x) }()
	go func() { defer wg.Done(); acct = x.calm("GET", "/account", nil) }()
	go func() { defer wg.Done(); pool = x.calm("GET", "/account/transfer", nil) }()
	wg.Wait()
	if insFail != nil {
		return insFail
	}
	shown := ins
	if len(shown) > 40 {
		shown = shown[:40]
	}
	got, trFail := linTransfer(x, shown)
	list := []any{}
	for _, i := range shown {
		o := map[string]any{"id": i.id, "ref": i.id, "name": i.name, "state": i.state, "zone": i.zone, "type": i.typ, "cpu": i.cpu, "mem": i.mem,
			"ip4": i.ip4, "ip6": i.ip6, "priv": i.priv, "charge": "postpaid", "expires": 0, "created": i.created, "out": nil}
		// what it sent alone: the allowance is the pool's, not each Linode's
		if v, ok := got[i.id]; ok {
			o["out"] = v
		}
		list = append(list, o)
	}
	// the company's name, never an address
	co := ""
	if acct.data != nil {
		co = jText(acct.data["company"], 80)
	}
	out := map[string]any{"ok": true, "region": "", "captured_at": x.now.Unix(), "year": u.Year(), "month": int(u.Month()), "label": cloudNoMail(co),
		"instances": list, "count": len(ins), "more": more}
	if trFail != nil {
		out["traffic_error"] = trFail["error"]
	}
	failOf := func(r linR) any {
		if r.fail != nil {
			return r.fail["error"]
		}
		return "refused"
	}
	if acct.data != nil && jsNumOrText(acct.data["balance_uninvoiced"]) {
		out["bill"] = map[string]any{"amount": cloudR2(jFin(acct.data["balance_uninvoiced"])), "currency": "USD", "top": []any{}}
	} else {
		out["bill_error"] = failOf(acct)
	}
	if pool.data != nil && jsNumOrText(pool.data["used"]) && jsNumOrText(pool.data["quota"]) {
		out["pool"] = map[string]any{"used": jsRound(jFin(pool.data["used"]) * vulGiB), "allowance": jsRound(jFin(pool.data["quota"]) * vulGiB)}
	} else {
		out["pool_error"] = failOf(pool)
	}
	return out
}

// ── rules ──

// linProto: a protocol as the card names it.
func linProto(p any) string {
	s := ""
	if t, ok := p.(string); ok {
		s = strings.ToUpper(jsTrim(t))
	} else if f, ok := jNum(p); ok && f == float64(int64(f)) {
		s = jsNum(f)
	}
	if w, ok := linProtos[s]; ok {
		return w
	}
	if linProtoNRe.MatchString(s) {
		if n, _ := strconv.Atoi(s); n <= 255 {
			return "p" + s
		}
	}
	return "p?"
}

// linPiece: one piece of a rule's ports.
type linPiece struct {
	text     string
	from, to any
}

var linEvery = []linPiece{{"", nil, nil}}

// linPieces: a rule's ports, a piece at a time ("22-24, 80, 443" is
// three), every port one piece with no text; ok false when a piece is none
// of the forms Linode writes.
func linPieces(p any) ([]linPiece, bool) {
	if p == nil {
		return linEvery, true
	}
	s, isStr := p.(string)
	if isStr && jsTrim(s) == "" {
		return linEvery, true
	}
	if !isStr {
		return nil, false
	}
	out := []linPiece{}
	for _, raw := range strings.Split(s, ",") {
		t := jsTrim(raw)
		m := linPieceRe.FindStringSubmatch(t)
		if m == nil {
			return nil, false
		}
		f, _ := strconv.Atoi(m[1])
		to := f
		if m[2] != "" {
			to, _ = strconv.Atoi(m[2])
		}
		if f < 1 || to < f || to > 65535 {
			return nil, false
		}
		out = append(out, linPiece{t, f, to})
	}
	return out, true
}

// linUnit: one source and one piece of ports of an inbound rule, as the
// card reads it, with where it came from (fam, j: the address; q: the
// piece) and the rule's place (k).
type linUnit struct {
	rule map[string]any
	fam  string
	j, q int
	k    int
	edit bool
	sig  string
}

// linUnits: each inbound rule as the card reads it: one a source and a
// piece of its ports. A source given as an address block is kind cidr; a
// Prefix List (pl:…) is kind list, anything else other, and both are shown,
// not changed (lim). ICMP from an IPv6 block is ICMPv6. A rule that drops is
// said to (deny), named apart (! before its source) and not changed here,
// nor is one in a protocol the card does not write or with ports it cannot
// read.
func linUnits(v any) []*linUnit {
	r, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	if r["ruleset"] != nil {
		return nil
	}
	action := ""
	if jsTrue(r["action"]) {
		action = strings.ToUpper(jsStringOf(r["action"]))
	}
	deny := action == "DROP"
	odd := !deny && action != "ACCEPT"
	base := linProto(r["protocol"])
	pieces, pok := linEvery, true
	if linPorted[base] {
		pieces, pok = linPieces(r["ports"])
	}
	label := jText(r["label"], 32)
	note := jText(r["description"], 200)
	if note == "" && !linMineRe.MatchString(label) {
		note = label
	}
	ad := jObj(r["addresses"])
	not := ""
	if deny {
		not = "!"
	}
	out := []*linUnit{}
	for _, fam := range []string{"ipv4", "ipv6"} {
		for j, a := range jArr(ad[fam]) {
			s, ok := a.(string)
			if !ok {
				continue
			}
			pl := linPlRe.MatchString(jsTrim(s))
			n := ""
			if !pl {
				n = cloudCIDR46(s)
			}
			kind, src := "cidr", n
			if n == "" {
				kind, src = "other", cloudCut(s, 60)
				if pl {
					kind = "list"
				}
			}
			proto := base
			if base == "icmp" && ((n != "" && strings.Contains(n, ":")) || (n == "" && fam == "ipv6")) {
				proto = "icmp6"
			}
			ps := pieces
			if !pok {
				ps = []linPiece{{}}
			}
			for q, pc := range ps {
				ports := "?:?"
				if pok {
					ports = cloudPortText(pc.from) + ":" + cloudPortText(pc.to)
				}
				rule := map[string]any{"ref": "p:" + proto + ":" + ports + "|" + not + src, "proto": proto, "from": pc.from, "to": pc.to, "src": src, "kind": kind, "note": note}
				if deny {
					rule["deny"] = true
				}
				edit := !deny && !odd && pok && kind == "cidr" && linEdit[proto]
				sig := ""
				if edit {
					sig = cloudSig(proto, pc.from, pc.to, src)
				} else {
					rule["lim"] = true
				}
				out = append(out, &linUnit{rule: rule, fam: fam, j: j, q: q, edit: edit, sig: sig})
			}
		}
	}
	return out
}

// linRuleSet: a Rule Set's rules as shown, or why it was not read.
type linRuleSet struct {
	rules []any
	fail  map[string]any
}

// linInbound: a firewall's inbound rules, as Linode gives them.
func linInbound(f map[string]any) []any { return jArr(jObj(f["rules"])["inbound"]) }

// linRuleSets: the Rule Sets the firewalls refer to, read once each (at
// most fifteen). Their rules are shown with the set's name in the note and
// are not changed here: a Rule Set is shared by every firewall that refers
// to it, and may be a managed service's.
func linRuleSets(x *linX, fws []map[string]any) map[string]*linRuleSet {
	ids := []string{}
	for _, f := range fws {
		for _, v := range linInbound(f) {
			r := jObj(v)
			if r == nil || r["ruleset"] == nil {
				continue
			}
			if id := jsStringOf(r["ruleset"]); linIDRe.MatchString(id) {
				cloudKeep(&ids, id)
			}
		}
	}
	if len(ids) > 15 {
		ids = ids[:15]
	}
	got := map[string]*linRuleSet{}
	var mu sync.Mutex
	cloudEach(len(ids), len(ids), func(n int) {
		id := ids[n]
		g := x.calm("GET", "/networking/firewalls/rulesets/"+id, nil)
		s := &linRuleSet{}
		if g.fail != nil {
			s.fail = g.fail
		} else {
			name := jText(g.data["label"], 32)
			if name == "" {
				name = id
			}
			list := []any{}
			if t := g.data["type"]; jsTrue(t) && strings.ToLower(jsStringOf(t)) == "inbound" {
				list = jArr(g.data["rules"])
			}
			s.rules = []any{}
			for _, r := range list {
				for _, u := range linUnits(r) {
					o := map[string]any{}
					for k, v := range u.rule {
						o[k] = v
					}
					note := "rule set " + name
					if n, _ := u.rule["note"].(string); n != "" {
						note += ": " + n
					}
					o["ref"] = "rs:" + id + "|" + u.rule["ref"].(string)
					o["note"] = cloudSlice16(note, 200)
					o["lim"] = true
					s.rules = append(s.rules, o)
				}
			}
		}
		mu.Lock()
		got[id] = s
		mu.Unlock()
	})
	return got
}

// cloudSlice16: s.slice(0, n) as JavaScript counts characters (one past
// U+FFFF is two), never half of one.
func cloudSlice16(s string, n int) string {
	units := 0
	for i, r := range s {
		w := 1
		if r > 0xffff {
			w = 2
		}
		if units+w > n {
			return s[:i]
		}
		units += w
	}
	return s
}

// linShown: a firewall's inbound rules, in their order (the first that
// matches decides), each named once; a policy that accepts what no rule
// names is said as one more rule from everywhere. error: a Rule Set it
// refers to not read.
func linShown(f map[string]any, sets map[string]*linRuleSet) ([]any, string) {
	seen := map[string]bool{}
	rules := []any{}
	e := ""
	put := func(r any) {
		ref := jObj(r)["ref"].(string)
		if !seen[ref] {
			seen[ref] = true
			rules = append(rules, r)
		}
	}
	for _, v := range linInbound(f) {
		if r := jObj(v); r != nil && r["ruleset"] != nil {
			s := sets[jsStringOf(r["ruleset"])]
			if s == nil || s.fail != nil {
				if e == "" {
					e = "refused"
					if s != nil {
						e, _ = s.fail["error"].(string)
					}
				}
			} else {
				for _, x := range s.rules {
					put(x)
				}
			}
			continue
		}
		for _, u := range linUnits(v) {
			put(u.rule)
		}
	}
	if p := jObj(f["rules"])["inbound_policy"]; jsTrue(p) && strings.ToUpper(jsStringOf(p)) == "ACCEPT" {
		for _, src := range []string{"0.0.0.0/0", "::/0"} {
			put(map[string]any{"ref": "policy:in|" + src, "proto": "all", "from": nil, "to": nil, "src": src, "kind": "cidr", "note": "inbound policy: accept", "lim": true})
		}
	}
	return rules, e
}

// linProtects: the Linodes a firewall protects: by the Linode, or by one of
// its interfaces.
func linProtects(f map[string]any) map[string]bool {
	ids := map[string]bool{}
	for _, v := range jArr(f["entities"]) {
		e := jObj(v)
		if e == nil {
			continue
		}
		var id any
		if e["type"] == "linode" {
			id = e["id"]
		} else if p := jObj(e["parent_entity"]); e["type"] == "linode_interface" && p != nil && p["type"] == "linode" {
			id = p["id"]
		}
		if id != nil && linIDRe.MatchString(jsStringOf(id)) {
			ids[jsStringOf(id)] = true
		}
	}
	return ids
}

// linFirewall: each Linode with the firewalls it is behind, and the inbound
// rules of each. A firewall that is disabled, or that protects no Linode (a
// NodeBalancer's), is left out.
func linFirewall(x *linX) map[string]any {
	var (
		ins         []*linode
		fws         []any
		more, fmore bool
		insF, fwsF  map[string]any
		wg          sync.WaitGroup
	)
	wg.Add(2)
	go func() { defer wg.Done(); ins, more, insF = linLinodes(x) }()
	go func() { defer wg.Done(); fws, fmore, fwsF = x.pages("/networking/firewalls") }()
	wg.Wait()
	if insF != nil {
		return insF
	}
	if fwsF != nil {
		return fwsF
	}
	type liveFW struct {
		f  map[string]any
		on map[string]bool
	}
	live := []liveFW{}
	for _, v := range fws {
		f := jObj(v)
		if f == nil || !linIDRe.MatchString(jsS(f, "id")) {
			continue
		}
		if st := f["status"]; !jsTrue(st) || strings.ToLower(jsStringOf(st)) != "enabled" {
			continue
		}
		if on := linProtects(f); len(on) > 0 {
			live = append(live, liveFW{f, on})
		}
	}
	fl := make([]map[string]any, len(live))
	for i, v := range live {
		fl[i] = v.f
	}
	rs := linRuleSets(x, fl)
	partial := ""
	type setOf struct {
		id string
		of []string
	}
	all := []setOf{}
	sets := []any{}
	for _, v := range live {
		rules, e := linShown(v.f, rs)
		id := jsS(v.f, "id")
		name := jText(v.f["label"], 80)
		if name == "" {
			name = id
		}
		of := []string{}
		for _, i := range ins {
			if v.on[i.id] {
				of = append(of, i.id)
			}
		}
		s := map[string]any{"id": id, "kind": "fw", "name": name, "of": of, "rules": rules}
		if e != "" {
			s["error"] = e
			if partial == "" {
				partial = e
			}
		}
		all = append(all, setOf{id, of})
		sets = append(sets, s)
	}
	machines := []any{}
	for _, i := range ins {
		in := []string{}
		for _, s := range all {
			if cloudHas(s.of, i.id) {
				in = append(in, s.id)
			}
		}
		machines = append(machines, map[string]any{"key": i.id, "name": i.name, "host": "", "state": i.state, "shape": i.typ, "ad": i.zone, "ip4": i.ip4, "ip6": i.ip6, "priv": i.priv, "sets": in})
	}
	return map[string]any{"ok": true, "region": "", "captured_at": x.now.Unix(), "machines": machines, "sets": sets, "partial": partial, "count": len(ins), "more": more || fmore}
}

// linRule: a rule from the card as an inbound rule of a firewall, nil when
// it is not one this card makes: ACCEPT, from one address block, TCP or UDP
// on a port, a range of them or every port (no ports given), or ICMP, the
// source's own family's. Its label is dash- and eight hex digits, so the
// card knows its own; the note is its description (at most 100 characters).
// Linode has no priorities: a card's priority is not kept.
func linRule(raw json.RawMessage) map[string]any {
	x, ok := cloudRuleOf(raw)
	if !ok || x.Icmp != nil {
		return nil
	}
	s, _ := x.Src.(string)
	src := cloudCIDR46(s)
	if src == "" {
		return nil
	}
	v6 := strings.Contains(src, ":")
	r := map[string]any{"action": "ACCEPT", "protocol": ""}
	if v6 {
		r["addresses"] = map[string]any{"ipv6": []any{src}}
	} else {
		r["addresses"] = map[string]any{"ipv4": []any{src}}
	}
	proto, _ := x.Proto.(string)
	switch {
	case proto == "tcp" || proto == "udp":
		r["protocol"] = strings.ToUpper(proto)
		if x.From != nil || x.To != nil {
			f, fok := hzPort(x.From)
			t, tok := hzPort(x.To)
			if !fok || !tok || f != float64(int64(f)) || t != float64(int64(t)) || f < 1 || t < f || t > 65535 {
				return nil
			}
			if f == t {
				r["ports"] = jsNum(f)
			} else {
				r["ports"] = jsNum(f) + "-" + jsNum(t)
			}
		}
	case (proto == "icmp" && !v6) || (proto == "icmp6" && v6):
		if x.From != nil || x.To != nil {
			return nil
		}
		r["protocol"] = "ICMP"
	default:
		return nil
	}
	r["label"] = "dash-" + linHex()
	note, _ := x.Note.(string)
	if n := cloudCut16(note, 100); n != "" {
		r["description"] = n
	}
	return r
}

// linWithout: a rule with some of its (address, piece of ports) taken away
// (drop: "fam:j:q"): as it was but for the addresses when its pieces all
// keep the same ones, else one rule for each group of pieces left with the
// same addresses, in its place, its ports those pieces; none when nothing
// is left. The rest of it is kept.
func linWithout(r map[string]any, drop map[string]bool) []any {
	pieces, ok := linEvery, true
	if linPorted[linProto(r["protocol"])] {
		pieces, ok = linPieces(r["ports"])
	}
	if !ok {
		return []any{r}
	}
	ad := jObj(r["addresses"])
	type group struct {
		key    string
		v4, v6 []any
		qs     []int
	}
	groups := []*group{}
	for q := range pieces {
		keep := func(fam string) []any {
			l := []any{}
			for j, a := range jArr(ad[fam]) {
				if !drop[fam+":"+strconv.Itoa(j)+":"+strconv.Itoa(q)] {
					l = append(l, a)
				}
			}
			return l
		}
		v4, v6 := keep("ipv4"), keep("ipv6")
		if len(v4) == 0 && len(v6) == 0 {
			continue
		}
		b, _ := ociJSON([]any{v4, v6})
		key := string(b)
		var g *group
		for _, h := range groups {
			if h.key == key {
				g = h
			}
		}
		if g != nil {
			g.qs = append(g.qs, q)
		} else {
			groups = append(groups, &group{key, v4, v6, []int{q}})
		}
	}
	out := []any{}
	for _, g := range groups {
		o := map[string]any{}
		for k, v := range r {
			o[k] = v
		}
		a := map[string]any{}
		for k, v := range ad {
			if k != "ipv4" && k != "ipv6" {
				a[k] = v
			}
		}
		if len(g.v4) > 0 {
			a["ipv4"] = g.v4
		}
		if len(g.v6) > 0 {
			a["ipv6"] = g.v6
		}
		o["addresses"] = a
		if len(g.qs) != len(pieces) {
			t := make([]string, len(g.qs))
			for i, q := range g.qs {
				t[i] = pieces[q].text
			}
			o["ports"] = strings.Join(t, ", ")
		}
		out = append(out, o)
	}
	return out
}

// linList: a list of rules as read: none is an empty one; ok false for
// anything else.
func linList(v any) ([]any, bool) {
	if v == nil {
		return []any{}, true
	}
	l, ok := v.([]any)
	return l, ok
}

// linChange: rules added to one firewall and others taken from it. A rule
// here has no ID: one to be taken is named by what it lets in (ref), and
// taking it takes that source and that piece of ports from every rule that
// lets it in, the rest of each rule left as it was; one no longer there is
// gone. A rule added in the place of one taken away (the same protocol and
// ports from a new address, as when a source moves) goes where that one
// was, before what is left of it; any other goes after the rules there.
// Linode writes a firewall's rules whole, in one request with no version to
// check: everything not touched here is sent back exactly as it was read,
// and a change made elsewhere between that read and this write is
// overwritten.
func linChange(x *linX, set, kind string, add []json.RawMessage, remove []string) map[string]any {
	if !linIDRe.MatchString(set) || (kind != "" && kind != "fw") || len(add)+len(remove) < 1 || len(add) > 50 || len(remove) > 50 {
		return cloudFail("bad-request")
	}
	want := make([]map[string]any, len(add))
	for i, a := range add {
		if want[i] = linRule(a); want[i] == nil {
			return cloudFail("bad-rule")
		}
	}
	for _, r := range remove {
		if !hzRefOK(linRemoveRe.FindStringSubmatch(r)) {
			return cloudFail("bad-request")
		}
	}
	path := "/networking/firewalls/" + set + "/rules"
	g := x.calm("GET", path, nil)
	// a firewall no longer there
	if g.fail != nil {
		if g.status == 404 {
			return cloudFail("changed")
		}
		return g.fail
	}
	// both policies are always there; a list that is not is empty
	cur := g.data
	pol := func(v any) bool { return v == "ACCEPT" || v == "DROP" }
	read, rok := linList(cur["inbound"])
	outbound, ook := linList(cur["outbound"])
	if !rok || !ook || !pol(cur["inbound_policy"]) || !pol(cur["outbound_policy"]) {
		return cloudFail("refused")
	}
	have := []*linUnit{}
	for k, r := range read {
		for _, u := range linUnits(r) {
			if u.edit {
				u.k = k
				have = append(have, u)
			}
		}
	}
	didAdd, didRm := make([]string, len(want)), make([]string, len(remove))
	type hit struct {
		i    int
		ref  string
		hits []*linUnit
	}
	here := []hit{}
	for i, ref := range remove {
		hits := []*linUnit{}
		for _, u := range have {
			if u.rule["ref"] == ref {
				hits = append(hits, u)
			}
		}
		dup := false
		for _, h := range here {
			if h.ref == ref {
				dup = true
			}
		}
		if len(hits) == 0 || dup {
			didRm[i] = "gone"
		} else {
			here = append(here, hit{i, ref, hits})
		}
	}
	wsig := make([]string, len(want))
	for i, w := range want {
		wsig[i] = linUnits(w)[0].sig
	}
	// a rule taken away and the same let back in, in one request, is not a
	// change this makes
	for _, s := range wsig {
		for _, h := range here {
			for _, u := range h.hits {
				if u.sig == s {
					return cloudFail("bad-request")
				}
			}
		}
	}
	type fr struct {
		i int
		w map[string]any
	}
	fresh := []fr{}
	for i := range want {
		dup := false
		for _, u := range have {
			if u.sig == wsig[i] {
				dup = true
			}
		}
		for _, f := range fresh {
			if wsig[f.i] == wsig[i] {
				dup = true
			}
		}
		if dup {
			didAdd[i] = "existed"
		} else {
			fresh = append(fresh, fr{i, want[i]})
		}
	}
	if len(fresh) == 0 && len(here) == 0 {
		return cloudTally(didAdd, didRm, nil)
	}
	drop := map[int]map[string]bool{}
	for _, h := range here {
		for _, u := range h.hits {
			if drop[u.k] == nil {
				drop[u.k] = map[string]bool{}
			}
			drop[u.k][u.fam+":"+strconv.Itoa(u.j)+":"+strconv.Itoa(u.q)] = true
		}
	}
	// where each rule added goes: in the place of a rule taken away of the
	// same shape (each such place once, while there are more), else at the
	// end
	shape := func(u *linUnit) string { return cloudSig(u.rule["proto"].(string), u.rule["from"], u.rule["to"], "") }
	at := map[int][]any{}
	used := map[*linUnit]bool{}
	last := []any{}
	for _, f := range fresh {
		s := shape(linUnits(f.w)[0])
		hits := []*linUnit{}
		for _, h := range here {
			for _, u := range h.hits {
				if shape(u) == s {
					hits = append(hits, u)
				}
			}
		}
		sort.SliceStable(hits, func(a, b int) bool { return hits[a].k < hits[b].k })
		var u *linUnit
		for _, v := range hits {
			if !used[v] {
				u = v
				break
			}
		}
		if u == nil && len(hits) > 0 {
			u = hits[0]
		}
		if u == nil {
			last = append(last, f.w)
			continue
		}
		used[u] = true
		at[u.k] = append(at[u.k], f.w)
	}
	inbound := []any{}
	for k, r := range read {
		inbound = append(inbound, at[k]...)
		if d := drop[k]; d != nil {
			inbound = append(inbound, linWithout(r.(map[string]any), d)...)
		} else {
			inbound = append(inbound, r)
		}
	}
	inbound = append(inbound, last...)
	p := x.calm("PUT", path, map[string]any{"inbound": inbound, "outbound": outbound, "inbound_policy": cur["inbound_policy"], "outbound_policy": cur["outbound_policy"]})
	if p.fail != nil {
		if p.status == 404 {
			return cloudFailed(cloudFail("changed"), didAdd, didRm)
		}
		return cloudFailed(p.fail, didAdd, didRm)
	}
	for _, f := range fresh {
		didAdd[f.i] = "added"
	}
	for _, h := range here {
		didRm[h.i] = "removed"
	}
	return cloudTally(didAdd, didRm, nil)
}

// ── one Linode ──

// linActions: what may be asked of a Linode in each state: started when it
// is offline, stopped or rebooted while it runs, nothing while it changes or
// may not be used. Linode has no stop or restart at once.
func linActions(state string) []string {
	switch state {
	case "running":
		return []string{"stop", "reboot"}
	case "offline":
		return []string{"start"}
	}
	return []string{}
}

// linReadings: a series of Linode's readings, [milliseconds, value] each,
// as [seconds, value] in time order; ok false when it is not a list.
func linReadings(v any) ([][2]float64, bool) {
	l, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := [][2]float64{}
	for _, p := range l {
		pl, ok := p.([]any)
		if !ok || len(pl) < 2 {
			continue
		}
		t, tok := jNum(pl[0])
		x, xok := jNum(pl[1])
		if tok && xok {
			out = append(out, [2]float64{t / 1000, x})
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a][0] < out[b][0] })
	return out, true
}

// linGap: the seconds each reading of a series stands for: the gap between
// two readings seen most often, five minutes when there are too few to
// tell.
func linGap(points [][2]float64) float64 {
	seen := map[float64]int{}
	gap, most := 300.0, 0
	for i := 1; i < len(points); i++ {
		g := jsRound(points[i][0] - points[i-1][0])
		if g < 60 || g > 3600 {
			continue
		}
		seen[g]++
		if seen[g] > most {
			most, gap = seen[g], g
		}
	}
	return gap
}

// linSeries: the last 24 hours from Linode's stats: CPU over the whole
// machine (Linode counts each core as 100), the hour's mean and its highest
// five minutes; public traffic in and out in bytes (bits a second times the
// seconds each reading stands for, over eight), IPv4 and IPv6 together. A
// measure Linode did not send is left out, and so is CPU when the Linode's
// vCPUs are not known.
func linSeries(d map[string]any, cpus float64, from int64) map[string]any {
	s := map[string]any{"from": from, "step": 3600}
	if cpu, ok := linReadings(d["cpu"]); ok && cpus > 0 {
		share := make([][2]float64, len(cpu))
		for i, p := range cpu {
			share[i] = [2]float64{p[0], p[1] / cpus}
		}
		s["cpu"] = cloudPctOf(cloudHours(share, from, "mean"))
		s["cpu_max"] = cloudPctOf(cloudHours(share, from, "max"))
	}
	v4, v6 := jObj(d["netv4"]), jObj(d["netv6"])
	for _, kw := range [][2]string{{"net_in", "in"}, {"net_out", "out"}} {
		pts := [][2]float64{}
		some := false
		for _, fam := range []map[string]any{v4, v6} {
			p, ok := linReadings(fam[kw[1]])
			if !ok {
				continue
			}
			some = true
			g := linGap(p)
			for _, q := range p {
				pts = append(pts, [2]float64{q[0], q[1] * g / 8})
			}
		}
		if some {
			s[kw[0]] = cloudWholeOf(cloudHours(pts, from, "sum"))
		}
	}
	return s
}

// linRoot: the disk or volume a configuration profile boots from,
// "disk:<id>" or "volume:<id>": the one at its root device (/dev/sda when it
// names none); "" when that device maps nothing.
func linRoot(cfg map[string]any) string {
	r := ""
	if s, ok := cfg["root_device"].(string); ok {
		r = jsTrim(s)
	}
	dev := "sda"
	if r != "" {
		m := linRootRe.FindStringSubmatch(r)
		if m == nil {
			return ""
		}
		dev = m[1]
	}
	d := jObj(jObj(cfg["devices"])[dev])
	if d == nil {
		return ""
	}
	if d["disk_id"] != nil {
		return "disk:" + jsStringOf(d["disk_id"])
	}
	if d["volume_id"] != nil {
		return "volume:" + jsStringOf(d["volume_id"])
	}
	return ""
}

// linNet: a network a Linode is in besides the internet: a VPC and its
// subnet by their IDs, or a VLAN by its label.
type linNet struct{ vpc, subnet, vlan string }

func linNets(ifs any) []linNet {
	out := []linNet{}
	for _, v := range jArr(ifs) {
		i := jObj(v)
		if i == nil {
			continue
		}
		var vpc map[string]any
		if i["purpose"] == "vpc" {
			vpc = i
		} else {
			vpc = jObj(i["vpc"])
		}
		var vlan any
		if i["purpose"] == "vlan" {
			vlan = i["label"]
		} else if l := jObj(i["vlan"]); l != nil {
			vlan = l["vlan_label"]
		}
		if vpc != nil && linIDRe.MatchString(jsS(vpc, "vpc_id")) {
			out = append(out, linNet{vpc: jsS(vpc, "vpc_id"), subnet: jsS(vpc, "subnet_id")})
		} else if s, ok := vlan.(string); ok && jsTrim(s) != "" {
			out = append(out, linNet{vlan: cloudCut(s, 64)})
		}
	}
	return out
}

// linDetail: one Linode, opened on its card (ref: its ID). info has what
// Linode says of it, each part where it was read: its image (os), its disks
// and volumes (the one it boots from where that is known), the VPC or VLAN
// it is in (net), its tags and whether backups are on. Only a Linode with
// one profile has the disk it boots from, and the networks of a profile's
// interfaces, told.
func linDetail(x *linX, ref string) map[string]any {
	if !linIDRe.MatchString(ref) {
		return cloudFail("bad-request")
	}
	at := "/linode/instances/" + ref
	list := "?page=1&page_size=100"
	var st, dk, cf, vo linR
	var rest sync.WaitGroup
	rest.Add(4)
	go func() { defer rest.Done(); st = x.calm("GET", at+"/stats", nil) }()
	go func() { defer rest.Done(); dk = x.calm("GET", at+"/disks"+list, nil) }()
	go func() { defer rest.Done(); cf = x.call("GET", at+"/configs"+list, nil) }()
	go func() { defer rest.Done(); vo = x.call("GET", at+"/volumes"+list, nil) }()
	g := x.calm("GET", at, nil)
	if g.fail != nil || jsS(g.data, "id") != ref {
		rest.Wait()
		switch {
		case g.fail == nil:
			return cloudFail("refused")
		case g.status == 404:
			return cloudFail("gone")
		}
		return g.fail
	}
	l := g.data
	state := strings.ToLower(jText(l["status"], 20))
	info := map[string]any{}
	// the interfaces of a Linode that has Linode interfaces are its own, not
	// a profile's
	var own chan linR
	if l["interface_generation"] == "linode" {
		own = make(chan linR, 1)
		go func() { own <- x.call("GET", at+"/interfaces", nil) }()
	}
	rest.Wait()
	cfgs := []any{}
	if cf.data != nil {
		for _, o := range jArr(cf.data["data"]) {
			if jsObjLike(o) {
				cfgs = append(cfgs, o)
			}
		}
	}
	var one map[string]any
	isOne := len(cfgs) == 1
	if isOne {
		one = jObj(cfgs[0])
	}
	root := ""
	if isOne {
		root = linRoot(one)
	}
	if s, ok := l["image"].(string); ok && jsTrim(s) != "" {
		info["os"] = cloudCut(s, 80)
	}
	var ifs any
	if own != nil {
		if r := <-own; r.data != nil {
			ifs = r.data["interfaces"]
		}
	} else if isOne {
		ifs = one["interfaces"]
	}
	nets := linNets(ifs)
	var vpc map[string]any
	for _, n := range nets {
		if n.vpc != "" {
			if vr := x.call("GET", "/vpcs/"+n.vpc, nil); vr.data != nil && jsS(vr.data, "id") == n.vpc {
				vpc = vr.data
			}
			break
		}
	}
	named := []string{}
	for _, n := range nets {
		t := ""
		switch {
		case n.vlan != "":
			t = n.vlan
		case vpc == nil || n.vpc != jsS(vpc, "id"):
		default:
			var sub map[string]any
			for _, s := range jArr(vpc["subnets"]) {
				if so := jObj(s); so != nil && jsS(so, "id") == n.subnet {
					sub = so
					break
				}
			}
			v, u := jText(vpc["label"], 64), ""
			if sub != nil {
				u = jText(sub["label"], 64)
			}
			t = v
			if v != "" && u != "" {
				t = v + "/" + u
			}
		}
		if t != "" {
			cloudKeep(&named, t)
		}
	}
	if len(named) > 0 {
		info["net"] = strings.Join(named, ", ")
	}
	if dk.data != nil {
		// sizes in MB of 2^20 bytes, given here in GB of 2^30
		disks := []any{}
		for _, v := range jArr(dk.data["data"]) {
			if len(disks) >= 20 {
				break
			}
			if !jsObjLike(v) {
				continue
			}
			d := jObj(v)
			disks = append(disks, map[string]any{"name": jText(d["label"], 64), "gb": cloudR1(jFin(d["size"]) / 1024), "kind": jText(d["filesystem"], 20), "boot": root == "disk:"+jsS(d, "id")})
		}
		if vo.data != nil {
			vols := jArr(vo.data["data"])
			if len(vols) > 20 {
				vols = vols[:20]
			}
			for _, v := range vols {
				if !jsObjLike(v) {
					continue
				}
				d := jObj(v)
				disks = append(disks, map[string]any{"name": jText(d["label"], 64), "gb": cloudR1(jFin(d["size"])), "kind": "volume", "boot": root == "volume:"+jsS(d, "id")})
			}
		}
		info["disks"] = disks
	}
	tags := []string{}
	for _, t := range jArr(l["tags"]) {
		if s, ok := t.(string); ok && jsTrim(s) != "" && len(tags) < 50 {
			tags = append(tags, cloudCut(s, 64))
		}
	}
	info["tags"] = tags
	if e, ok := jObj(l["backups"])["enabled"].(bool); ok {
		info["backups"] = e
	}
	from := cloudHourFrom(x.now)
	name := jText(l["label"], 80)
	if name == "" {
		name = ref
	}
	out := map[string]any{"ok": true, "captured_at": x.now.Unix(), "ref": ref, "name": name, "state": state, "actions": linActions(state), "info": info, "series": map[string]any{}}
	var sd map[string]any
	if st.data != nil {
		sd, _ = st.data["data"].(map[string]any)
	}
	if sd != nil {
		out["series"] = linSeries(sd, jFin(jObj(l["specs"])["vcpus"]), from)
	} else if st.fail != nil {
		out["series_error"] = st.fail["error"]
	} else {
		out["series_error"] = "refused"
	}
	return out
}

// linPowerDo: an action asked of one Linode (ref: its ID): start (boot),
// stop (shutdown) or reboot, each a job Linode carries out on its own: one
// taken is done as far as this goes (Linode's answer names no state). Its
// state is read first, and an action that state does not allow is refused
// unasked (conflict); so is one Linode answers with 400, as it does when the
// Linode cannot take it now. Boot and reboot are sent with no profile named.
func linPowerDo(x *linX, ref, action string) map[string]any {
	verb := linPower[action]
	if !linIDRe.MatchString(ref) || verb == "" {
		return cloudFail("bad-request")
	}
	at := "/linode/instances/" + ref
	g := x.calm("GET", at, nil)
	if g.fail != nil {
		if g.status == 404 {
			return cloudFail("gone")
		}
		return g.fail
	}
	if jsS(g.data, "id") != ref {
		return cloudFail("refused")
	}
	if !cloudHas(linActions(strings.ToLower(jText(g.data["status"], 20))), action) {
		return cloudFail("conflict")
	}
	// boot and reboot take an optional body (config_id), shutdown none
	var body any
	if verb != "shutdown" {
		body = map[string]any{}
	}
	p := x.calm("POST", at+"/"+verb, body)
	// taken, whatever the answer held
	if p.fail == nil || (p.status >= 200 && p.status < 300) {
		return map[string]any{"ok": true, "state": ""}
	}
	switch p.status {
	case 404:
		return cloudFail("gone")
	case 400:
		return cloudFail("conflict")
	}
	return p.fail
}
