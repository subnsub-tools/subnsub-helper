package main

/* ── Vultr, read with the account's own API key ──

   A port of the site's functions/_lib/vultr.js (2026-11-30 to 2026-12-14),
   answering in its shapes. Two cards use it: Vultr (the account's
   instances, what each sent out this month, the account's pooled bandwidth,
   what the month has cost so far and the credit left) and Firewalls (each
   instance's firewall group and its rules, a rule added or taken away).

   The key goes to api.vultr.com alone, never across a redirect. Vultr's own
   error text is not passed on, only which kind of refusal it was. A key may
   be held to the addresses its access control names: one that does not let
   this computer's address in is said to be (ip-blocked). A key is the
   account's, of no one region: the answers name none.

   API reference: https://www.vultr.com/api/ (version 2). What is read:
     instances  GET /v2/instances: plan, state, addresses and the instance's
                firewall group.
     traffic    GET /v2/instances/<id>/bandwidth: the bytes in and out of
                each day (UTC), for at most ten instances.
     account    GET /v2/account: pending_charges, the month's charges not yet
                billed, and balance, which is negative while there is credit
                (US dollars); the account's name.
     pool       GET /v2/account/bandwidth: the month's outbound data and the
                bandwidth credits it is counted against.
     rules      GET /v2/firewalls, for the groups' names, and GET
                /v2/firewalls/<id>/rules. A firewall group holds inbound rules
                alone.
     instance   GET /v2/instances/<id>: one instance opened on its card.
   Nothing is changed (user 2026-12-31): no rule is added or deleted, no
   instance started, halted or restarted. */

import (
	"context"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	vulAPI = "https://api.vultr.com"
	vulGiB = 1073741824.0
	// the rules of at most this many firewall groups are read, at most two
	// pages each
	vulGroupsMax = 18
)

var (
	vulTokenRe  = regexp.MustCompile(`^[A-Z0-9]{36}$`)
	cloudUUIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	vulRuleIDRe = regexp.MustCompile(`^[1-9]\d{0,9}$`)
	// a page's cursor, as Vultr writes them
	vulCursorRe = regexp.MustCompile(`^[A-Za-z0-9_+/=.-]{1,400}$`)
	vulIPRe     = regexp.MustCompile(`(?i)\bIP\s+address\b`)
	vulNumRe    = regexp.MustCompile(`^-?\d+(?:\.\d+)?$`)
	vulPortsRe  = regexp.MustCompile(`^(\d{1,5})(?::(\d{1,5}))?$`)
	vulBitsRe   = regexp.MustCompile(`^\d{1,3}$`)
	vulDayRe    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

func init() {
	cloudProviders["vul"] = &cloudProvider{
		Name:   "Vultr",
		Max:    4,
		Check:  func(f map[string]string) (map[string]string, string, string) { return cloudTokCheck(f, vulTokenRe) },
		Public: []string{"tail"},
		Read: func(ctx context.Context, k cloudKey, q cloudQuery) any {
			if q.Svc != "" || q.Region != "" {
				return cloudFail("bad-request")
			}
			x := &vulX{ctx: ctx, token: k.F["token"], now: restNow()}
			switch q.Op {
			case "summary":
				return cloudTold(vulSummary(x))
			case "firewall":
				return cloudTold(vulFirewall(x))
			case "detail":
				if !cloudRefOK(q.Ref) {
					return cloudFail("bad-request")
				}
				return cloudTold(cloudBare(vulDetail(x, q.Ref)))
			}
			return cloudFail("bad-request")
		},
	}
}

// cloudTokCheck: a token, trimmed, of the shape re; the token is the
// account (another token of the same account is a key of its own), and its
// last four characters name it on the card.
func cloudTokCheck(f map[string]string, re *regexp.Regexp) (map[string]string, string, string) {
	t := strings.TrimSpace(f["token"])
	if !re.MatchString(t) {
		return nil, "", "bad-token-shape"
	}
	return map[string]string{"token": t, "tail": cloudTok(t)}, t, ""
}

// vulX: what one operation asks with.
type vulX struct {
	ctx   context.Context
	token string
	now   time.Time
}

// vulR: an answer's body (data: an object, or an empty one for an answer
// that is a list), or the refusal with the answer's status.
type vulR struct {
	data   map[string]any
	fail   map[string]any
	status int
}

func (x *vulX) call(method, path string, body any) vulR {
	r := restDo(x.ctx, method, vulAPI+path, restBearer(x.token), body, "", true)
	if r.status == 0 {
		return vulR{fail: cloudFail("unreachable")}
	}
	if r.status >= 200 && r.status < 300 {
		if method == "GET" && !jsObjLike(r.j) {
			return vulR{fail: cloudFail("refused"), status: r.status}
		}
		m := jObj(r.j)
		if m == nil {
			m = map[string]any{}
		}
		return vulR{data: m}
	}
	// by the status; Vultr's words are read for one thing alone, whether its
	// access control refused this computer's address, and passed on to no one
	said, _ := jObj(r.j)["error"].(string)
	e := "refused"
	switch {
	case r.status == 429:
		e = "rate-limited"
	case (r.status == 401 || r.status == 403) && vulIPRe.MatchString(said):
		e = "ip-blocked"
	case r.status == 401:
		e = "bad-key"
	case r.status == 403:
		e = "no-access"
	}
	return vulR{fail: cloudFail(e), status: r.status}
}

// calm: a call over the rate limit (30 a second from one address) is tried
// once more, a little later.
func (x *vulX) calm(method, path string, body any) vulR {
	r := x.call(method, path, body)
	if r.fail == nil || r.fail["error"] != "rate-limited" {
		return r
	}
	cloudPause(x.ctx, restWait)
	return x.call(method, path, body)
}

// pages: every page of a list, at most max; the next is named by the
// cursor the last one gave, followed only when it is one. more: a page was
// left unread.
func (x *vulX) pages(path, key string, per, max int) ([]any, bool, map[string]any) {
	out := []any{}
	cursor, more := "", false
	for i := 0; i < max; i++ {
		q := path + "?per_page=" + strconv.Itoa(per)
		if cursor != "" {
			q += "&cursor=" + jsEncOf(cursor)
		}
		r := x.calm("GET", q, nil)
		if r.fail != nil {
			return nil, false, r.fail
		}
		out = append(out, jArr(r.data[key])...)
		next, _ := jObj(jObj(r.data["meta"])["links"])["next"].(string)
		more = next != ""
		cursor = ""
		if vulCursorRe.MatchString(next) {
			cursor = next
		}
		if cursor == "" {
			break
		}
	}
	return out, more, nil
}

// vulIP: one address, as the card writes it; "" for none (Vultr writes
// 0.0.0.0 or :: for no address).
func vulIP(v any) string {
	s, _ := v.(string)
	a := cloudIP(s)
	if a == "0.0.0.0" || a == "::" {
		return ""
	}
	return a
}

type vulIns struct {
	id, name, host, state, zone, typ string
	cpu, mem                         float64
	ip4, ip6, priv                   []string
	created                          int64
	fw                               string
}

// vulNamed: an instance's name and state as the cards write them: its
// label, else its hostname; an instance that is up is running or stopped,
// one pending, suspended or being resized is that.
func vulNamed(x map[string]any) (string, string) {
	status, power := strings.ToLower(jText(x["status"], 20)), strings.ToLower(jText(x["power_status"], 20))
	name := jText(x["label"], 80)
	if name == "" {
		name = jText(x["hostname"], 80)
	}
	if name == "" {
		name = jStr(x["id"])
	}
	if status == "active" && power != "" {
		return name, power
	}
	return name, status
}

// Inbound data is free and outbound is counted; the account's instances
// pool their bandwidth, each adding its own hour by hour while it runs,
// with 2 TB a month free on top. A GB here is 2^30 bytes. An instance's own
// bandwidth is not given: it goes into the pool.
func vulInstances(x *vulX) ([]*vulIns, bool, map[string]any) {
	items, more, fail := x.pages("/v2/instances", "instances", 100, 3)
	if fail != nil {
		return nil, false, fail
	}
	list := []*vulIns{}
	for _, v := range items {
		o := jObj(v)
		id, _ := o["id"].(string)
		if o == nil || !cloudUUIDRe.MatchString(id) {
			continue
		}
		name, state := vulNamed(o)
		v4, v6, inner := vulIP(o["main_ip"]), vulIP(o["v6_main_ip"]), vulIP(o["internal_ip"])
		i := &vulIns{id: id, name: name, host: jText(o["hostname"], 80), state: state, zone: jText(o["region"], 40), typ: jText(o["plan"], 60),
			cpu: jFin(o["vcpu_count"]), mem: cloudR1(jFin(o["ram"]) / 1024), ip4: []string{}, ip6: []string{}, priv: []string{}, created: vulWhen(o["date_created"])}
		if v4 != "" && !strings.Contains(v4, ":") {
			i.ip4 = []string{v4}
		}
		if v6 != "" && strings.Contains(v6, ":") {
			i.ip6 = []string{v6}
		}
		if inner != "" {
			i.priv = []string{inner}
		}
		if g, _ := o["firewall_group_id"].(string); cloudUUIDRe.MatchString(g) {
			i.fw = g
		}
		list = append(list, i)
	}
	return list, more, nil
}

// vulWhen: a time Vultr writes, as seconds; 0 where it is none.
func vulWhen(v any) int64 {
	s, _ := v.(string)
	return cloudWhen(s)
}

// vulTraffic: what each instance sent out this month, a day at a time
// (bytes), for at most ten instances with a public address. A day the
// answer does not name is null, not 0. days, or the refusal when none could
// be read.
func vulTraffic(x *vulX, list []*vulIns) (map[string][]any, map[string]any) {
	start, days := cloudMonth(x.now)
	pub := []*vulIns{}
	for _, i := range list {
		if len(i.ip4) > 0 || len(i.ip6) > 0 {
			pub = append(pub, i)
		}
	}
	if len(pub) > 10 {
		pub = pub[:10]
	}
	out := map[string][]any{}
	var fail map[string]any
	var mu sync.Mutex
	cloudEach(len(pub), len(pub), func(n int) {
		i := pub[n]
		r := x.calm("GET", "/v2/instances/"+i.id+"/bandwidth?date_range="+strconv.Itoa(x.now.UTC().Day()+1), nil)
		var bw any
		if r.data != nil {
			bw = r.data["bandwidth"]
		}
		// no day at all may come as an empty list
		if l, ok := bw.([]any); ok && len(l) == 0 {
			bw = map[string]any{}
		}
		m, ok := bw.(map[string]any)
		if !ok {
			mu.Lock()
			if fail == nil {
				fail = r.fail
				if fail == nil {
					fail = cloudFail("refused")
				}
			}
			mu.Unlock()
			return
		}
		daily := cloudDays(days)
		for k, v := range m {
			if !vulDayRe.MatchString(k) {
				continue
			}
			t, err := time.Parse("2006-01-02", k)
			if err != nil {
				continue
			}
			at := cloudFloorDiv(t.UnixMilli()-start, 86400000)
			if at < 0 || at >= int64(days) || !jsTrue(v) || !jsObjLike(v) {
				continue
			}
			daily[at] = jsRound(maxF(0, jFin(jObj(v)["outgoing_bytes"])))
		}
		mu.Lock()
		out[i.id] = daily
		mu.Unlock()
	})
	if len(out) > 0 || fail == nil {
		return out, nil
	}
	return nil, fail
}

func cloudFloorDiv(a, b int64) int64 {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}
	return q
}

// maxF: Math.max of two numbers (0 above -0).
func maxF(a, b float64) float64 { return math.Max(a, b) }

// vulIsNum: a number, or the text of one (vultr.js isNum).
func vulIsNum(v any) bool {
	if jsIsNum(v) {
		return true
	}
	s, ok := v.(string)
	return ok && vulNumRe.MatchString(jsTrim(s))
}

var vulCredits = []string{"instance_bandwidth_credits", "free_bandwidth_credits", "purchased_bandwidth_credits"}

func vulSummary(x *vulX) map[string]any {
	// Vultr bills by the calendar month (UTC)
	u := x.now.UTC()
	var (
		ins      []*vulIns
		more     bool
		insFail  map[string]any
		acct, bw vulR
		wg       sync.WaitGroup
	)
	wg.Add(3)
	go func() { defer wg.Done(); ins, more, insFail = vulInstances(x) }()
	go func() { defer wg.Done(); acct = x.calm("GET", "/v2/account", nil) }()
	go func() { defer wg.Done(); bw = x.calm("GET", "/v2/account/bandwidth", nil) }()
	wg.Wait()
	if insFail != nil {
		return insFail
	}
	shown := ins
	if len(shown) > 40 {
		shown = shown[:40]
	}
	days, trFail := vulTraffic(x, shown)
	list := []any{}
	for _, i := range shown {
		// ref: what names it to detail, its ID
		o := map[string]any{"id": i.id, "ref": i.id, "name": i.name, "state": i.state, "zone": i.zone, "type": i.typ, "cpu": i.cpu, "mem": i.mem,
			"ip4": i.ip4, "ip6": i.ip6, "priv": i.priv, "charge": "postpaid", "expires": 0, "created": i.created, "out": nil}
		if d, ok := days[i.id]; ok {
			o["daily"] = d
			o["out"] = cloudSumDays(d)
		}
		list = append(list, o)
	}
	var a map[string]any
	if acct.data != nil {
		a = jObj(acct.data["account"])
	}
	// the account's name, never an address
	name := ""
	if a != nil {
		name = jText(a["name"], 80)
	}
	out := map[string]any{"ok": true, "region": "", "captured_at": x.now.Unix(), "year": u.Year(), "month": int(u.Month()), "label": cloudNoMail(name),
		"instances": list, "count": len(ins), "more": more}
	if trFail != nil {
		out["traffic_error"] = trFail["error"]
	}
	failOf := func(r vulR) any {
		if r.fail != nil {
			return r.fail["error"]
		}
		return "refused"
	}
	if a != nil && vulIsNum(a["pending_charges"]) {
		out["bill"] = map[string]any{"amount": cloudZ(cloudR2(jFin(a["pending_charges"]))), "currency": "USD", "top": []any{}}
	} else {
		out["bill_error"] = failOf(acct)
	}
	// credit is a balance below zero: what is there to spend is the balance
	// turned round
	if a != nil && vulIsNum(a["balance"]) {
		out["balance"] = map[string]any{"amount": cloudZ(cloudR2(-jFin(a["balance"]))), "currency": "USD"}
	} else {
		out["balance_error"] = failOf(acct)
	}
	// the pool: what went out this month so far, against the month's credits
	// as Vultr projects them to the month's end
	// an object here may be a list (JavaScript's typeof), which names none of
	// these
	var b any
	if bw.data != nil {
		b = bw.data["bandwidth"]
	}
	b = jsObjAt(b)
	now0 := jsObjAt(jObj(b)["current_month_to_date"])
	whole := jsObjAt(jObj(b)["current_month_projected"])
	if whole == nil {
		whole = now0
	}
	credits := false
	for _, k := range vulCredits {
		if whole != nil && vulIsNum(jObj(whole)[k]) {
			credits = true
		}
	}
	if now0 != nil && vulIsNum(jObj(now0)["gb_out"]) && credits {
		sum := 0.0
		for _, k := range vulCredits {
			sum += jFin(jObj(whole)[k])
		}
		out["pool"] = map[string]any{"used": jsRound(maxF(0, jFin(jObj(now0)["gb_out"])) * vulGiB), "allowance": jsRound(maxF(0, sum) * vulGiB)}
	} else {
		out["pool_error"] = failOf(bw)
	}
	return out
}

// ── rules ──

// what a rule lets in, as Vultr keeps it (its note left out): a rule taken
// away is named by this too
var vulAccess = []string{"ip_type", "action", "protocol", "port", "subnet", "subnet_size", "source"}

func vulMark(p map[string]any) string {
	l := make([]any, len(vulAccess))
	for i, k := range vulAccess {
		v := p[k]
		if k == "ip_type" && v == nil {
			v = p["type"]
		}
		if v == nil {
			l[i] = ""
		} else {
			l[i] = strings.ToLower(jsStringOf(v))
		}
	}
	return sha256Hex(jsStringify(l))[:18]
}

// vulPorts: a rule's ports as the card counts them, nil and nil for none
// named (every port); ok false when they are none of the forms Vultr
// writes (a port, a range "8000:9000").
func vulPorts(p any) (from, to any, ok bool) {
	s := ""
	switch {
	case jsIsNum(p):
		s = jsStringOf(p)
	default:
		if t, is := p.(string); is {
			s = strings.TrimSpace(t)
		}
	}
	if s == "" {
		return nil, nil, true
	}
	m := vulPortsRe.FindStringSubmatch(s)
	if m == nil {
		return nil, nil, false
	}
	f, _ := strconv.Atoi(m[1])
	t := f
	if m[2] != "" {
		t, _ = strconv.Atoi(m[2])
	}
	if f < 1 || t < f || t > 65535 {
		return nil, nil, false
	}
	return f, t, true
}

// vulView: a rule as the card reads it, and what it lets in (sig: "" for
// one the card does not write). Its source is a block (subnet and
// subnet_size), Cloudflare's addresses (a list, kept by Vultr) or a load
// balancer's (a group): those two are shown and not changed here (lim), as
// is a rule of another protocol. Vultr documents accept as a rule's one
// action: one with another is said to deny, and not changed here. ICMP
// from an IPv6 block is ICMPv6: Vultr has one word for both.
func vulView(p map[string]any) (map[string]any, string) {
	P := ""
	if jsTrue(p["protocol"]) {
		P = strings.ToLower(jsStringOf(p["protocol"]))
	}
	ranged := P == "tcp" || P == "udp"
	var from, to any
	pok := true
	if ranged {
		from, to, pok = vulPorts(p["port"])
	}
	source := ""
	if s, ok := p["source"].(string); ok {
		source = strings.TrimSpace(s)
	}
	bits, bitsOK := -1, false
	switch b := p["subnet_size"].(type) {
	case string:
		if vulBitsRe.MatchString(b) {
			bits, _ = strconv.Atoi(b)
			bitsOK = true
		}
	default:
		if f, ok := jNum(b); ok && f == float64(int64(f)) {
			bits, bitsOK = int(f), true
		}
	}
	act := "accept"
	if jsTrue(p["action"]) {
		act = jsStringOf(p["action"])
	}
	deny := strings.ToLower(act) != "accept"
	src, kind := "", "cidr"
	lim := !pok || !(ranged || P == "icmp") || deny
	if source == "" {
		if sub, ok := p["subnet"].(string); ok && bitsOK {
			src = cloudCIDR(sub + "/" + strconv.Itoa(bits))
		}
		if src == "" {
			src, kind, lim = jText(p["subnet"], 60), "other", true
		}
	} else if strings.ToLower(source) == "cloudflare" {
		src, kind, lim = "cloudflare", "list", true
	} else {
		src, kind, lim = cloudCut(source, 60), "group", true
	}
	six := false
	if kind == "cidr" {
		six = strings.Contains(src, ":")
	} else {
		var t any = p["ip_type"]
		if t == nil {
			t = p["type"]
			if !jsTrue(t) {
				t = ""
			}
		}
		six = strings.ToLower(jsStringOf(t)) == "v6"
	}
	proto := cloudProtoWord(P)
	if P == "icmp" {
		proto = "icmp"
		if six {
			proto = "icmp6"
		}
	}
	rule := map[string]any{"proto": proto, "from": from, "to": to, "src": src, "kind": kind, "note": jText(p["notes"], 200)}
	if !pok {
		rule["from"], rule["to"] = nil, nil
	}
	if deny {
		rule["deny"] = true
	}
	if lim {
		rule["lim"] = true
		return rule, ""
	}
	return rule, cloudSig(proto, rule["from"], rule["to"], src)
}

func vulShown(p map[string]any) map[string]any {
	r, _ := vulView(p)
	r["ref"] = "id:" + jsS(p, "id") + "~" + vulMark(p)
	return r
}

// vulRules: a group's rules, at most its max_rule_count (50 in the
// reference's example): one page of 500 reads them all, a second is there
// for safety.
func vulRules(x *vulX, id string) ([]map[string]any, bool, map[string]any) {
	items, more, fail := x.pages("/v2/firewalls/"+id+"/rules", "firewall_rules", 500, 2)
	if fail != nil {
		return nil, false, fail
	}
	list := []map[string]any{}
	for _, v := range items {
		if p := jObj(v); p != nil && vulRuleIDRe.MatchString(jsS(p, "id")) {
			list = append(list, p)
		}
	}
	return list, more, nil
}

// vulFirewall: each instance with its firewall group (an instance is in
// one, or none) and the rules of each group an instance is in. A group that
// may not be read is said to be (error), the rest still shown.
func vulFirewall(x *vulX) map[string]any {
	var (
		ins     []*vulIns
		more    bool
		insFail map[string]any
		groups  []any
		wg      sync.WaitGroup
	)
	wg.Add(2)
	go func() { defer wg.Done(); ins, more, insFail = vulInstances(x) }()
	go func() { defer wg.Done(); groups, _, _ = x.pages("/v2/firewalls", "firewall_groups", 100, 3) }()
	wg.Wait()
	if insFail != nil {
		return insFail
	}
	names := map[string]string{}
	for _, v := range groups {
		g := jObj(v)
		if id, _ := g["id"].(string); cloudUUIDRe.MatchString(id) {
			names[id] = jText(g["description"], 80)
		}
	}
	ids := []string{}
	for _, i := range ins {
		if i.fw != "" {
			cloudKeep(&ids, i.fw)
		}
	}
	cut := ids
	if len(cut) > vulGroupsMax {
		cut = cut[:vulGroupsMax]
	}
	sets := make([]map[string]any, len(cut))
	for n, id := range cut {
		of := []string{}
		for _, i := range ins {
			if i.fw == id {
				of = append(of, i.id)
			}
		}
		sets[n] = map[string]any{"id": id, "kind": "fw", "name": names[id], "of": of}
	}
	// three at a time: Vultr takes 30 requests a second from one address
	trunc := false
	var mu sync.Mutex
	cloudEach(3, len(sets), func(n int) {
		st := sets[n]
		list, m, fail := vulRules(x, st["id"].(string))
		mu.Lock()
		defer mu.Unlock()
		if fail != nil {
			st["error"] = fail["error"]
			return
		}
		if m {
			trunc = true
		}
		rules := []any{}
		for _, p := range list {
			rules = append(rules, vulShown(p))
		}
		st["rules"] = rules
	})
	partial := ""
	for _, st := range sets {
		if e, ok := st["error"].(string); ok {
			partial = e
			break
		}
	}
	machines := []any{}
	for _, i := range ins {
		s := []string{}
		if i.fw != "" {
			s = []string{i.fw}
		}
		machines = append(machines, map[string]any{"key": i.id, "name": i.name, "host": i.host, "state": i.state, "shape": i.typ, "ad": i.zone, "ip4": i.ip4, "ip6": i.ip6, "priv": i.priv, "sets": s})
	}
	outSets := make([]any, len(sets))
	for n, s := range sets {
		outSets[n] = s
	}
	// more: instances, groups or rules left unread
	return map[string]any{"ok": true, "region": "", "captured_at": x.now.Unix(), "machines": machines, "sets": outSets, "partial": partial, "count": len(ins), "more": more || len(ids) > vulGroupsMax || trunc}
}

// ── one instance ──

// vulInfo: what Vultr says of an instance, each part where it says it.
func vulInfo(x map[string]any, name string) map[string]any {
	o := map[string]any{}
	if os := jText(x["os"], 80); os != "" {
		o["os"] = os
	}
	if host := jText(x["hostname"], 80); host != "" && host != name {
		o["host"] = host
	}
	vpcs := []string{}
	for _, v := range jArr(x["vpcs"]) {
		if id, _ := jObj(v)["id"].(string); cloudUUIDRe.MatchString(id) {
			vpcs = append(vpcs, id)
		}
	}
	if len(vpcs) > 0 {
		o["net"] = strings.Join(vpcs, ", ")
	}
	if d := jFin(x["disk"]); d > 0 {
		o["disks"] = []any{map[string]any{"name": "", "gb": d, "kind": "", "boot": true}}
	}
	if l, ok := x["tags"].([]any); ok {
		tags := []string{}
		for _, t := range l {
			if s := jText(t, 80); s != "" {
				tags = append(tags, s)
			}
		}
		o["tags"] = tags
	}
	if l, ok := x["features"].([]any); ok {
		b := false
		for _, f := range l {
			if f == "auto_backups" {
				b = true
			}
		}
		o["backups"] = b
	}
	return o
}

// vulOne: one instance as Vultr gives it, or a refusal (gone: no such
// instance).
func vulOne(x *vulX, id string) (map[string]any, map[string]any) {
	g := x.calm("GET", "/v2/instances/"+id, nil)
	if g.fail != nil {
		if g.status == 404 {
			return nil, cloudFail("gone")
		}
		return nil, g.fail
	}
	i := jObj(g.data["instance"])
	if i == nil || i["id"] != id {
		return nil, cloudFail("refused")
	}
	return i, nil
}

// vulDetail: one instance, opened on its card. Vultr's API gives no
// readings of an instance's CPU, memory or disk, and its traffic only by the
// day (UTC), which fills no hour: the series holds its hours and nothing
// else, and no error.
func vulDetail(x *vulX, ref string) map[string]any {
	if !cloudUUIDRe.MatchString(ref) {
		return cloudFail("bad-request")
	}
	i, fail := vulOne(x, ref)
	if fail != nil {
		return fail
	}
	name, state := vulNamed(i)
	return map[string]any{"ok": true, "captured_at": x.now.Unix(), "ref": ref, "name": name, "state": state, "info": vulInfo(i, name),
		"series": map[string]any{"from": cloudHourFrom(x.now), "step": 3600}}
}

// cloudHourFrom: the start of the hour 23 hours before this one, in seconds.
func cloudHourFrom(now time.Time) int64 {
	return cloudFloorDiv(now.UnixMilli(), 3600000)*3600 - 23*3600
}
