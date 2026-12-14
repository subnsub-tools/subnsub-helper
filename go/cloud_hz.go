package main

/* ── Hetzner Cloud, read and changed with a project's API token ──

   A port of the site's functions/_lib/hetzner.js (2026-11-30 to
   2026-12-14), answering in its shapes. Two cards use it: Hetzner (the
   project's servers, what each sent out this billing period against the
   traffic its plan includes, what their plans cost a month) and Firewalls
   (the firewalls applied to each server and their inbound rules, a rule
   added or taken away).

   The token goes to api.hetzner.cloud alone, never across a redirect.
   Hetzner's own error text is not passed on, only which kind of refusal it
   was, by its status and code. A token reads one project, of no one
   location: the answers name none, and no label: the API has no name for
   the project. Hetzner Cloud's API has no bill and no balance: the card adds
   up the servers' monthly prices from Hetzner's own price list instead
   (est).

   API reference: https://docs.hetzner.cloud/reference/cloud. What is read:
     servers    GET /v1/servers: type, cores, memory, status, location,
                addresses, the firewalls applied to its public interface, the
                traffic of the current billing period (outgoing_traffic,
                included_traffic) and each server type's monthly price
                (price_monthly.gross) for each location.
     prices     GET /v1/pricing: the currency of those prices.
     rules      GET /v1/firewalls: each firewall with its rules.
     one        GET /v1/servers/<id>, each of its volumes (GET
                /v1/volumes/<id>) and networks (GET /v1/networks/<id>).
     readings   GET /v1/servers/<id>/metrics, its last 24 hours at a reading
                every five minutes.
   What is changed: the rules of one firewall, read with GET
   /v1/firewalls/<id> and written whole with POST
   /v1/firewalls/<id>/actions/set_rules; a server, with POST
   /v1/servers/<id>/actions/poweron, shutdown, reboot, poweroff and reset. */

import (
	"context"
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const hzAPI = "https://api.hetzner.cloud/v1"

var (
	hzTokenRe = regexp.MustCompile(`^[A-Za-z0-9]{64}$`)
	// servers and firewalls are numbered; a server's ref is its ID
	hzIDRe    = regexp.MustCompile(`^[1-9]\d{0,15}$`)
	hzCurRe   = regexp.MustCompile(`^[A-Z]{3}$`)
	hzPortsRe = regexp.MustCompile(`^(\d{1,5})(?:-(\d{1,5}))?$`)
	hzPortRe  = regexp.MustCompile(`^\d{1,5}$`)
	hzNotRe   = regexp.MustCompile(`[^a-z0-9]`)
	// a rule the card may take away: by address
	hzRemoveRe = regexp.MustCompile(`^p:(tcp|udp|icmp|icmp6):(\d{0,5}):(\d{0,5})\|([0-9a-f.:]{2,39}/\d{1,3})$`)
	// how a change is waited for: its actions asked after this many times at
	// most, so many milliseconds apart (at a wait of 900)
	hzSettle = []int{1000, 1500, 2000, 3000, 4000, 5000}
	hzKnown  = map[string]bool{"tcp": true, "udp": true, "icmp": true, "esp": true, "gre": true}
	hzEdit   = map[string]bool{"tcp": true, "udp": true, "icmp": true, "icmp6": true}
)

func init() {
	cloudProviders["hz"] = &cloudProvider{
		Name:   "Hetzner",
		Max:    4,
		Check:  func(f map[string]string) (map[string]string, string, string) { return cloudTokCheck(f, hzTokenRe) },
		Public: []string{"tail"},
		Read: func(ctx context.Context, k cloudKey, q cloudQuery) any {
			if q.Svc != "" || q.Region != "" {
				return cloudFail("bad-request")
			}
			x := &hzX{ctx: ctx, token: k.F["token"], now: restNow()}
			switch q.Op {
			case "summary":
				return cloudTold(hzSummary(x))
			case "firewall":
				return cloudTold(hzFirewall(x))
			case "detail":
				if !cloudRefOK(q.Ref) {
					return cloudFail("bad-request")
				}
				return cloudTold(cloudBare(hzDetail(x, q.Ref)))
			}
			return cloudFail("bad-request")
		},
		Change: func(ctx context.Context, k cloudKey, c cloudChange) map[string]any {
			if c.Svc != "" || c.Region != "" {
				return cloudFail("bad-request")
			}
			return cloudTold(hzChange(&hzX{ctx: ctx, token: k.F["token"], now: restNow()}, c.Set, c.Kind, c.Add, c.Remove))
		},
		Power: func(ctx context.Context, k cloudKey, q cloudQuery) map[string]any {
			if q.Svc != "" || q.Region != "" || !cloudPowerAction[q.Action] || !cloudRefOK(q.Ref) {
				return cloudFail("bad-request")
			}
			return cloudTold(hzPower(&hzX{ctx: ctx, token: k.F["token"], now: restNow()}, q.Ref, q.Action))
		},
	}
}

type hzX struct {
	ctx   context.Context
	token string
	now   time.Time
}

// hzR: an answer's body, or the refusal with the answer's status and
// Hetzner's code.
type hzR struct {
	data   map[string]any
	raw    []byte
	fail   map[string]any
	status int
	code   string
}

func (x *hzX) call(method, path string, body any) hzR {
	r := restDo(x.ctx, method, hzAPI+path, restBearer(x.token), body, "", false)
	if r.status == 0 {
		return hzR{fail: cloudFail("unreachable")}
	}
	m, isObj := r.j.(map[string]any)
	if r.status >= 200 && r.status < 300 {
		if !isObj {
			return hzR{fail: cloudFail("refused"), status: r.status}
		}
		return hzR{data: m, raw: r.raw}
	}
	// a write found the firewall changed during it (conflict) or busy with an
	// action (locked): read it again
	code, _ := jObj(m["error"])["code"].(string)
	e := "refused"
	switch {
	case r.status == 429 || code == "rate_limit_exceeded":
		e = "rate-limited"
	case r.status == 401 || code == "unauthorized":
		e = "bad-key"
	case code == "conflict" || code == "locked":
		e = "changed"
	case code == "forbidden" || (r.status == 403 && code != "maintenance" && code != "resource_limit_exceeded"):
		e = "no-access"
	}
	return hzR{fail: cloudFail(e), status: r.status, code: code}
}

func (x *hzX) calm(method, path string, body any) hzR {
	r := x.call(method, path, body)
	if r.fail == nil || r.fail["error"] != "rate-limited" {
		return r
	}
	cloudPause(x.ctx, restWait)
	return x.call(method, path, body)
}

// pages: a list, 50 to a page (the most Hetzner gives), at most five pages;
// more: a page was left unread.
func (x *hzX) pages(path, key string) ([]any, bool, map[string]any) {
	items := []any{}
	more := false
	for page := 1; page <= 5; page++ {
		r := x.calm("GET", path+"?page="+strconv.Itoa(page)+"&per_page=50", nil)
		if r.fail != nil {
			return nil, false, r.fail
		}
		items = append(items, jArr(r.data[key])...)
		p := jObj(jObj(r.data["meta"])["pagination"])
		more = p != nil && jFin(p["next_page"]) > float64(page)
		if !more {
			break
		}
	}
	return items, more, nil
}

type hzServer struct {
	id, name, state, zone, typ string
	cpu, mem                   float64
	ip4, ip6, priv             []string
	created                    int64
	out                        any
	allowance, gross           float64
	fw                         []string
}

// hzWhen: a time Hetzner writes, as seconds.
func hzWhen(v any) int64 {
	s, _ := v.(string)
	return cloudWhen(s)
}

// hzServers: the project's servers. A server's traffic is the current
// billing period's, which this takes to be the calendar month; its IPv6 is
// the /64 it is given. A firewall still being applied (pending) is not yet
// one it is in.
func hzServers(x *hzX) ([]*hzServer, bool, map[string]any) {
	items, more, fail := x.pages("/servers", "servers")
	if fail != nil {
		return nil, false, fail
	}
	list := []*hzServer{}
	for _, v := range items {
		s := jObj(v)
		id := jsID(s["id"])
		if s == nil || !hzIDRe.MatchString(id) {
			continue
		}
		pn, st := jObj(s["public_net"]), jObj(s["server_type"])
		// its location, which until July 2026 was also named through its
		// datacenter
		loc, ok := jObj(s["location"])["name"].(string)
		if !ok {
			loc, _ = jObj(jObj(s["datacenter"])["location"])["name"].(string)
		}
		priv := []string{}
		for _, n := range jArr(s["private_net"]) {
			no := jObj(n)
			if no == nil {
				continue
			}
			for _, a := range append([]any{no["ip"]}, jArr(no["alias_ips"])...) {
				if t, _ := a.(string); t != "" {
					priv = append(priv, cloudCut(t, 60))
				}
			}
		}
		var price map[string]any
		for _, p := range jArr(st["prices"]) {
			po := jObj(p)
			if po != nil && po["location"] == loc && jsObjAt(po["price_monthly"]) != nil {
				price = po
				break
			}
		}
		i := &hzServer{id: id, name: jText(s["name"], 80), state: strings.ToLower(jText(s["status"], 20)), zone: cloudCut(loc, 40), typ: jText(st["name"], 40),
			cpu: jFin(st["cores"]), mem: cloudR1(jFin(st["memory"])), ip4: []string{}, ip6: []string{}, priv: priv, created: hzWhen(s["created"]), fw: []string{}}
		if i.name == "" {
			i.name = id
		}
		if a, _ := jObj(pn["ipv4"])["ip"].(string); a != "" {
			i.ip4 = []string{cloudCut(a, 60)}
		}
		if a, _ := jObj(pn["ipv6"])["ip"].(string); a != "" {
			i.ip6 = []string{cloudCut(a, 60)}
		}
		if jsNumOrText(s["outgoing_traffic"]) {
			i.out = maxF(0, jsRound(jFin(s["outgoing_traffic"])))
		}
		if t := jFin(s["included_traffic"]); t > 0 {
			i.allowance = jsRound(t)
		}
		if price != nil {
			i.gross = maxF(0, jFin(jObj(price["price_monthly"])["gross"]))
		}
		for _, f := range jArr(pn["firewalls"]) {
			fo := jObj(f)
			if fo != nil && fo["status"] == "applied" && hzIDRe.MatchString(jsS(fo, "id")) {
				i.fw = append(i.fw, jsS(fo, "id"))
			}
		}
		list = append(list, i)
	}
	return list, more, nil
}

func hzSummary(x *hzX) map[string]any {
	u := x.now.UTC()
	var (
		ins     []*hzServer
		more    bool
		insFail map[string]any
		pr      hzR
		wg      sync.WaitGroup
	)
	wg.Add(2)
	go func() { defer wg.Done(); ins, more, insFail = hzServers(x) }()
	go func() { defer wg.Done(); pr = x.calm("GET", "/pricing", nil) }()
	wg.Wait()
	if insFail != nil {
		return insFail
	}
	// the prices' currency; without it, no price is given
	cur := ""
	if pr.data != nil {
		if c, _ := jObj(pr.data["pricing"])["currency"].(string); hzCurRe.MatchString(c) {
			cur = c
		}
	}
	shown := ins
	if len(shown) > 40 {
		shown = shown[:40]
	}
	list := []any{}
	for _, i := range shown {
		o := map[string]any{"id": i.id, "ref": i.id, "name": i.name, "state": i.state, "zone": i.zone, "type": i.typ, "cpu": i.cpu, "mem": i.mem,
			"ip4": i.ip4, "ip6": i.ip6, "priv": i.priv, "charge": "postpaid", "expires": 0, "created": i.created, "out": i.out}
		// what goes out is what counts against what the plan includes
		if i.allowance != 0 {
			o["allowance"] = i.allowance
			if i.out != nil {
				o["used"] = i.out
			}
		}
		if cur != "" && i.gross > 0 {
			o["price"] = map[string]any{"amount": cloudR2(i.gross), "currency": cur}
		}
		list = append(list, o)
	}
	out := map[string]any{"ok": true, "region": "", "captured_at": x.now.Unix(), "year": u.Year(), "month": int(u.Month()), "label": "", "instances": list, "count": len(ins), "more": more}
	// what the servers read cost a month by the price list, added up in
	// millionths so that a sum is not rounded the wrong way
	if cur != "" {
		sum := 0.0
		for _, i := range ins {
			sum += jsRound(i.gross * 1e6)
		}
		out["est"] = map[string]any{"amount": jsRound(sum/1e4) / 100, "currency": cur}
	}
	return out
}

// ── rules ──

// hzPorts: a rule's port as the card counts it, nil and nil for every port
// (none given, or "any"); ok false when it is none of the forms Hetzner
// writes ("80", "1024-5000").
func hzPorts(p any) (from, to any, ok bool) {
	if p == nil {
		return nil, nil, true
	}
	s := "?"
	if t, is := p.(string); is {
		s = strings.ToLower(jsTrim(t))
	} else if jsIsNum(p) {
		s = jsStringOf(p)
	}
	if s == "" || s == "any" {
		return nil, nil, true
	}
	m := hzPortsRe.FindStringSubmatch(s)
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

// hzUnit: one source of one inbound rule, as the card reads it.
type hzUnit struct {
	rule map[string]any
	k, j int
	edit bool
	sig  string
}

func cloudPortText(v any) string {
	if v == nil {
		return ""
	}
	return strconv.Itoa(v.(int))
}

// hzUnits: each inbound rule as the card reads it: one a source. Every
// rule of a Hetzner firewall allows; a source is an address block, kind
// cidr, written as the card writes it. ICMP from an IPv6 block is ICMPv6:
// Hetzner has one word for both. ESP and GRE, a port the card cannot read
// and a rule limited to destinations are shown, not changed (lim). Each
// keeps where it came from (j: its place among the rule's sources), for a
// change to take exactly that away.
func hzUnits(r map[string]any) []hzUnit {
	dir := ""
	if jsTrue(r["direction"]) {
		dir = jsStringOf(r["direction"])
	}
	if r == nil || strings.ToLower(dir) != "in" {
		return nil
	}
	raw := ""
	if jsTrue(r["protocol"]) {
		raw = strings.ToLower(jsStringOf(r["protocol"]))
	}
	base := raw
	if !hzKnown[raw] {
		t := hzNotRe.ReplaceAllString(raw, "")
		if len(t) > 8 {
			t = t[:8]
		}
		if t == "" {
			t = "?"
		}
		base = "p" + t
	}
	var from, to any
	pok := true
	if raw == "tcp" || raw == "udp" {
		from, to, pok = hzPorts(r["port"])
	}
	narrow := len(jArr(r["destination_ips"])) > 0
	note := jText(r["description"], 200)
	out := []hzUnit{}
	for j, a := range jArr(r["source_ips"]) {
		s, ok := a.(string)
		if !ok {
			continue
		}
		n := cloudCIDR46(s)
		kind, src := "cidr", n
		if n == "" {
			kind, src = "other", cloudCut(s, 60)
		}
		proto := base
		if raw == "icmp" && n != "" && strings.Contains(n, ":") {
			proto = "icmp6"
		}
		ports := "?:?"
		if pok {
			ports = cloudPortText(from) + ":" + cloudPortText(to)
		}
		rule := map[string]any{"ref": "p:" + proto + ":" + ports + "|" + src, "proto": proto, "from": from, "to": to, "src": src, "kind": kind, "note": note}
		edit := pok && !narrow && kind == "cidr" && hzEdit[proto]
		sig := ""
		if edit {
			sig = cloudSig(proto, from, to, src)
		} else {
			rule["lim"] = true
		}
		out = append(out, hzUnit{rule: rule, j: j, edit: edit, sig: sig})
	}
	return out
}

// hzShown: every source of every inbound rule, each named once: two rules
// that let in the same are one to the card.
func hzShown(rules any) []any {
	seen := map[string]bool{}
	out := []any{}
	for _, r := range jArr(rules) {
		for _, u := range hzUnits(jObj(r)) {
			ref := u.rule["ref"].(string)
			if !seen[ref] {
				seen[ref] = true
				out = append(out, u.rule)
			}
		}
	}
	return out
}

// hzFirewall: each server with the firewalls applied to it, and the
// inbound rules of each. A firewall applied to none of them is listed too,
// with no server.
func hzFirewall(x *hzX) map[string]any {
	var (
		ins         []*hzServer
		fws         []any
		more, fmore bool
		insF, fwsF  map[string]any
		wg          sync.WaitGroup
	)
	wg.Add(2)
	go func() { defer wg.Done(); ins, more, insF = hzServers(x) }()
	go func() { defer wg.Done(); fws, fmore, fwsF = x.pages("/firewalls", "firewalls") }()
	wg.Wait()
	if insF != nil {
		return insF
	}
	if fwsF != nil {
		return fwsF
	}
	sets := []any{}
	known := map[string]bool{}
	for _, v := range fws {
		f := jObj(v)
		id := jsS(f, "id")
		if f == nil || !hzIDRe.MatchString(id) {
			continue
		}
		of := []string{}
		for _, i := range ins {
			if cloudHas(i.fw, id) {
				of = append(of, i.id)
			}
		}
		name := jText(f["name"], 80)
		if name == "" {
			name = id
		}
		known[id] = true
		sets = append(sets, map[string]any{"id": id, "kind": "fw", "name": name, "of": of, "rules": hzShown(f["rules"])})
	}
	machines := []any{}
	for _, i := range ins {
		s := []string{}
		for _, id := range i.fw {
			if known[id] {
				s = append(s, id)
			}
		}
		machines = append(machines, map[string]any{"key": i.id, "name": i.name, "host": "", "state": i.state, "shape": i.typ, "ad": i.zone, "ip4": i.ip4, "ip6": i.ip6, "priv": i.priv, "sets": s})
	}
	return map[string]any{"ok": true, "region": "", "captured_at": x.now.Unix(), "machines": machines, "sets": sets, "partial": "", "count": len(ins), "more": more || fmore}
}

// hzPort: a port as the card gives it, ok false where it is not one.
func hzPort(v any) (float64, bool) {
	if s, ok := v.(string); ok {
		if !hzPortRe.MatchString(s) {
			return 0, false
		}
		f, _ := strconv.ParseFloat(s, 64)
		return f, true
	}
	return jNum(v)
}

// hzRule: a rule from the card as an inbound rule of a firewall, nil when
// it is not one this card makes: from one address block, TCP or UDP on a
// port or a range of them (every port is 1-65535), or ICMP, the source's own
// family's. Hetzner has no rule for every protocol and none for one ICMP
// type, nor any priority. The note is its description (255 characters).
func hzRule(raw json.RawMessage) map[string]any {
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
	proto, _ := x.Proto.(string)
	r := map[string]any{"direction": "in", "protocol": "", "source_ips": []any{src}}
	switch {
	case proto == "tcp" || proto == "udp":
		r["protocol"] = proto
		if x.From == nil && x.To == nil {
			r["port"] = "1-65535"
		} else {
			f, fok := hzPort(x.From)
			t, tok := hzPort(x.To)
			if !fok || !tok || f != math.Trunc(f) || t != math.Trunc(t) || f < 1 || t < f || t > 65535 {
				return nil
			}
			if f == t {
				r["port"] = jsNum(f)
			} else {
				r["port"] = jsNum(f) + "-" + jsNum(t)
			}
		}
	case (proto == "icmp" && !v6) || (proto == "icmp6" && v6):
		if x.From != nil || x.To != nil {
			return nil
		}
		r["protocol"] = "icmp"
	default:
		return nil
	}
	note, _ := x.Note.(string)
	if n := cloudCut16(note, 255); n != "" {
		r["description"] = n
	}
	return r
}

// hzRefOK: a ref the card may take away, as the card writes it.
func hzRefOK(m []string) bool {
	if m == nil || cloudCIDR46(m[4]) != m[4] || (m[2] == "") != (m[3] == "") {
		return false
	}
	if m[2] != "" {
		a, _ := strconv.Atoi(m[2])
		b, _ := strconv.Atoi(m[3])
		if !(a >= 1 && b >= a && b <= 65535) {
			return false
		}
	}
	return !(strings.HasPrefix(m[1], "icmp") && m[2] != "")
}

// hzSent: a rule as it is sent back: what was read, in the form set_rules
// takes.
func hzSent(r map[string]any) map[string]any {
	o := map[string]any{}
	for _, k := range []string{"direction", "protocol"} {
		if v, has := r[k]; has {
			o[k] = v
		}
	}
	if s, ok := r["port"].(string); ok {
		o["port"] = s
	}
	if l := jArr(r["source_ips"]); len(l) > 0 {
		o["source_ips"] = append([]any{}, l...)
	}
	if l := jArr(r["destination_ips"]); len(l) > 0 {
		o["destination_ips"] = append([]any{}, l...)
	}
	if s, ok := r["description"].(string); ok {
		o["description"] = s
	}
	return o
}

// hzChange: rules added to one firewall and others taken from it. A rule
// here has no ID: one to be taken is named by what it lets in (ref), and
// taking it takes that source from every rule that lets it in (a rule left
// with no source goes), the rest of each rule left as it was; one no longer
// there is gone. Hetzner sets a firewall's rules whole, in one request with
// no version to check: every rule not touched here is sent back as it was
// read (the outbound ones too), and a change made elsewhere between that
// read and this write is overwritten (one made during it is refused,
// conflict, and said as changed). The rules are then applied by actions of
// Hetzner's own, asked after until none is running: one that ends in an
// error is a refusal; one still running when the asking stops is taken as
// done.
func hzChange(x *hzX, set, kind string, add []json.RawMessage, remove []string) map[string]any {
	if !hzIDRe.MatchString(set) || (kind != "" && kind != "fw") || len(add)+len(remove) < 1 || len(add) > 50 || len(remove) > 50 {
		return cloudFail("bad-request")
	}
	want := make([]map[string]any, len(add))
	for i, a := range add {
		if want[i] = hzRule(a); want[i] == nil {
			return cloudFail("bad-rule")
		}
	}
	for _, r := range remove {
		if !hzRefOK(hzRemoveRe.FindStringSubmatch(r)) {
			return cloudFail("bad-request")
		}
	}
	g := x.calm("GET", "/firewalls/"+set, nil)
	// a firewall no longer there
	if g.fail != nil {
		if g.status == 404 {
			return cloudFail("changed")
		}
		return g.fail
	}
	fw := jObj(g.data["firewall"])
	rules, isList := fw["rules"].([]any)
	if fw == nil || jsS(fw, "id") != set || !isList {
		return cloudFail("refused")
	}
	type unitK struct {
		hzUnit
		k int
	}
	have := []unitK{}
	for k, r := range rules {
		for _, u := range hzUnits(jObj(r)) {
			if u.edit {
				have = append(have, unitK{u, k})
			}
		}
	}
	didAdd, didRm := make([]string, len(want)), make([]string, len(remove))
	type hit struct {
		i    int
		ref  string
		hits []unitK
	}
	here := []hit{}
	for i, ref := range remove {
		hits := []unitK{}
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
		wsig[i] = hzUnits(w)[0].sig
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
	drop := map[int]map[int]bool{}
	for _, h := range here {
		for _, u := range h.hits {
			if drop[u.k] == nil {
				drop[u.k] = map[int]bool{}
			}
			drop[u.k][u.j] = true
		}
	}
	next := []any{}
	for k, rv := range rules {
		r, ok := rv.(map[string]any)
		if !ok {
			// a rule that is no object, which hetzner.js could not send back
			return cloudFail("refused")
		}
		o := hzSent(r)
		if d := drop[k]; d != nil {
			left := []any{}
			for j, a := range jArr(r["source_ips"]) {
				if !d[j] {
					left = append(left, a)
				}
			}
			if len(left) == 0 {
				continue
			}
			o["source_ips"] = left
		}
		next = append(next, o)
	}
	for _, f := range fresh {
		next = append(next, f.w)
	}
	p := x.calm("POST", "/firewalls/"+set+"/actions/set_rules", map[string]any{"rules": next})
	if p.fail != nil {
		if p.status == 404 {
			return cloudFailed(cloudFail("changed"), didAdd, didRm)
		}
		return cloudFailed(p.fail, didAdd, didRm)
	}
	acts := []map[string]any{}
	for _, a := range jArr(p.data["actions"]) {
		if o := jObj(a); o != nil {
			acts = append(acts, o)
		}
	}
	running := func() []string {
		l := []string{}
		for _, a := range acts {
			if a["status"] == "running" && hzIDRe.MatchString(jsS(a, "id")) {
				l = append(l, jsS(a, "id"))
			}
		}
		return l
	}
	erred := func() bool {
		for _, a := range acts {
			if a["status"] == "error" {
				return true
			}
		}
		return false
	}
	for k := 0; k < len(hzSettle) && len(running()) > 0 && !erred(); k++ {
		cloudPause(x.ctx, time.Duration(hzSettle[k])*restWait/900)
		ids := running()
		if len(ids) > 50 {
			ids = ids[:50]
		}
		for n := range ids {
			ids[n] = "id=" + ids[n]
		}
		g2 := x.call("GET", "/firewalls/actions?"+strings.Join(ids, "&")+"&per_page=50", nil)
		if g2.fail != nil {
			break
		}
		got := []map[string]any{}
		for _, a := range jArr(g2.data["actions"]) {
			if o := jObj(a); o != nil {
				got = append(got, o)
			}
		}
		for n, a := range acts {
			for _, b := range got {
				if jsS(b, "id") == jsS(a, "id") {
					acts[n] = b
					break
				}
			}
		}
	}
	if erred() {
		return cloudFailed(cloudFail("refused"), didAdd, didRm)
	}
	for _, f := range fresh {
		didAdd[f.i] = "added"
	}
	for _, h := range here {
		didRm[h.i] = "removed"
	}
	return cloudTally(didAdd, didRm, nil)
}

// ── one server ──

// hzActions: what may be asked of a server in each state: started when it
// is off; stopped or rebooted through ACPI, powered off or reset at once
// while it runs; nothing while it changes, or while Hetzner holds it locked.
func hzActions(state string, locked bool) []string {
	switch {
	case locked:
		return []string{}
	case state == "running":
		return []string{"stop", "reboot", "poweroff", "reset"}
	case state == "off":
		return []string{"start"}
	}
	return []string{}
}

var hzPowerVerb = map[string]string{"start": "poweron", "stop": "shutdown", "reboot": "reboot", "poweroff": "poweroff", "reset": "reset"}

// a power action refused for what the server is in now
var hzBusy = map[string]bool{"locked": true, "conflict": true, "protected": true}

// cloudHours: readings [seconds, value] put into the 24 hours from from:
// for each hour the mean, the highest or the sum of those that fell in it,
// nil where none did.
func cloudHours(points [][2]float64, from int64, how string) []any {
	v, n := make([]any, 24), make([]float64, 24)
	for _, p := range points {
		k := math.Floor((p[0] - float64(from)) / 3600)
		if !(k >= 0 && k < 24) || math.IsNaN(p[1]) || math.IsInf(p[1], 0) {
			continue
		}
		i := int(k)
		if v[i] == nil {
			v[i] = p[1]
		} else if how == "max" {
			v[i] = math.Max(v[i].(float64), p[1])
		} else {
			v[i] = v[i].(float64) + p[1]
		}
		n[i]++
	}
	if how == "mean" {
		for i := range v {
			if v[i] != nil {
				v[i] = v[i].(float64) / n[i]
			}
		}
	}
	return v
}

// cloudPctOf: a share of the whole machine in percent, to a tenth (0 to
// 100); cloudWholeOf: bytes, whole.
func cloudPctOf(l []any) []any {
	out := make([]any, len(l))
	for i, x := range l {
		if f, ok := x.(float64); ok {
			out[i] = cloudR1(math.Min(100, math.Max(0, f)))
		}
	}
	return out
}

func cloudWholeOf(l []any) []any {
	out := make([]any, len(l))
	for i, x := range l {
		if f, ok := x.(float64); ok {
			out[i] = math.Max(0, jsRound(f))
		}
	}
	return out
}

// hzReadings: one time series of Hetzner's metrics as [seconds, value] (its
// values come as text); ok false when the answer has none of that name.
func hzReadings(ts map[string]any, name string) ([][2]float64, bool) {
	o := jObj(ts[name])
	l, isList := o["values"].([]any)
	if o == nil || !isList {
		return nil, false
	}
	out := [][2]float64{}
	for _, p := range l {
		pl, ok := p.([]any)
		if !ok || len(pl) < 2 || !jsNumOrText(pl[0]) || !jsNumOrText(pl[1]) {
			continue
		}
		out = append(out, [2]float64{jFin(pl[0]), jFin(pl[1])})
	}
	return out, true
}

// hzSeries: the last 24 hours from Hetzner's metrics: CPU over the whole
// machine (Hetzner counts each vCPU as 100), the hour's mean and its
// highest reading; the public interface's bytes in and out and the first
// disk's bytes read and written. A series Hetzner did not send is left out,
// and so is CPU when the server's cores are not known.
func hzSeries(m map[string]any, cores float64, from int64) map[string]any {
	ts := jObj(m["time_series"])
	step := jFin(m["step"])
	if !(step > 0) {
		step = 300
	}
	s := map[string]any{"from": from, "step": 3600}
	if cpu, ok := hzReadings(ts, "cpu"); ok && cores > 0 {
		share := make([][2]float64, len(cpu))
		for i, p := range cpu {
			share[i] = [2]float64{p[0], p[1] / cores}
		}
		s["cpu"] = cloudPctOf(cloudHours(share, from, "mean"))
		s["cpu_max"] = cloudPctOf(cloudHours(share, from, "max"))
	}
	for _, kn := range [][2]string{{"net_in", "network.0.bandwidth.in"}, {"net_out", "network.0.bandwidth.out"}, {"disk_r", "disk.0.bandwidth.read"}, {"disk_w", "disk.0.bandwidth.write"}} {
		if p, ok := hzReadings(ts, kn[1]); ok {
			b := make([][2]float64, len(p))
			for i, q := range p {
				b[i] = [2]float64{q[0], q[1] * step}
			}
			s[kn[0]] = cloudWholeOf(cloudHours(b, from, "sum"))
		}
	}
	return s
}

// hzOS: the system a server runs, as Hetzner names its image.
func hzOS(img map[string]any) string {
	t := img["type"]
	fl, fok := img["os_flavor"].(string)
	ver, vok := img["os_version"].(string)
	if (t == "snapshot" || t == "backup") && fok && fl != "unknown" && vok && jsTrim(ver) != "" {
		return cloudCut(fl+" "+ver, 80)
	}
	if d := jText(img["description"], 80); d != "" {
		return d
	}
	return jText(img["name"], 80)
}

func cloudISOs(sec int64) string { return time.Unix(sec, 0).UTC().Format("2006-01-02T15:04:05Z") }

// hzDetail: one server, opened on its card (ref: its ID).
func hzDetail(x *hzX, ref string) map[string]any {
	if !hzIDRe.MatchString(ref) {
		return cloudFail("bad-request")
	}
	at := "/servers/" + ref
	from := cloudHourFrom(x.now)
	var m hzR
	mdone := make(chan struct{})
	go func() {
		defer close(mdone)
		m = x.calm("GET", at+"/metrics?type=cpu&type=disk&type=network&start="+jsEncOf(cloudISOs(from))+"&end="+jsEncOf(cloudISOs(x.now.Unix()))+"&step=300", nil)
	}()
	g := x.calm("GET", at, nil)
	var s map[string]any
	if g.data != nil {
		s = jObj(g.data["server"])
	}
	if g.fail != nil || s == nil || jsS(s, "id") != ref {
		<-mdone
		switch {
		case g.fail == nil:
			return cloudFail("refused")
		case g.status == 404:
			return cloudFail("gone")
		}
		return g.fail
	}
	st := jObj(s["server_type"])
	state := strings.ToLower(jText(s["status"], 20))
	info := map[string]any{}
	vids, nids := []string{}, []string{}
	for _, v := range jArr(s["volumes"]) {
		if id := jsStringOf(v); hzIDRe.MatchString(id) && len(vids) < 4 {
			cloudKeep(&vids, id)
		}
	}
	for _, n := range jArr(s["private_net"]) {
		if no := jObj(n); no != nil {
			if id := jsS(no, "network"); hzIDRe.MatchString(id) && len(nids) < 3 {
				cloudKeep(&nids, id)
			}
		}
	}
	vols, nets := make([]hzR, len(vids)), make([]hzR, len(nids))
	var wg sync.WaitGroup
	for i, id := range vids {
		wg.Add(1)
		go func(i int, id string) { defer wg.Done(); vols[i] = x.call("GET", "/volumes/"+id, nil) }(i, id)
	}
	for i, id := range nids {
		wg.Add(1)
		go func(i int, id string) { defer wg.Done(); nets[i] = x.call("GET", "/networks/"+id, nil) }(i, id)
	}
	wg.Wait()
	<-mdone
	if img := jObj(s["image"]); img != nil {
		if os := hzOS(img); os != "" {
			info["os"] = os
		}
	}
	if a, _ := st["architecture"].(string); a != "" {
		info["arch"] = cloudCut(a, 20)
	}
	named := []string{}
	for _, r := range nets {
		if r.data != nil {
			if n := jObj(r.data["network"]); n != nil {
				if t := jText(n["name"], 64); t != "" {
					named = append(named, t)
				}
			}
		}
	}
	if len(named) > 0 {
		info["net"] = strings.Join(named, ", ")
	}
	// the primary disk, which Hetzner names no further, is the one it boots
	// from: local or on the network
	disks := []any{}
	if jsNumOrText(s["primary_disk_size"]) {
		disks = append(disks, map[string]any{"name": "primary", "gb": jFin(s["primary_disk_size"]), "kind": jText(st["storage_type"], 20), "boot": true})
	}
	for _, r := range vols {
		if r.data == nil {
			continue
		}
		if jsObjAt(r.data["volume"]) != nil {
			v := jObj(r.data["volume"])
			disks = append(disks, map[string]any{"name": jText(v["name"], 64), "gb": jFin(v["size"]), "kind": "volume", "boot": false})
		}
	}
	info["disks"] = disks
	tags := []string{}
	if lab := jObj(s["labels"]); lab != nil {
		keys := jsKeysOf(g.raw, "server", "labels")
		if len(keys) > 50 {
			keys = keys[:50]
		}
		for _, k := range keys {
			t := k
			if v, ok := lab[k].(string); ok && v != "" {
				t = k + "=" + v
			}
			if t = cloudCut(t, 200); t != "" {
				tags = append(tags, t)
			}
		}
	}
	info["tags"] = tags
	if v, has := s["backup_window"]; has {
		w, ok := v.(string)
		info["backups"] = ok && w != ""
	}
	if d, ok := jObj(s["protection"])["delete"].(bool); ok {
		info["protect"] = d
	}
	name := jText(s["name"], 80)
	if name == "" {
		name = ref
	}
	out := map[string]any{"ok": true, "captured_at": x.now.Unix(), "ref": ref, "name": name, "state": state, "actions": hzActions(state, s["locked"] == true), "info": info, "series": map[string]any{}}
	var md any
	if m.data != nil {
		md = jsObjAt(m.data["metrics"])
	}
	if md != nil {
		out["series"] = hzSeries(jObj(md), jFin(st["cores"]), from)
	} else if m.fail != nil {
		out["series_error"] = m.fail["error"]
	} else {
		out["series_error"] = "refused"
	}
	return out
}

// hzPower: an action asked of one server (ref: its ID), each an action
// Hetzner carries out on its own: one taken is done as far as this goes
// (Hetzner answers with the action, which names no state of the server's).
// Its state is read first, and an action that state does not allow is
// refused unasked (conflict); so is one Hetzner refuses for what the server
// is in. An action that ended in an error at once is refused.
func hzPower(x *hzX, ref, action string) map[string]any {
	verb := hzPowerVerb[action]
	if !hzIDRe.MatchString(ref) || verb == "" {
		return cloudFail("bad-request")
	}
	at := "/servers/" + ref
	g := x.calm("GET", at, nil)
	if g.fail != nil {
		if g.status == 404 {
			return cloudFail("gone")
		}
		return g.fail
	}
	s := jObj(g.data["server"])
	if s == nil || jsS(s, "id") != ref {
		return cloudFail("refused")
	}
	if !cloudHas(hzActions(strings.ToLower(jText(s["status"], 20)), s["locked"] == true), action) {
		return cloudFail("conflict")
	}
	p := x.calm("POST", at+"/actions/"+verb, nil)
	if p.fail != nil && !(p.status >= 200 && p.status < 300) {
		switch {
		case p.status == 404:
			return cloudFail("gone")
		case hzBusy[p.code]:
			return cloudFail("conflict")
		}
		return p.fail
	}
	if p.data != nil {
		if a := jObj(p.data["action"]); a != nil && a["status"] == "error" {
			return cloudFail("refused")
		}
	}
	return map[string]any{"ok": true, "state": ""}
}
