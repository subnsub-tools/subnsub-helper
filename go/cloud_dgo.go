package main

/* ── DigitalOcean, read and changed with a personal access token ──

   A port of the site's functions/_lib/digitalocean.js (2026-11-30 to
   2026-12-14), answering in its shapes. Two cards use it: DigitalOcean (the
   team's Droplets, what each sent out this month, the team's transfer pool,
   what the month has cost so far) and Firewalls (each Droplet's cloud
   firewalls and their inbound rules, a rule added or taken away).

   The token goes to api.digitalocean.com alone, never across a redirect.
   DigitalOcean's own error text is not passed on, only which kind of refusal
   it was. A token is the team's, of no one region: the answers name none.

   API reference: https://docs.digitalocean.com/reference/api/digitalocean/.
   What is read:
     Droplets   GET /v2/droplets: size, state, addresses, the size's monthly
                price and transfer.
     traffic    GET /v2/monitoring/metrics/droplet/bandwidth: the public
                interface's outbound rate, in Mbps, over the month so far.
     pool       nothing: the API gives no figure for the team's transfer
                pool, so it is worked out here from the Droplets listed
                (dgoPool), and given only when what every one of them sent
                out was read.
     bill       GET /v2/customers/my/balance: month_to_date_usage, in US
                dollars. Its account_balance is not money there to spend, so
                no balance is given.
     label      GET /v2/account: the team's name.
     rules      GET /v2/firewalls, and the one firewall again before a
                change.
     Droplet    GET /v2/droplets/<id>: one Droplet opened on its card, and
                its state before it is powered.
     readings   GET /v2/monitoring/metrics/droplet/cpu, bandwidth (the public
                interface, each way), memory_available and memory_total:
                that Droplet's last 24 hours.
   What is changed: inbound rules added to one firewall with POST
   /v2/firewalls/<id>/rules and taken from it with DELETE
   /v2/firewalls/<id>/rules; a Droplet powered with POST
   /v2/droplets/<id>/actions. A token without a scope one part needs is
   refused that part alone (403). */

import (
	"context"
	"encoding/json"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dgoAPI      = "https://api.digitalocean.com"
	dgoAccrual  = 2419200.0
	cloudHourMS = 3600000
	cloudDayMS  = 86400000
)

var (
	dgoTokenRe = regexp.MustCompile(`^dop_v1_[a-f0-9]{64}$`)
	dgoIDRe    = regexp.MustCompile(`^[1-9]\d{0,15}$`)
	dgoPortsRe = regexp.MustCompile(`^(\d{1,5})(?:-(\d{1,5}))?$`)
	dgoV5Re    = regexp.MustCompile(`^[gs]5-`)
	// a rule the card may take away: by address, allowing or denying
	dgoRemoveRe = regexp.MustCompile(`^p:(tcp|udp|icmp|icmp6):(\d{0,5}):(\d{0,5})\|(!?)([0-9a-f.:]{2,39}/\d{1,3})$`)
	// the card's power actions as DigitalOcean's Droplet actions
	dgoPowerType = map[string]string{"start": "power_on", "stop": "shutdown", "reboot": "reboot", "poweroff": "power_off", "reset": "power_cycle"}
)

func init() {
	cloudProviders["dgo"] = &cloudProvider{
		Name:   "DigitalOcean",
		Max:    4,
		Check:  func(f map[string]string) (map[string]string, string, string) { return cloudTokCheck(f, dgoTokenRe) },
		Public: []string{"tail"},
		Read: func(ctx context.Context, k cloudKey, q cloudQuery) any {
			if q.Svc != "" || q.Region != "" {
				return cloudFail("bad-request")
			}
			x := &dgoX{ctx: ctx, token: k.F["token"], now: restNow()}
			switch q.Op {
			case "summary":
				return cloudTold(dgoSummary(x))
			case "firewall":
				return cloudTold(dgoFirewall(x))
			case "detail":
				if !cloudRefOK(q.Ref) {
					return cloudFail("bad-request")
				}
				return cloudTold(cloudBare(dgoDetail(x, q.Ref)))
			}
			return cloudFail("bad-request")
		},
		Change: func(ctx context.Context, k cloudKey, c cloudChange) map[string]any {
			if c.Svc != "" || c.Region != "" {
				return cloudFail("bad-request")
			}
			return cloudTold(dgoChange(&dgoX{ctx: ctx, token: k.F["token"], now: restNow()}, c.Set, c.Kind, c.Add, c.Remove))
		},
		Power: func(ctx context.Context, k cloudKey, q cloudQuery) map[string]any {
			if q.Svc != "" || q.Region != "" || !cloudPowerAction[q.Action] || !cloudRefOK(q.Ref) {
				return cloudFail("bad-request")
			}
			return cloudTold(dgoPower(&dgoX{ctx: ctx, token: k.F["token"], now: restNow()}, q.Ref, q.Action))
		},
	}
}

type dgoX struct {
	ctx   context.Context
	token string
	now   time.Time
}

// ms: now in milliseconds, as Date.now().
func (x *dgoX) ms() int64 { return x.now.UnixMilli() }

// dgoR: an answer's body (an object, or an empty one), or the refusal with
// the answer's status.
type dgoR struct {
	data   map[string]any
	fail   map[string]any
	status int
}

func (x *dgoX) call(method, path string, body any) dgoR {
	r := restDo(x.ctx, method, dgoAPI+path, restBearer(x.token), body, "", true)
	if r.status == 0 {
		return dgoR{fail: cloudFail("unreachable")}
	}
	if r.status >= 200 && r.status < 300 {
		if method == "GET" && !jsObjLike(r.j) {
			return dgoR{fail: cloudFail("refused"), status: r.status}
		}
		m := jObj(r.j)
		if m == nil {
			m = map[string]any{}
		}
		return dgoR{data: m}
	}
	// by the status, and the short id DigitalOcean gives it
	id, _ := jObj(r.j)["id"].(string)
	e := "refused"
	switch {
	case r.status == 429 || id == "too_many_requests":
		e = "rate-limited"
	case r.status == 401 || id == "unauthorized":
		e = "bad-key"
	case r.status == 403 || id == "forbidden":
		e = "no-access"
	}
	return dgoR{fail: cloudFail(e), status: r.status}
}

// calm: a call over the rate limit (250 a minute, 5,000 an hour) is tried
// once more, a little later.
func (x *dgoX) calm(method, path string, body any) dgoR {
	r := x.call(method, path, body)
	if r.fail == nil || r.fail["error"] != "rate-limited" {
		return r
	}
	cloudPause(x.ctx, restWait)
	return x.call(method, path, body)
}

// dgoAddr: a Droplet's public addresses (pub) or private ones, of its
// networks.v4 or v6, as the card writes them.
func dgoAddr(nets any, pub bool) []string {
	out := []string{}
	for _, n := range jArr(nets) {
		o := jObj(n)
		if o == nil || (o["type"] == "private") == pub {
			continue
		}
		if a := cloudIP(jStr(o["ip_address"])); a != "" {
			out = append(out, a)
		}
	}
	return out
}

type dgoDroplet struct {
	id, name, state, zone, typ string
	cpu, mem                   float64
	ip4, ip6, priv             []string
	created                    int64
	price                      float64
	transfer                   float64
	tags                       []string
}

// dgoDroplets: the team's Droplets, at most three pages of 200. A size's
// transfer is given in terabytes, 1 as 1,000 GiB. It is not given as a
// Droplet's own: the team's Droplets pool it (dgoPool).
func dgoDroplets(x *dgoX) ([]*dgoDroplet, bool, map[string]any) {
	list := []*dgoDroplet{}
	more := false
	for page := 1; page <= 3; page++ {
		r := x.calm("GET", "/v2/droplets?per_page=200&page="+strconv.Itoa(page), nil)
		if r.fail != nil {
			return nil, false, r.fail
		}
		for _, v := range jArr(r.data["droplets"]) {
			d := jObj(v)
			id := jsID(d["id"])
			if !dgoIDRe.MatchString(id) {
				continue
			}
			nets := jObj(d["networks"])
			size := jObj(d["size"])
			name := jText(d["name"], 80)
			if name == "" {
				name = id
			}
			slug := d["size_slug"]
			if !jsTrue(slug) {
				slug = size["slug"]
			}
			i := &dgoDroplet{id: id, name: name, state: strings.ToLower(jText(d["status"], 20)), zone: jText(jObj(d["region"])["slug"], 40), typ: jText(slug, 40),
				cpu: jFin(d["vcpus"]), mem: cloudR1(jFin(d["memory"]) / 1024), ip4: dgoAddr(nets["v4"], true), ip6: dgoAddr(nets["v6"], true),
				priv: append(dgoAddr(nets["v4"], false), dgoAddr(nets["v6"], false)...), created: vulWhen(d["created_at"]), tags: []string{}}
			if p := jFin(size["price_monthly"]); p > 0 {
				i.price = p
			}
			if t := jFin(size["transfer"]); t > 0 {
				i.transfer = jsRound(t * 1000 * vulGiB)
			}
			for _, t := range jArr(d["tags"]) {
				if s, ok := t.(string); ok {
					i.tags = append(i.tags, s)
				}
			}
			list = append(list, i)
		}
		// more: a page was left unread
		more = jsTrue(jObj(jObj(r.data["links"])["pages"])["next"])
		if !more {
			break
		}
	}
	return list, more, nil
}

// cloudFloat: readings by their time, in the order each time was first
// given (a Map, as the library's sums were made in).
type cloudFloat struct {
	keys []float64
	at   map[float64]float64
}

func newCloudFloat() *cloudFloat { return &cloudFloat{at: map[float64]float64{}} }

func (m *cloudFloat) set(t, v float64) {
	if _, has := m.at[t]; !has {
		m.keys = append(m.keys, t)
	}
	m.at[t] = v
}

func (m *cloudFloat) has(t float64) bool { _, ok := m.at[t]; return ok }

// dgoSpread: bytes sent in each of n spans of time from start (days, UTC,
// for the month; hours for one Droplet's last day), from rate samples [ms,
// Mbps]: a sample stands for the time since the one before it, no longer
// than the samples' spacing (the shortest gap between two; five minutes when
// there is but one), so a stretch with no samples is no reading rather than
// traffic; that time is split where one span ends. A span with no reading is
// null, not 0.
func dgoSpread(points [][2]float64, start float64, n int, span, now float64) []any {
	d := make([]any, n)
	at := newCloudFloat()
	for _, p := range points {
		if p[0] >= start && p[0] <= now {
			at.set(p[0], at.at[p[0]]+p[1])
		}
	}
	times := append([]float64{}, at.keys...)
	sort.Float64s(times)
	step := 0.0
	for k := 1; k < len(times); k++ {
		if g := times[k] - times[k-1]; g > 0 && (step == 0 || g < step) {
			step = g
		}
	}
	if step == 0 {
		step = 300000
	}
	for k, t := range times {
		own := math.Floor((t - start) / span)
		if own < 0 || own >= float64(n) {
			continue
		}
		if d[int(own)] == nil {
			d[int(own)] = 0.0
		}
		rate := math.Max(0, at.at[t])
		back := step
		if k > 0 {
			back = t - times[k-1]
		}
		a := math.Max(start, t-math.Min(step, back))
		for a < t {
			i := int(math.Floor((a - start) / span))
			b := math.Min(t, start+float64(i+1)*span)
			// 1 Mbps is 125,000 bytes a second
			prev, _ := d[i].(float64)
			d[i] = prev + rate*125*(b-a)
			a = b
		}
	}
	for i, v := range d {
		if f, ok := v.(float64); ok {
			d[i] = jsRound(f)
		}
	}
	return d
}

// dgoSamples: the samples of a metrics answer's series, all together: [ms,
// value].
func dgoSamples(result []any) [][2]float64 {
	pts := [][2]float64{}
	for _, s := range result {
		for _, v := range jArr(jObj(s)["values"]) {
			if l, ok := v.([]any); ok && len(l) >= 2 {
				pts = append(pts, [2]float64{jFin(l[0]) * 1000, jFin(l[1])})
			}
		}
	}
	return pts
}

// dgoData: a metrics answer's data, where it succeeded.
func dgoData(r dgoR) map[string]any {
	if r.data == nil || r.data["status"] != "success" || jsObjAt(r.data["data"]) == nil {
		return nil
	}
	if m := jObj(r.data["data"]); m != nil {
		return m
	}
	return map[string]any{}
}

// dgoTraffic: what each Droplet sent out this month, a day at a time
// (bytes): the outbound rate of its public interface, from the first of the
// month (UTC) to now, for at most ten Droplets with a public address. An
// estimate from the samples: the bill is the authority.
func dgoTraffic(x *dgoX, list []*dgoDroplet) (map[string][]any, map[string]any) {
	startMS, days := cloudMonth(x.now)
	now := x.ms()
	pub := []*dgoDroplet{}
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
		r := x.calm("GET", "/v2/monitoring/metrics/droplet/bandwidth?host_id="+i.id+"&interface=public&direction=outbound&start="+strconv.FormatInt(cloudFloorDiv(startMS, 1000), 10)+"&end="+strconv.FormatInt(cloudFloorDiv(now, 1000), 10), nil)
		data := dgoData(r)
		mu.Lock()
		defer mu.Unlock()
		if data == nil {
			if fail == nil {
				fail = r.fail
				if fail == nil {
					fail = cloudFail("refused")
				}
			}
			return
		}
		out[i.id] = dgoSpread(dgoSamples(jArr(data["result"])), float64(startMS), days, cloudDayMS, float64(now))
	})
	if len(out) > 0 || fail == nil {
		return out, nil
	}
	return nil, fail
}

// dgoPool: the team's transfer pool this month, worked out from the
// Droplets listed, as the API gives no figure for it. A Droplet adds
// 1/2,419,200 of its size's transfer for each second it exists, up to
// 2,419,200 seconds (28 days) in a month; a v5 Droplet (sizes g5- and s5-)
// has no such cap. Each is counted from the start of the month, or from
// when it was made, to the month's end. What counts against the pool is
// what Droplets sent so far over a public interface.
func dgoPool(list []*dgoDroplet, days map[string][]any, now time.Time) map[string]any {
	startMS, _ := cloudMonth(now)
	u := now.UTC()
	end := float64(time.Date(u.Year(), u.Month()+1, 1, 0, 0, 0, 0, time.UTC).UnixMilli())
	start := float64(startMS)
	allowance, used := 0.0, 0.0
	for _, i := range list {
		s := math.Max(0, end-math.Max(start, float64(i.created)*1000)) / 1000
		if !dgoV5Re.MatchString(i.typ) {
			s = math.Min(s, dgoAccrual)
		}
		allowance += i.transfer * s / dgoAccrual
		for _, v := range days[i.id] {
			if f, ok := v.(float64); ok {
				used += f
			}
		}
	}
	return map[string]any{"used": jsRound(used), "allowance": jsRound(allowance)}
}

func dgoSummary(x *dgoX) map[string]any {
	// DigitalOcean bills by the calendar month
	u := x.now.UTC()
	var (
		ins       []*dgoDroplet
		more      bool
		insFail   map[string]any
		bal, acct dgoR
		wg        sync.WaitGroup
	)
	wg.Add(3)
	go func() { defer wg.Done(); ins, more, insFail = dgoDroplets(x) }()
	go func() { defer wg.Done(); bal = x.calm("GET", "/v2/customers/my/balance", nil) }()
	go func() { defer wg.Done(); acct = x.calm("GET", "/v2/account", nil) }()
	wg.Wait()
	if insFail != nil {
		return insFail
	}
	shown := ins
	if len(shown) > 40 {
		shown = shown[:40]
	}
	days, trFail := dgoTraffic(x, shown)
	list := []any{}
	for _, i := range shown {
		// ref: what names it to detail and power, its ID
		o := map[string]any{"id": i.id, "ref": i.id, "name": i.name, "state": i.state, "zone": i.zone, "type": i.typ, "cpu": i.cpu, "mem": i.mem,
			"ip4": i.ip4, "ip6": i.ip6, "priv": i.priv, "charge": "postpaid", "expires": 0, "created": i.created, "out": nil}
		if d, ok := days[i.id]; ok {
			o["daily"] = d
			o["out"] = cloudSumDays(d)
		}
		if i.price > 0 {
			o["price"] = map[string]any{"amount": i.price, "currency": "USD"}
		}
		list = append(list, o)
	}
	// the team's name, never an address: a team may be named after its
	// owner's e-mail
	name := ""
	if acct.data != nil {
		if t, ok := jObj(jObj(acct.data["account"])["team"])["name"].(string); ok {
			name = cloudCut(t, 80)
		}
	}
	out := map[string]any{"ok": true, "region": "", "captured_at": x.now.Unix(), "year": u.Year(), "month": int(u.Month()), "label": cloudNoMail(name),
		"instances": list, "count": len(ins), "more": more}
	if trFail != nil {
		out["traffic_error"] = trFail["error"]
	}
	var usage any
	if bal.data != nil {
		usage = bal.data["month_to_date_usage"]
	}
	if s, isStr := usage.(string); (isStr && jsNumOrText(s)) || jsIsNum(usage) {
		out["bill"] = map[string]any{"amount": cloudR2(jFin(usage)), "currency": "USD", "top": []any{}}
	} else if bal.fail != nil {
		out["bill_error"] = bal.fail["error"]
	} else {
		out["bill_error"] = "refused"
	}
	// the pool only when what every Droplet sent out is known: every page of
	// Droplets read, and the traffic of each with a public address read (one
	// with none sends nothing that counts); else none, and no error
	known := !more
	for _, i := range ins {
		if _, ok := days[i.id]; (len(i.ip4) > 0 || len(i.ip6) > 0) && !ok {
			known = false
		}
	}
	if known {
		if p := dgoPool(ins, days, x.now); p["allowance"].(float64) > 0 {
			out["pool"] = p
		}
	}
	return out
}

// ── rules ──

// dgoPorts: a rule's ports as the card counts them, nil and nil for every
// port ("0"; "all" is taken too); ok false when they are none of the forms
// DigitalOcean writes (a port, a range "8000-9000", "0").
func dgoPorts(p any) (from, to any, ok bool) {
	s := ""
	if t, is := p.(string); is {
		s = strings.ToLower(jsTrim(t))
	} else if jsIsNum(p) {
		s = jsStringOf(p)
	}
	if s == "0" || s == "all" || s == "" {
		return nil, nil, true
	}
	m := dgoPortsRe.FindStringSubmatch(s)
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

func dgoRef(proto string, from, to any, src string) string {
	return "p:" + proto + ":" + cloudPortText(from) + ":" + cloudPortText(to) + "|" + src
}

// dgoEntry: one source of one inbound rule as the card reads it, with what
// was read (raw, addr) for a removal to send back as it was.
type dgoEntry struct {
	rule map[string]any
	raw  map[string]any
	addr string
	sig  string
}

// dgoExpand: each inbound rule as the card reads it: one a source. A source
// given by address is kind cidr, written as the card writes it; one given as
// Droplets, a tag, a load balancer or a Kubernetes cluster is shown and not
// changed here (lim). ICMP from an IPv6 address is ICMPv6: DigitalOcean has
// one word for both. A rule that denies is said to (deny), and named apart
// (! before its source), so taking one away never takes the other.
func dgoExpand(r map[string]any, names map[string]string) []dgoEntry {
	raw := ""
	if jsTrue(r["protocol"]) {
		raw = strings.ToLower(jsStringOf(r["protocol"]))
	}
	known := raw == "tcp" || raw == "udp" || raw == "icmp"
	base := raw
	if !known {
		base = cloudProtoWord(raw)
	}
	var from, to any
	pok := true
	switch {
	case raw == "icmp":
	case known:
		from, to, pok = dgoPorts(r["ports"])
	default:
		pok = false
	}
	act := "allow"
	if jsTrue(r["action"]) {
		act = jsStringOf(r["action"])
	}
	deny := strings.ToLower(act) == "deny"
	not := ""
	if deny {
		not = "!"
	}
	s := jObj(r["sources"])
	out := []dgoEntry{}
	one := func(src, kind, key, addr string) {
		proto := base
		if raw == "icmp" && kind == "cidr" && strings.Contains(src, ":") {
			proto = "icmp6"
		}
		ref := "p:" + proto + ":?:?|" + not + key
		if pok {
			ref = dgoRef(proto, from, to, not+key)
		}
		rule := map[string]any{"ref": ref, "proto": proto, "from": from, "to": to, "src": src, "kind": kind, "note": ""}
		if deny {
			rule["deny"] = true
		}
		if kind != "cidr" || !pok || !known {
			rule["lim"] = true
		}
		sig := ""
		if !deny && kind == "cidr" && pok && known {
			sig = cloudSig(proto, from, to, src)
		}
		out = append(out, dgoEntry{rule: rule, raw: r, addr: addr, sig: sig})
	}
	for _, a := range jArr(s["addresses"]) {
		t, ok := a.(string)
		if !ok {
			continue
		}
		if n := cloudCIDR(t); n != "" {
			one(n, "cidr", n, t)
		} else {
			one(cloudCut(t, 60), "other", "addr:"+cloudCut(t, 60), "")
		}
	}
	for _, id := range jArr(s["droplet_ids"]) {
		if k := jsStringOf(id); dgoIDRe.MatchString(k) {
			n := names[k]
			if n == "" {
				n = k
			}
			one(n, "group", "droplet:"+k, "")
		}
	}
	for _, l := range [][3]string{{"tags", "tag", "tag:"}, {"load_balancer_uids", "group", "lb:"}, {"kubernetes_ids", "group", "k8s:"}} {
		for _, v := range jArr(s[l[0]]) {
			if t, ok := v.(string); ok && t != "" {
				one(cloudCut(t, 60), l[1], l[2]+cloudCut(t, 60), "")
			}
		}
	}
	return out
}

// dgoEntries: every source of every inbound rule (all), and each named once
// (rules): two rules that let in the same are one to the card.
func dgoEntries(fw map[string]any, names map[string]string) ([]dgoEntry, []any) {
	all := []dgoEntry{}
	for _, r := range jArr(fw["inbound_rules"]) {
		all = append(all, dgoExpand(jObj(r), names)...)
	}
	seen := map[string]bool{}
	rules := []any{}
	for _, e := range all {
		ref := e.rule["ref"].(string)
		if !seen[ref] {
			seen[ref] = true
			rules = append(rules, e.rule)
		}
	}
	return all, rules
}

func dgoFirewalls(x *dgoX) ([]map[string]any, bool, map[string]any) {
	list := []map[string]any{}
	more := false
	for page := 1; page <= 3; page++ {
		r := x.calm("GET", "/v2/firewalls?per_page=200&page="+strconv.Itoa(page), nil)
		if r.fail != nil {
			return nil, false, r.fail
		}
		for _, v := range jArr(r.data["firewalls"]) {
			f := jObj(v)
			if id, _ := f["id"].(string); f != nil && cloudUUIDRe.MatchString(id) {
				list = append(list, f)
			}
		}
		more = jsTrue(jObj(jObj(r.data["links"])["pages"])["next"])
		if !more {
			break
		}
	}
	return list, more, nil
}

// dgoFirewall: each Droplet with the cloud firewalls it is in, by its ID or
// by a tag it carries, and the inbound rules of each. The firewalls are read
// in one list: one that may not be read is the whole reading refused.
func dgoFirewall(x *dgoX) map[string]any {
	var (
		ins         []*dgoDroplet
		fws         []map[string]any
		more, fmore bool
		insF, fwsF  map[string]any
		wg          sync.WaitGroup
	)
	wg.Add(2)
	go func() { defer wg.Done(); ins, more, insF = dgoDroplets(x) }()
	go func() { defer wg.Done(); fws, fmore, fwsF = dgoFirewalls(x) }()
	wg.Wait()
	if insF != nil {
		return insF
	}
	if fwsF != nil {
		return fwsF
	}
	names := map[string]string{}
	for _, i := range ins {
		names[i.id] = i.name
	}
	type set struct {
		id string
		of []string
	}
	sets := []any{}
	all := []set{}
	for _, f := range fws {
		ids, tags := map[string]bool{}, map[string]bool{}
		for _, v := range jArr(f["droplet_ids"]) {
			ids[jsStringOf(v)] = true
		}
		for _, v := range jArr(f["tags"]) {
			if t, ok := v.(string); ok {
				tags[t] = true
			}
		}
		of := []string{}
		for _, i := range ins {
			in := ids[i.id]
			for _, t := range i.tags {
				if tags[t] {
					in = true
				}
			}
			if in {
				of = append(of, i.id)
			}
		}
		_, rules := dgoEntries(f, names)
		id := f["id"].(string)
		all = append(all, set{id, of})
		sets = append(sets, map[string]any{"id": id, "kind": "fw", "name": jText(f["name"], 80), "of": of, "rules": rules})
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
	return map[string]any{"ok": true, "region": "", "captured_at": x.now.Unix(), "machines": machines, "sets": sets, "partial": "", "count": len(ins), "more": more || fmore}
}

// dgoRule: a rule from the card as an inbound rule of a firewall, nil when
// it is not one this card makes. DigitalOcean names tcp, udp and icmp alone,
// so "everything" is not one; ICMP is the source's own family's; an ICMP rule
// has no ports; every port is "0". A rule here has no note and no priority.
func dgoRule(raw json.RawMessage) map[string]any {
	x, ok := cloudRuleOf(raw)
	if !ok {
		return nil
	}
	p, _ := x.Proto.(string)
	protocol := map[string]string{"tcp": "tcp", "udp": "udp", "icmp": "icmp", "icmp6": "icmp"}[p]
	s, _ := x.Src.(string)
	src := cloudCIDR(s)
	six := strings.Contains(src, ":")
	if protocol == "" || src == "" || (p == "icmp" && six) || (p == "icmp6" && !six) {
		return nil
	}
	// ICMP of one type is not one DigitalOcean writes
	if protocol == "icmp" && x.Icmp != nil && !cloudEveryIcmp(x.Icmp) {
		return nil
	}
	r := map[string]any{"protocol": protocol, "action": "allow", "sources": map[string]any{"addresses": []any{src}}}
	if protocol != "icmp" {
		if x.From == nil && x.To == nil {
			r["ports"] = "0"
		} else {
			f, fok := jsPlus(x.From)
			t, tok := jsPlus(x.To)
			if !fok || !tok || !(f >= 1 && t >= f && t <= 65535) || f != math.Trunc(f) || t != math.Trunc(t) {
				return nil
			}
			if f == t {
				r["ports"] = jsNum(f)
			} else {
				r["ports"] = jsNum(f) + "-" + jsNum(t)
			}
		}
	}
	return r
}

// dgoRemoveOK: a ref the card may take away: the source as the card writes
// it, the ports a port or a range of them, or none at all.
func dgoRemoveOK(m []string) bool {
	if m == nil || cloudCIDR(m[5]) != m[5] || (m[2] == "") != (m[3] == "") {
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

// dgoChange: rules added to one firewall and others taken from it. A rule
// here has no ID: one to be taken is named by what it lets in, and what is
// sent to take it is that source of that rule as it was read just before.
// One no longer there is gone; one changed since, in any way, is another
// rule, and the one named is gone. What is added goes first, in one request,
// then what is taken, in another: a source moved to a new address keeps its
// way in until the old one goes.
func dgoChange(x *dgoX, set, kind string, add []json.RawMessage, remove []string) map[string]any {
	if !cloudUUIDRe.MatchString(set) || (kind != "" && kind != "fw") || len(add)+len(remove) < 1 || len(add) > 50 || len(remove) > 50 {
		return cloudFail("bad-request")
	}
	want := make([]map[string]any, len(add))
	for i, a := range add {
		if want[i] = dgoRule(a); want[i] == nil {
			return cloudFail("bad-rule")
		}
	}
	for _, r := range remove {
		if !dgoRemoveOK(dgoRemoveRe.FindStringSubmatch(r)) {
			return cloudFail("bad-request")
		}
	}
	g := x.calm("GET", "/v2/firewalls/"+set, nil)
	if g.fail != nil {
		return g.fail
	}
	fw := jObj(g.data["firewall"])
	if fw == nil || fw["id"] != set {
		return cloudFail("refused")
	}
	all, _ := dgoEntries(fw, map[string]string{})
	have := []dgoEntry{}
	for _, e := range all {
		if e.rule["kind"] == "cidr" {
			have = append(have, e)
		}
	}
	didAdd, didRm := make([]string, len(want)), make([]string, len(remove))
	type hit struct {
		i    int
		ref  string
		hits []dgoEntry
	}
	here := []hit{}
	for i, ref := range remove {
		hits := []dgoEntry{}
		for _, e := range have {
			if e.rule["ref"] == ref {
				hits = append(hits, e)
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
		var from, to any
		if p, has := w["ports"]; has {
			from, to, _ = dgoPorts(p)
		}
		src := jArr(jObj(w["sources"])["addresses"])[0].(string)
		proto := w["protocol"].(string)
		if proto == "icmp" && strings.Contains(src, ":") {
			proto = "icmp6"
		}
		wsig[i] = cloudSig(proto, from, to, src)
	}
	// a rule taken away and the same let back in, in one request, is not a
	// change this makes
	for _, s := range wsig {
		for _, h := range here {
			for _, e := range h.hits {
				if e.sig == s {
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
		for _, e := range have {
			if e.sig != "" && e.sig == wsig[i] {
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
	if len(fresh) > 0 {
		rules := []any{}
		for _, f := range fresh {
			rules = append(rules, f.w)
		}
		a := x.calm("POST", "/v2/firewalls/"+set+"/rules", map[string]any{"inbound_rules": rules})
		if a.fail != nil {
			return cloudFailed(a.fail, didAdd, didRm)
		}
		for _, f := range fresh {
			didAdd[f.i] = "added"
		}
	}
	if len(here) > 0 {
		rules := []any{}
		sent := map[string]bool{}
		for _, h := range here {
			for _, e := range h.hits {
				// the ports as read: "0" on an ICMP rule too, as DigitalOcean
				// writes it
				act := "allow"
				if e.rule["deny"] == true {
					act = "deny"
				}
				o := map[string]any{"protocol": strings.ToLower(jsStringOf(e.raw["protocol"])), "action": act, "sources": map[string]any{"addresses": []any{e.addr}}}
				key := []any{o["protocol"], act, e.addr}
				if p := e.raw["ports"]; jsIsNum(p) {
					o["ports"] = p
					key = append(key, "n", p)
				} else if s, ok := p.(string); ok {
					o["ports"] = s
					key = append(key, "s", s)
				}
				// the same source in two rules that read alike: sent once
				if k := jsStringify(key); !sent[k] {
					sent[k] = true
					rules = append(rules, o)
				}
			}
		}
		d := x.calm("DELETE", "/v2/firewalls/"+set+"/rules", map[string]any{"inbound_rules": rules})
		if d.fail != nil {
			return cloudFailed(d.fail, didAdd, didRm)
		}
		for _, h := range here {
			didRm[h.i] = "removed"
		}
	}
	return cloudTally(didAdd, didRm, nil)
}

// ── one Droplet ──

// dgoActions: what may be asked of a Droplet as it is: one that is active
// may be shut down, restarted, powered off at once or power cycled; one that
// is off may be powered on. Nothing while it is being made or is archived,
// nor while it is locked: an action is under way.
func dgoActions(d map[string]any) []string {
	if d["locked"] == true {
		return []string{}
	}
	switch strings.ToLower(jText(d["status"], 20)) {
	case "active":
		return []string{"stop", "reboot", "poweroff", "reset"}
	case "off":
		return []string{"start"}
	}
	return []string{}
}

// dgoInfo: what DigitalOcean says of a Droplet, each part where it says it:
// its image, by its distribution and name; its VPC, by its ID; its disks, in
// GiB; its tags; whether backups are on.
func dgoInfo(d map[string]any) map[string]any {
	o := map[string]any{}
	img := jObj(d["image"])
	dist, name := jText(img["distribution"], 40), jText(img["name"], 80)
	known := dist != "" && strings.ToLower(dist) != "unknown"
	os := name
	if name != "" && known && !strings.HasPrefix(strings.ToLower(name), strings.ToLower(dist)) {
		os = dist + " " + name
	} else if name == "" && known {
		os = dist
	}
	if os != "" {
		o["os"] = os
	}
	if v, _ := d["vpc_uuid"].(string); cloudUUIDRe.MatchString(v) {
		o["net"] = v
	}
	disks := []any{}
	for _, v := range jArr(d["disk_info"]) {
		k := jObj(v)
		if k == nil {
			continue
		}
		size := jObj(k["size"])
		unit := ""
		if size != nil && jsTrue(size["unit"]) {
			unit = strings.ToLower(jsStringOf(size["unit"]))
		}
		gb := 0.0
		switch unit {
		case "gib", "gb":
			gb = jFin(size["amount"])
		case "tib":
			gb = jFin(size["amount"]) * 1024
		case "tb":
			gb = jFin(size["amount"]) * 1000
		}
		kind := strings.ToLower(jText(k["type"], 20))
		if gb > 0 {
			disks = append(disks, map[string]any{"name": "", "gb": gb, "kind": kind, "boot": kind == "local" || kind == "boot"})
		}
	}
	// no word of its disks one by one: the Droplet's own, of the size it is
	// given
	if len(disks) == 0 && jFin(d["disk"]) > 0 {
		disks = append(disks, map[string]any{"name": "", "gb": jFin(d["disk"]), "kind": "", "boot": true})
	}
	if len(disks) > 0 {
		o["disks"] = disks
	}
	if l, ok := d["tags"].([]any); ok {
		tags := []string{}
		for _, t := range l {
			if s := jText(t, 80); s != "" {
				tags = append(tags, s)
			}
		}
		o["tags"] = tags
	}
	if l, ok := d["features"].([]any); ok {
		b := false
		for _, f := range l {
			if f == "backups" {
				b = true
			}
		}
		o["backups"] = b
	}
	return o
}

// dgoNum: a reading's value: a number, or a string of one (Number(v));
// ok false for anything else.
func dgoNum(v any) (float64, bool) {
	if f, ok := jNum(v); ok {
		return f, true
	}
	s, ok := v.(string)
	if !ok || jsTrim(s) == "" {
		return 0, false
	}
	return jsNumber(s)
}

var (
	jsDecRe = regexp.MustCompile(`^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$`)
	jsHexRe = regexp.MustCompile(`^0[xX][0-9a-fA-F]+$|^0[oO][0-7]+$|^0[bB][01]+$`)
)

// jsNumber: Number(s) of a string, and whether it is a finite number.
func jsNumber(s string) (float64, bool) {
	t := jsTrim(s)
	if t == "" {
		return 0, true
	}
	if jsDecRe.MatchString(t) {
		f, err := strconv.ParseFloat(t, 64)
		if err != nil && !strings.Contains(err.Error(), "range") {
			return 0, false
		}
		return f, !math.IsInf(f, 0)
	}
	if jsHexRe.MatchString(t) {
		base := map[byte]int{'x': 16, 'X': 16, 'o': 8, 'O': 8, 'b': 2, 'B': 2}[t[1]]
		f := 0.0
		for _, c := range t[2:] {
			d, _ := strconv.ParseInt(string(c), 16, 8)
			f = f*float64(base) + float64(d)
		}
		return f, !math.IsInf(f, 0)
	}
	return 0, false
}

// cloudPct1: a share of the whole as a percent, to a tenth.
func cloudPct1(f float64) float64 { return jsRound(math.Min(1, math.Max(0, f))*1000) / 10 }

// dgoSeries: one series' readings by their time (ms), from start to now,
// with its mode.
type dgoSeries struct {
	mode string
	at   *cloudFloat
}

func dgoByTime(result []any, start, now float64) []dgoSeries {
	out := []dgoSeries{}
	for _, v := range result {
		s := jObj(v)
		at := newCloudFloat()
		for _, p := range jArr(s["values"]) {
			l, ok := p.([]any)
			if !ok || len(l) < 2 {
				continue
			}
			t := jFin(l[0]) * 1000
			if x, ok := dgoNum(l[1]); ok && t >= start && t <= now {
				at.set(t, x)
			}
		}
		if len(at.keys) > 0 {
			mode, _ := jObj(s["metric"])["mode"].(string)
			out = append(out, dgoSeries{mode, at})
		}
	}
	return out
}

// dgoCPU: CPU in use each hour, in percent of the whole Droplet.
// DigitalOcean gives, for each mode, the seconds the Droplet's vCPUs have
// spent in it so far, summed over them; so between two readings the share
// of the time that was not idle is 1 - idle's rise / the rise of all of them.
// Readings are paired where every series has one; a pair across a restart
// (a count going back) or more than an hour apart is no reading. A pair
// falls in the hour its middle does: cpu is the hour's mean, cpu_max its
// busiest pair.
func dgoCPU(result []any, from, now float64) (cpu, top []any) {
	all := dgoByTime(result, from-cloudHourMS, now)
	idle, total := make([]float64, 24), make([]float64, 24)
	busiest := make([]any, 24)
	times := []float64{}
	some := false
	for _, s := range all {
		if s.mode == "idle" {
			some = true
		}
	}
	if some {
		for _, t := range all[0].at.keys {
			every := true
			for _, s := range all {
				if !s.at.has(t) {
					every = false
				}
			}
			if every {
				times = append(times, t)
			}
		}
		sort.Float64s(times)
	}
	for k := 1; k < len(times); k++ {
		t0, t1 := times[k-1], times[k]
		i := math.Floor(((t0+t1)/2 - from) / cloudHourMS)
		if i < 0 || i > 23 || t1-t0 > cloudHourMS {
			continue
		}
		rise, free, back := 0.0, 0.0, false
		for _, s := range all {
			v := s.at.at[t1] - s.at.at[t0]
			if v < 0 {
				back = true
			}
			rise += v
			if s.mode == "idle" {
				free += v
			}
		}
		if back || !(rise > 0) {
			continue
		}
		total[int(i)] += rise
		idle[int(i)] += free
		busy := 1 - free/rise
		if b, ok := busiest[int(i)].(float64); !ok || busy > b {
			busiest[int(i)] = busy
		}
	}
	cpu, top = make([]any, 24), make([]any, 24)
	for i := range total {
		if total[i] > 0 {
			cpu[i] = cloudPct1(1 - idle[i]/total[i])
		}
		if b, ok := busiest[i].(float64); ok {
			top[i] = cloudPct1(b)
		}
	}
	return cpu, top
}

// dgoMem: memory in use each hour, in percent: the total less what the
// metrics agent counts as available, each reading in the hour it was taken;
// the hour's mean.
func dgoMem(avail, total []any, from, now float64) []any {
	sum := func(list []any) *cloudFloat {
		at := newCloudFloat()
		for _, s := range dgoByTime(list, from, now) {
			for _, t := range s.at.keys {
				at.set(t, at.at[t]+s.at.at[t])
			}
		}
		return at
	}
	free, whole := sum(avail), sum(total)
	used, n := make([]float64, 24), make([]float64, 24)
	for _, t := range free.keys {
		v := free.at[t]
		w, ok := whole.at[t]
		i := math.Floor((t - from) / cloudHourMS)
		if !ok || !(w > 0) || i < 0 || i > 23 {
			continue
		}
		used[int(i)] += math.Min(1, math.Max(0, 1-v/w))
		n[int(i)]++
	}
	out := make([]any, 24)
	for i := range used {
		if n[i] > 0 {
			out[i] = cloudPct1(used[i] / n[i])
		}
	}
	return out
}

// the readings of a Droplet's last 24 hours: CPU, its public interface's
// traffic each way, and memory, available and total, which DigitalOcean's
// metrics agent alone sends. DigitalOcean's API gives no disk readings.
var dgoReadings = [][3]string{{"cpu", "cpu", ""}, {"in", "bandwidth", "&interface=public&direction=inbound"}, {"out", "bandwidth", "&interface=public&direction=outbound"}, {"avail", "memory_available", ""}, {"total", "memory_total", ""}}

// dgoDetail: one Droplet, opened on its card (ref: its ID). The series is
// its last 24 hours, an hour a slot: cpu and cpu_max, mem (left out where the
// agent sends nothing), net_in and net_out in bytes (left out for a Droplet
// with no public address). The readings are asked from a quarter of an hour
// before the first hour, to now; one refused leaves its part out and says
// why (series_error), the rest still given.
func dgoDetail(x *dgoX, ref string) map[string]any {
	if !dgoIDRe.MatchString(ref) {
		return cloudFail("bad-request")
	}
	now := x.ms()
	from := cloudFloorDiv(now, cloudHourMS)*cloudHourMS - 23*cloudHourMS
	span := "&start=" + strconv.FormatInt(cloudFloorDiv(from-900000, 1000), 10) + "&end=" + strconv.FormatInt(cloudFloorDiv(now, 1000), 10)
	var g dgoR
	read := make([]dgoR, len(dgoReadings))
	var wg sync.WaitGroup
	wg.Add(1 + len(dgoReadings))
	go func() { defer wg.Done(); g = x.calm("GET", "/v2/droplets/"+ref, nil) }()
	for i, r := range dgoReadings {
		go func(i int, what, q string) {
			defer wg.Done()
			read[i] = x.calm("GET", "/v2/monitoring/metrics/droplet/"+what+"?host_id="+ref+q+span, nil)
		}(i, r[1], r[2])
	}
	wg.Wait()
	if g.fail != nil {
		if g.status == 404 {
			return cloudFail("gone")
		}
		return g.fail
	}
	d := jObj(g.data["droplet"])
	if d == nil || jsS(d, "id") != ref {
		return cloudFail("refused")
	}
	nets := jObj(d["networks"])
	pub := len(dgoAddr(nets["v4"], true))+len(dgoAddr(nets["v6"], true)) > 0
	got := map[string][]any{}
	var fail map[string]any
	for i, r := range dgoReadings {
		data := dgoData(read[i])
		if data == nil {
			if fail == nil {
				fail = read[i].fail
				if fail == nil {
					fail = cloudFail("refused")
				}
			}
			continue
		}
		l := []any{}
		for _, s := range jArr(data["result"]) {
			if jsTrue(s) && len(jArr(jObj(s)["values"])) > 0 {
				l = append(l, s)
			}
		}
		got[r[0]] = l
	}
	series := map[string]any{}
	if len(got) > 0 {
		f, n := float64(from), float64(now)
		series["from"] = from / 1000
		series["step"] = 3600
		if c, ok := got["cpu"]; ok {
			series["cpu"], series["cpu_max"] = dgoCPU(c, f, n)
		}
		if len(got["avail"]) > 0 && len(got["total"]) > 0 {
			series["mem"] = dgoMem(got["avail"], got["total"], f, n)
		}
		if l, ok := got["in"]; ok && pub {
			series["net_in"] = dgoSpread(dgoSamples(l), f, 24, cloudHourMS, n)
		}
		if l, ok := got["out"]; ok && pub {
			series["net_out"] = dgoSpread(dgoSamples(l), f, 24, cloudHourMS, n)
		}
	}
	name := jText(d["name"], 80)
	if name == "" {
		name = ref
	}
	out := map[string]any{"ok": true, "captured_at": x.now.Unix(), "ref": ref, "name": name, "state": strings.ToLower(jText(d["status"], 20)), "actions": dgoActions(d), "info": dgoInfo(d), "series": series}
	if fail != nil {
		out["series_error"] = fail["error"]
	}
	return out
}

// dgoPower: a Droplet powered as the card asks. The Droplet is read first,
// and an action its state does not allow now is refused (conflict) and not
// sent; one DigitalOcean refuses as it is (422, an action under way or the
// Droplet's state) is a conflict too. DigitalOcean carries the action out
// after it answers: state is "".
func dgoPower(x *dgoX, ref, action string) map[string]any {
	typ := dgoPowerType[action]
	if !dgoIDRe.MatchString(ref) || typ == "" {
		return cloudFail("bad-request")
	}
	g := x.calm("GET", "/v2/droplets/"+ref, nil)
	if g.fail != nil {
		if g.status == 404 {
			return cloudFail("gone")
		}
		return g.fail
	}
	d := jObj(g.data["droplet"])
	if d == nil || jsS(d, "id") != ref {
		return cloudFail("refused")
	}
	if !cloudHas(dgoActions(d), action) {
		return cloudFail("conflict")
	}
	r := x.calm("POST", "/v2/droplets/"+ref+"/actions", map[string]any{"type": typ})
	if r.fail != nil {
		switch r.status {
		case 404:
			return cloudFail("gone")
		case 409, 422:
			return cloudFail("conflict")
		}
		return cloudFail(r.fail["error"].(string))
	}
	// an action that failed as it was made
	if a := jObj(r.data["action"]); a != nil && a["status"] == "errored" {
		return cloudFail("refused")
	}
	return map[string]any{"ok": true, "state": ""}
}
