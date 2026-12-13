package main

// ── Alibaba Cloud Simple Application Server (SWAS-OPEN) ──
//
// Read and changed with the Alibaba Cloud card's pair (cloud_aly.go, whose
// signer this uses and which finds the regions), as
// functions/_lib/aliyun-swas.js answered until 2026-12-14. API version
// 2020-06-01, on swas.<region>.aliyuncs.com alone:
//   ListInstances                 the region's servers: plan, size, addresses
//                                 and when each runs out
//   ListInstancesTrafficPackages  each server's quota of data transfer for the
//                                 month (Beijing time's), what of it is used and
//                                 what went past it, in bytes
//   ListPlans                     the region's plans, for each one's price
//   ListFirewallRules             each server's firewall rules
// What is changed: rules added with CreateFirewallRules, taken away with
// DeleteFirewallRules by their IDs. Each write carries a ClientToken of its
// own, so the one retry after throttling cannot apply it twice.
// One server opened (sasDetail): ListInstances of that server alone and
// DescribeMonitorData for its last 24 hours. What is done to it (sasPower):
// StartInstance, StopInstance and RebootInstance; StopInstances with
// ForceStop and RebootInstances with ForceReboot for at once.

import (
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	sasShownMax = 40
	// the servers whose rules are read: three pages of servers and one
	// ListFirewallRules each stay under 45 requests even when every one is
	// throttled once
	sasRulesMax = 16
	sasAtOnce   = 4
	// rules written in one call: they travel in the query
	sasWriteMax = 10
)

var (
	sasInsRe    = regexp.MustCompile(`^[A-Za-z0-9]{8,64}$`)
	sasRuleIDRe = regexp.MustCompile(`^[A-Za-z0-9]{8,64}$`)
	sasRemoveRe = regexp.MustCompile(`^id:([A-Za-z0-9]{8,64})~([0-9a-f]{18})$`)
	sasV4Re     = regexp.MustCompile(`^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:/(\d{1,2}))?$`)
	sasSpanRe   = regexp.MustCompile(`^(-?\d{1,5})(?:/(-?\d{1,5}))?$`)
	sasCurRe    = regexp.MustCompile(`^[A-Z]{3}$`)
	sasLateRe   = regexp.MustCompile(`(?i)^(?:expired|overdue)$`)
	sasStateRe  = regexp.MustCompile(`^Incorrect(?:Instance|Disk)?Status`)
	sasNotWord  = regexp.MustCompile(`[^a-z0-9]`)
)

func (x *alyX) sas(action string, params map[string]string) alyR {
	p := map[string]string{"RegionId": x.region}
	for k, v := range params {
		p[k] = v
	}
	return x.calm("swas."+x.region+".aliyuncs.com", "2020-06-01", action, p, true)
}

// sasInstances: the region's servers, every page (at most three of 100);
// more: a page was left unread.
func sasInstances(x *alyX) ([]alyIns, bool, map[string]any) {
	list, seen, more := []alyIns{}, map[string]bool{}, false
	for page := 1; page <= 3; page++ {
		r := x.sas("ListInstances", map[string]string{"PageSize": "100", "PageNumber": strconv.Itoa(page)})
		if r.fail != nil {
			return nil, false, r.fail
		}
		items := jArr(r.data["Instances"])
		for _, v := range items {
			o := jObj(v)
			id, _ := o["InstanceId"].(string)
			if o == nil || !sasInsRe.MatchString(id) || seen[id] {
				continue
			}
			seen[id] = true
			spec := jObj(o["ResourceSpec"])
			nets := alyObjs(jArr(o["NetworkAttributes"]))
			// a server on a plan with several public addresses lists each in
			// NetworkAttributes
			addrs := func(first any, k string) []string {
				out := []string{}
				vs := []any{first}
				for _, n := range nets {
					vs = append(vs, n[k])
				}
				for _, v := range vs {
					if s := jText(v, 40); s != "" {
						cloudKeep(&out, s)
					}
				}
				return out
			}
			prepaid := o["ChargeType"] != "PostPaid"
			charge, expires := "postpaid", int64(0)
			if prepaid {
				charge, expires = "prepaid", cloudWhen(jStr(o["ExpiredTime"]))
			}
			list = append(list, alyIns{
				"id": id, "ref": id, "name": alyOr(jText(o["InstanceName"], 80), id), "state": strings.ToLower(jText(o["Status"], 20)), "zone": alyOr(jText(o["RegionId"], 40), x.region),
				"type": jText(o["PlanId"], 60), "cpu": jFin(spec["Cpu"]), "mem": cloudR1(jFin(spec["Memory"])), "mbps": jFin(spec["Bandwidth"]),
				"os": jText(jObj(o["Image"])["ImageName"], 80), "lock": strings.ToLower(jText(o["DisableReason"], 20)),
				"ip4": addrs(o["PublicIpAddress"], "PublicIpAddress"), "ip6": []string{}, "priv": addrs(o["InnerIpAddress"], "PrivateIpAddress"),
				"charge": charge, "expires": expires, "created": cloudWhen(jStr(o["CreationTime"])), "out": nil,
			})
		}
		more = len(items) >= 100 && float64(page*100) < jFin(r.data["TotalCount"])
		if !more {
			break
		}
	}
	return list, more, nil
}

// sasSummary: as alySummary, the month's transfer against each plan's quota
// in place of what CloudMonitor counts.
func sasSummary(x *alyX) map[string]any {
	b8 := x.now.Add(8 * time.Hour).UTC()
	var list []alyIns
	var more bool
	var fail map[string]any
	plan := map[string]map[string]any{}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); list, more, fail = sasInstances(x) }()
	go func() {
		defer wg.Done()
		// the region's plans by id, for a price and a size a server's own
		// answer leaves out; none when they may not be read
		if r := x.sas("ListPlans", map[string]string{}); r.fail == nil {
			for _, p := range alyObjs(jArr(r.data["Plans"])) {
				if id, ok := p["PlanId"].(string); ok && id != "" {
					plan[cloudCut(id, 60)] = p
				}
			}
		}
	}()
	wg.Wait()
	if fail != nil {
		return fail
	}
	shown := cloudFirstIns(list, sasShownMax)
	by, tfail := map[string]map[string]any{}, map[string]any(nil)
	if len(shown) > 0 {
		ids := make([]string, len(shown))
		for i, s := range shown {
			ids[i] = s["id"].(string)
		}
		b, _ := ociJSON(ids)
		r := x.sas("ListInstancesTrafficPackages", map[string]string{"InstanceIds": string(b)})
		if r.fail != nil {
			tfail = r.fail
		} else {
			for _, u := range alyObjs(jArr(r.data["InstanceTrafficPackageUsages"])) {
				if id, ok := u["InstanceId"].(string); ok {
					for _, want := range ids {
						if id == want {
							by[id] = u
							break
						}
					}
				}
			}
		}
	}
	out := make([]any, len(shown))
	for k, i := range shown {
		if p := plan[i["type"].(string)]; p != nil {
			if i["cpu"].(float64) == 0 {
				i["cpu"] = jFin(p["Core"])
			}
			if i["mem"].(float64) == 0 {
				i["mem"] = cloudR1(jFin(p["Memory"]))
			}
			if amount, currency := jFin(p["OriginPrice"]), jText(p["Currency"], 8); amount > 0 && sasCurRe.MatchString(currency) {
				i["price"] = map[string]any{"amount": cloudR2(amount), "currency": currency}
			}
		}
		// the quota and what was counted against it, both outbound, both this
		// month; a plan with no quota is not counted, its transfer unknown
		if u := by[i["id"].(string)]; u != nil {
			if total := math.Max(0, jFin(u["TrafficPackageTotal"])); total > 0 {
				used := jsRound(math.Max(0, jFin(u["TrafficUsed"])) + math.Max(0, jFin(u["TrafficOverflow"])))
				i["allowance"], i["used"], i["out"] = jsRound(total), used, used
			}
		}
		out[k] = i
	}
	o := map[string]any{"ok": true, "region": x.region, "captured_at": x.now.Unix(), "year": b8.Year(), "month": int(b8.Month()), "label": "", "instances": out, "count": len(list), "more": more}
	if tfail != nil {
		o["traffic_error"] = tfail["error"]
	}
	return o
}

// ── rules ──

// sasAccess: what a rule lets in, as the firewall keeps it: its note is not
// part of it.
var sasAccess = []string{"RuleProtocol", "Port", "SourceCidrIp", "Policy"}

func sasMark(p map[string]any) string {
	l := make([]string, len(sasAccess))
	for i, k := range sasAccess {
		if p[k] != nil {
			l[i] = jsStringOf(p[k])
		}
	}
	b, _ := ociJSON(l)
	return sha256Hex(string(b))[:18]
}

// sasV4: an IPv4 block as the card writes it, from the block's start with
// its length ("1.2.3.4" is 1.2.3.4/32); "" when it is not one.
func sasV4(v any) string {
	s, _ := v.(string)
	m := sasV4Re.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return ""
	}
	n := 32
	if m[5] != "" {
		n, _ = strconv.Atoi(m[5])
	}
	var a uint32
	for _, o := range m[1:5] {
		b, _ := strconv.Atoi(o)
		if b > 255 {
			return ""
		}
		a = a<<8 | uint32(b)
	}
	if n > 32 {
		return ""
	}
	if n == 0 {
		a = 0
	} else {
		a &= ^uint32(0) << (32 - n)
	}
	return strconv.Itoa(int(a>>24)) + "." + strconv.Itoa(int(a>>16&255)) + "." + strconv.Itoa(int(a>>8&255)) + "." + strconv.Itoa(int(a&255)) + "/" + strconv.Itoa(n)
}

// sasSrc: the rule's source: none written is everyone.
func sasSrc(p map[string]any) string {
	if s, ok := p["SourceCidrIp"].(string); ok && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	return "0.0.0.0/0"
}

// sasSpan: a port range as the firewall writes it ("22", "80/90",
// "1/65535"; ICMP's "-1/-1"): [from, to], both nil for every port; ok false
// when it is none of these.
func sasSpan(p any) (any, any, bool) {
	s := ""
	if p != nil {
		s = jsStringOf(p)
	}
	m := sasSpanRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return nil, nil, false
	}
	a, _ := strconv.Atoi(m[1])
	b := a
	if m[2] != "" {
		b, _ = strconv.Atoi(m[2])
	}
	if a == -1 && b == -1 {
		return nil, nil, true
	}
	if !(a >= 1 && b >= a && b <= 65535) {
		return nil, nil, false
	}
	if a == 1 && b == 65535 {
		return nil, nil, true
	}
	return float64(a), float64(b), true
}

var sasProtos = map[string][]string{"TCP": {"tcp"}, "UDP": {"udp"}, "ICMP": {"icmp"}, "TCP+UDP": {"tcp", "udp"}}

func sasPolicy(p map[string]any) string {
	if !alTruthy(p["Policy"]) {
		return "accept"
	}
	return strings.ToLower(jsStringOf(p["Policy"]))
}

func sasProto(p map[string]any) string { return strings.ToUpper(alyOrS(p["RuleProtocol"])) }

// sasLimited: shown, never changed. One rule for both TCP and UDP is shown
// as two, and taking either away would take the other with it; a protocol,
// a port range or a policy this card does not know is not one it could put
// back.
func sasLimited(p map[string]any) bool {
	P := sasProto(p)
	protos, known := sasProtos[P]
	_, _, spans := sasSpan(p["Port"])
	pol := sasPolicy(p)
	return !known || len(protos) > 1 || (P != "ICMP" && !spans) || (pol != "accept" && pol != "drop")
}

// sasShown: a rule as the card reads it, one for each protocol it holds.
func sasShown(p map[string]any) []any {
	P := sasProto(p)
	protos, known := sasProtos[P]
	if !known {
		protos = []string{alyOr(sasNotWord.ReplaceAllString(cloudCut(strings.ToLower(P), 12), ""), "other")}
	}
	ref := "id:" + jStr(p["RuleId"]) + "~" + sasMark(p)
	from, to, spans := sasSpan(p["Port"])
	raw := sasSrc(p)
	cidr, lim := sasV4(raw), sasLimited(p)
	out := []any{}
	for _, proto := range protos {
		ranged := proto == "tcp" || proto == "udp"
		r := map[string]any{"ref": ref, "proto": proto, "from": nil, "to": nil, "src": alyOr(cidr, cloudCut(raw, 120)), "kind": "other", "note": jText(p["Remark"], 200)}
		if ranged && spans {
			r["from"], r["to"] = from, to
		}
		if cidr != "" {
			r["kind"] = "cidr"
		}
		// a rule that drops what it names lets nothing in
		if sasPolicy(p) == "drop" {
			r["deny"] = true
		}
		if lim {
			r["lim"] = true
		}
		// ports written in a way this card does not read, as they are
		if ranged && !spans {
			s := ""
			if p["Port"] != nil {
				s = jsStringOf(p["Port"])
			}
			r["pl"] = cloudCut(s, 40)
		}
		out = append(out, r)
	}
	return out
}

// sasRules: one server's rules, every page (it holds at most 50).
func sasRules(x *alyX, id string) ([]map[string]any, map[string]any) {
	raw, seen := []map[string]any{}, map[string]bool{}
	for page := 1; page <= 3; page++ {
		r := x.sas("ListFirewallRules", map[string]string{"InstanceId": id, "PageSize": "100", "PageNumber": strconv.Itoa(page)})
		if r.fail != nil {
			return nil, r.fail
		}
		items := jArr(r.data["FirewallRules"])
		for _, v := range items {
			p := jObj(v)
			rid, _ := p["RuleId"].(string)
			if p == nil || !sasRuleIDRe.MatchString(rid) || seen[rid] || (p["InstanceId"] != nil && p["InstanceId"] != id) {
				continue
			}
			seen[rid] = true
			raw = append(raw, p)
		}
		if !(len(items) >= 100 && float64(page*100) < jFin(r.data["TotalCount"])) {
			break
		}
	}
	return raw, nil
}

// sasFirewall: each server is a set of its own: its firewall is its alone.
func sasFirewall(x *alyX) map[string]any {
	list, more, fail := sasInstances(x)
	if fail != nil {
		return fail
	}
	read := cloudFirstIns(list, sasRulesMax)
	machines := make([]any, len(read))
	for k, i := range read {
		machines[k] = map[string]any{"key": i["id"], "name": i["name"], "host": "", "state": i["state"], "shape": i["type"], "ad": i["zone"], "ip4": i["ip4"], "ip6": i["ip6"], "priv": i["priv"], "sets": []string{i["id"].(string)}}
	}
	sets := make([]map[string]any, len(read))
	cloudEach(sasAtOnce, len(read), func(k int) {
		i := read[k]
		st := map[string]any{"id": i["id"], "kind": "sas", "name": i["name"], "of": []string{i["id"].(string)}, "rules": []any{}}
		raw, f := sasRules(x, i["id"].(string))
		if f != nil {
			st["error"] = f["error"]
		} else {
			rules := []any{}
			for _, p := range raw {
				rules = append(rules, sasShown(p)...)
			}
			st["rules"] = rules
		}
		sets[k] = st
	})
	partial := ""
	l := make([]any, len(sets))
	for k, s := range sets {
		l[k] = s
		if e, ok := s["error"].(string); ok && partial == "" {
			partial = e
		}
	}
	// more: servers whose rules were not read
	return map[string]any{"ok": true, "region": x.region, "captured_at": x.now.Unix(), "machines": machines, "sets": l, "partial": partial, "count": len(list), "more": more || len(list) > sasRulesMax}
}

// sasRule: a rule from the card, as CreateFirewallRules takes it; nil when
// it is not one this card makes. The firewall lets in TCP, UDP or ICMP
// (every type) from an IPv4 block; it has no priorities, so one copied from
// another provider's rule is let go.
func sasRule(raw json.RawMessage) map[string]any {
	x, ok := cloudRuleOf(raw)
	if !ok {
		return nil
	}
	proto, _ := x.Proto.(string)
	P, ok := map[string]string{"tcp": "TCP", "udp": "UDP", "icmp": "ICMP"}[proto]
	if !ok {
		return nil
	}
	src := ""
	if s, ok := x.Src.(string); ok && alyCidr4Re.MatchString(strings.TrimSpace(s)) {
		src = sasV4(s)
	}
	if src == "" {
		return nil
	}
	port := "-1/-1"
	switch {
	case P == "ICMP":
		if l, ok := x.Icmp.([]any); ok {
			for _, v := range l {
				if f, fok := jsPlus(v); v != nil && (!fok || f != -1) {
					return nil
				}
			}
		}
	case x.From == nil && x.To == nil:
		// no ports named is every port
		port = "1/65535"
	default:
		from, fok := jsPlus(x.From)
		to, tok := jsPlus(x.To)
		if !fok || !tok || !(from >= 1 && to >= from && to <= 65535) || from != math.Trunc(from) || to != math.Trunc(to) {
			return nil
		}
		port = jsNum(from) + "/" + jsNum(to)
	}
	r := map[string]any{"RuleProtocol": P, "Port": port, "SourceCidrIp": src}
	if s, ok := x.Note.(string); ok {
		if note := cloudCut(s, 200); note != "" {
			r["Remark"] = note
		}
	}
	return r
}

// sasSame: a rule there already that lets in what one being added would:
// accepting, the same protocol (one for both TCP and UDP lets in either),
// the same ports, the same source.
func sasSame(p, w map[string]any) bool {
	P, W := sasProto(p), sasProto(w)
	if sasPolicy(p) != "accept" || !(P == W || (P == "TCP+UDP" && (W == "TCP" || W == "UDP"))) {
		return false
	}
	var a0, a1, b0, b1 any
	aok, bok := true, true
	if W != "ICMP" {
		a0, a1, aok = sasSpan(p["Port"])
		b0, b1, bok = sasSpan(w["Port"])
	}
	return aok && bok && a0 == b0 && a1 == b1 && sasV4(sasSrc(p)) == sasV4(sasSrc(w))
}

// sasWritten: a part of the rules being added, as CreateFirewallRules takes
// them (JSON, each rule's names in the order the card's were).
func sasWritten(part []alyFresh) string {
	type rule struct {
		RuleProtocol string `json:"RuleProtocol"`
		Port         string `json:"Port"`
		SourceCidrIp string `json:"SourceCidrIp"`
		Remark       string `json:"Remark,omitempty"`
	}
	l := make([]rule, len(part))
	for i, f := range part {
		l[i] = rule{jStr(f.w["RuleProtocol"]), jStr(f.w["Port"]), jStr(f.w["SourceCidrIp"]), jStr(f.w["Remark"])}
	}
	b, _ := ociJSON(l)
	return string(b)
}

// sasChange: rules added to one server's firewall and others taken from it,
// as alyChange answers.
func sasChange(x *alyX, set, kind string, add []json.RawMessage, remove []string) map[string]any {
	if !sasInsRe.MatchString(set) || (kind != "" && kind != "sas") || len(add)+len(remove) < 1 || len(add) > 50 || len(remove) > 50 {
		return cloudFail("bad-request")
	}
	want := make([]map[string]any, len(add))
	for i, a := range add {
		if want[i] = sasRule(a); want[i] == nil {
			return cloudFail("bad-rule")
		}
	}
	named := make([][]string, len(remove))
	for i, r := range remove {
		if named[i] = sasRemoveRe.FindStringSubmatch(r); named[i] == nil {
			return cloudFail("bad-request")
		}
	}
	cur, fail := sasRules(x, set)
	if fail != nil {
		return fail
	}
	addDid, rmDid := make([]string, len(want)), make([]string, len(named))
	here := []alyHeld{}
	for i, n := range named {
		var p map[string]any
		for _, c := range cur {
			if c["RuleId"] == n[1] {
				p = c
				break
			}
		}
		dup := false
		for _, h := range here {
			dup = dup || h.id == n[1]
		}
		if p == nil || dup {
			rmDid[i] = "gone"
			continue
		}
		if sasMark(p) != n[2] {
			return cloudFail("changed")
		}
		// a rule the card shows as limited, one that drops or one from what is
		// not an address block is not one it takes away
		if sasLimited(p) || sasPolicy(p) != "accept" || sasV4(sasSrc(p)) == "" {
			return cloudFail("bad-request")
		}
		here = append(here, alyHeld{i, n[1], p})
	}
	for _, w := range want {
		for _, h := range here {
			if sasSame(h.p, w) {
				return cloudFail("bad-request")
			}
		}
	}
	fresh := []alyFresh{}
	for i, w := range want {
		there := false
		for _, p := range cur {
			there = there || sasSame(p, w)
		}
		for _, f := range fresh {
			there = there || sasSame(f.w, w)
		}
		if there {
			addDid[i] = "existed"
		} else {
			fresh = append(fresh, alyFresh{i, w})
		}
	}
	// what is added first: a source moved to a new address keeps its way in
	// until the old one goes
	for k := 0; k < len(fresh); k += sasWriteMax {
		part := fresh[k:min(len(fresh), k+sasWriteMax)]
		if a := x.sas("CreateFirewallRules", map[string]string{"InstanceId": set, "FirewallRules": sasWritten(part), "ClientToken": alyNonce()}); a.fail != nil {
			return cloudFailed(a.fail, addDid, rmDid)
		}
		for _, f := range part {
			addDid[f.i] = "added"
		}
	}
	for k := 0; k < len(here); k += sasWriteMax {
		part := here[k:min(len(here), k+sasWriteMax)]
		ids := make([]string, len(part))
		for i, h := range part {
			ids[i] = h.id
		}
		if d := x.sas("DeleteFirewallRules", map[string]string{"InstanceId": set, "RuleIds": strings.Join(ids, ","), "ClientToken": alyNonce()}); d.fail != nil {
			return cloudFailed(d.fail, addDid, rmDid)
		}
		for _, h := range part {
			rmDid[h.i] = "removed"
		}
	}
	return cloudTally(addDid, rmDid, nil)
}

// ── one server ──

// sasDay: what the service keeps of a server (DescribeMonitorData): its CPU
// (the average and the highest of each five minutes); the memory in use, in
// bytes, where the CloudMonitor agent runs in it (in percent of its plan's
// memory here); its public address's traffic, in bits a second.
var sasDay = []struct {
	name  string
	keys  []alyKeyHow
	agent bool
}{
	{name: "CPU_UTILIZATION", keys: []alyKeyHow{{"cpu", "mean", 1}, {"cpu_max", "max", 1}}},
	{name: "MEMORY_ACTUALUSEDSPACE", keys: []alyKeyHow{{"mem", "mean", 1}}, agent: true},
	{name: "VPC_PUBLICIP_INTERNETIN_RATE", keys: []alyKeyHow{{"net_in", "sum", 1.0 / 8}}},
	{name: "VPC_PUBLICIP_INTERNETOUT_RATE", keys: []alyKeyHow{{"net_out", "sum", 1.0 / 8}}},
}

var sasSeries = []string{"cpu", "cpu_max", "mem", "net_in", "net_out"}

func sasISO(s int64) string { return time.Unix(s, 0).UTC().Format("2006-01-02T15:04:05Z") }

// sasLastDay: the server's last 24 hours, and the first refusal's kind.
// mem: its memory in bytes, 0 when its plan's is not known (then memory is
// not read).
func sasLastDay(x *alyX, id string, mem float64, from int64) (map[string]any, string) {
	now := x.ms()
	got := map[string][]any{}
	fail := ""
	var mu sync.Mutex
	cloudEach(len(sasDay), len(sasDay), func(k int) {
		m := sasDay[k]
		if m.agent && !(mem > 0) {
			return
		}
		// the interval is open at its start: from a second before the first
		// hour, so that hour is in
		r := x.sas("DescribeMonitorData", map[string]string{"InstanceId": id, "MetricName": m.name, "Period": "300", "StartTime": sasISO(from - 1), "EndTime": sasISO(now / 1000), "Length": "1440"})
		mu.Lock()
		defer mu.Unlock()
		if r.fail != nil {
			if fail == "" {
				fail = r.fail["error"].(string)
			}
			return
		}
		pts := []map[string]any{}
		for _, p := range alyPoints(r.data["Datapoints"]) {
			if p["instanceId"] == nil || p["instanceId"] == id {
				pts = append(pts, p)
			}
		}
		if m.agent {
			// no agent, no memory: left out, not shown as an empty day
			if len(pts) == 0 {
				return
			}
			for i, p := range pts {
				var avg any
				if v, ok := alyNumOf(p["Average"]); ok {
					avg = v / mem * 100
				}
				pts[i] = map[string]any{"timestamp": p["timestamp"], "Average": avg}
			}
		}
		period := 300.0
		if p, ok := alyNumOf(r.data["Period"]); ok && (p == 60 || p == 300 || p == 900) {
			period = p
		}
		for _, kh := range m.keys {
			got[kh.key] = alyHours(pts, from, now, period, kh.how, kh.scale)
		}
	})
	return alySeriesOf(got, sasSeries, from), fail
}

// sasDetail: one server, opened on its card, as alyDetail answers. The
// service says nothing of a server's architecture, host name, network,
// automatic snapshots or release protection: those are left out.
func sasDetail(x *alyX, ref string) map[string]any {
	if !sasInsRe.MatchString(ref) {
		return cloudFail("bad-request")
	}
	ids, _ := ociJSON([]string{ref})
	r := x.sas("ListInstances", map[string]string{"InstanceIds": string(ids)})
	if r.fail != nil {
		if r.code == "InvalidInstanceId.NotFound" {
			return cloudFail("gone")
		}
		return r.fail
	}
	var o map[string]any
	for _, i := range alyObjs(jArr(r.data["Instances"])) {
		if i["InstanceId"] == ref {
			o = i
			break
		}
	}
	if o == nil {
		return cloudFail("gone")
	}
	spec, image := jObj(o["ResourceSpec"]), jObj(o["Image"])
	from := alyDayFrom(x.ms())
	series, serr := sasLastDay(x, ref, jFin(spec["Memory"])*1073741824, from)
	info := map[string]any{}
	// the image's name and its version ("Ubuntu" "24.04"), the version once
	iname, iver := jText(image["ImageName"], 60), jText(image["ImageVersion"], 30)
	os := alyOr(iname, iver)
	if iname != "" && iver != "" && !strings.Contains(iname, iver) {
		os = iname + " " + iver
	}
	if os != "" {
		info["os"] = os
	}
	if l, ok := o["Disks"].([]any); ok {
		disks := []alyDisk{}
		for _, d := range alyObjs(l) {
			disks = append(disks, alyDisk{alyOr(jText(d["DiskName"], 80), jText(d["DiskId"], 60)), jFin(d["Size"]), jText(d["Category"], 40), strings.ToLower(alyOrS(d["DiskType"])) == "system"})
		}
		info["disks"] = alyDisks(disks)
	}
	tags := []string{}
	for _, t := range alyObjs(jArr(o["Tags"])) {
		if k := jText(t["Key"], 128); k != "" && len(tags) < 40 {
			if v := jText(t["Value"], 128); v != "" {
				k += "=" + v
			}
			tags = append(tags, k)
		}
	}
	if len(tags) > 0 {
		info["tags"] = tags
	}
	state := strings.ToLower(jText(o["Status"], 20))
	locked := jText(o["DisableReason"], 20) != "" || sasLateRe.MatchString(alyOrS(o["BusinessStatus"]))
	out := map[string]any{"ok": true, "captured_at": x.now.Unix(), "ref": ref, "name": alyOr(jText(o["InstanceName"], 80), ref), "state": state, "actions": alyActions(state, locked, "running", "stopped"), "info": info, "series": series}
	if serr != "" {
		out["series_error"] = serr
	}
	return out
}

// sasPowerCall: StartInstance, StopInstance and RebootInstance name one
// server and shut it down in order; at once is only offered by
// StopInstances (ForceStop) and RebootInstances (ForceReboot), which name a
// list of servers, here of one.
var sasPowerCall = map[string][3]string{
	"start":    {"StartInstance", "", ""},
	"stop":     {"StopInstance", "", ""},
	"reboot":   {"RebootInstance", "", ""},
	"poweroff": {"StopInstances", "ForceStop", "true"},
	"reset":    {"RebootInstances", "ForceReboot", "true"},
}

// sasPower: a server started, stopped or restarted, as alyPower answers. Its
// ClientToken keeps the one retry after throttling from asking twice.
func sasPower(x *alyX, ref, action string) map[string]any {
	how, ok := sasPowerCall[action]
	if !sasInsRe.MatchString(ref) || !ok {
		return cloudFail("bad-request")
	}
	p := map[string]string{"ClientToken": alyNonce()}
	if how[1] != "" {
		ids, _ := ociJSON([]string{ref})
		p["InstanceIds"], p[how[1]] = string(ids), how[2]
	} else {
		p["InstanceId"] = ref
	}
	r := x.sas(how[0], p)
	if r.fail != nil {
		e := r.fail["error"].(string)
		switch {
		case sasStateRe.MatchString(r.code):
			e = "conflict"
		case r.code == "InvalidInstanceId.NotFound":
			e = "gone"
		}
		return cloudFail(e)
	}
	return map[string]any{"ok": true, "state": ""}
}
