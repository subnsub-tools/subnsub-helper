package main

// ── Amazon Lightsail, one region at a time (cloud_aws.go) ──
//
// As functions/_lib/lightsail.js answered. What is read: GetInstances for
// each instance's allowance, then NetworkIn and NetworkOut for the calendar
// month so far (UTC), a sum a day. Data in and data out both count against
// the allowance; AWS charges for what goes out past it. A GB here is 2^30
// bytes, as AWS counts transfer. Each instance's ref is its name and the ID
// in its ARN, name/ID ("" for one whose ARN names none).
//
// The firewall is each instance's public ports, read from GetInstances and
// changed with PutInstancePublicPorts, which replaces every rule of the
// instance: the rules are read again just before, the change is made to that
// copy, and every other rule is sent back as it was read.

import (
	"encoding/json"
	"math"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	lsInstancesMax = 20
	lsShownMax     = 40
	lsRulesMax     = 60
	lsRequestsMax  = 49
	lsAtOnce       = 3
	lsGB           = 1073741824.0
)

var (
	lsNameRe    = regexp.MustCompile(`^\w[\w-]*\w$`)
	lsSetRe     = regexp.MustCompile(`^ls:\w[\w-]*\w$`)
	lsRmRe      = regexp.MustCompile(`^p:[a-z0-9]+:-?\d+:-?\d+\|@?[0-9A-Za-z.:/-]{1,60}$`)
	lsRefRe     = regexp.MustCompile(`^(\w[\w-]{0,253}\w)/([A-Za-z0-9-]{1,64})$`)
	lsRefNameRe = regexp.MustCompile(`^\w[\w-]{0,253}\w$`)
	lsArnRe     = regexp.MustCompile(`^arn:aws[a-z-]*:lightsail:[a-z0-9-]+:\d{12}:Instance/([A-Za-z0-9-]{1,64})$`)
	lsV4Re      = regexp.MustCompile(`^(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}$`)
	lsV6Re      = regexp.MustCompile(`(?i)^[0-9a-f:]+/\d{1,3}$`)
)

// lsList: the region's instances, every page (at most three); more: a page
// was left unread.
func lsList(x *awsX, cap *lsCap) ([]map[string]any, bool, map[string]any) {
	list := []map[string]any{}
	token := ""
	for page := 0; page < 3; page++ {
		body := map[string]any{}
		if token != "" {
			body["pageToken"] = token
		}
		r := x.calmLS("GetInstances", body, cap)
		if r.fail != nil {
			return nil, false, r.fail
		}
		for _, v := range jArr(r.data["instances"]) {
			i := jObj(v)
			if n, ok := i["name"].(string); ok && lsNameRe.MatchString(n) {
				list = append(list, i)
			}
		}
		token = jStr(r.data["nextPageToken"])
		if token == "" {
			break
		}
	}
	return list, token != "", nil
}

func lsArnID(i map[string]any) string {
	if m := lsArnRe.FindStringSubmatch(jStr(i["arn"])); m != nil {
		return m[1]
	}
	return ""
}

// lsRef: an instance's ref, name/ID; "" when it has no ARN to tell it from
// one given its name later.
func lsRef(i map[string]any) string {
	id, name := lsArnID(i), jStr(i["name"])
	if id != "" && lsRefNameRe.MatchString(name) {
		return name + "/" + id
	}
	return ""
}

func lsState(i map[string]any) string { return jText(jObj(i["state"])["name"], 20) }
func lsZone(i map[string]any) string  { return jText(jObj(i["location"])["availabilityZone"], 24) }

func lsAddrs(i map[string]any) (ip4, ip6, priv []string) {
	ip4, ip6, priv = []string{}, []string{}, []string{}
	if s := jStr(i["publicIpAddress"]); s != "" {
		ip4 = append(ip4, cloudCut(s, 40))
	}
	for _, v := range jArr(i["ipv6Addresses"]) {
		if s, ok := v.(string); ok && s != "" {
			ip6 = append(ip6, cloudCut(s, 60))
		}
	}
	if s := jStr(i["privateIpAddress"]); s != "" {
		priv = append(priv, cloudCut(s, 40))
	}
	return
}

// lsPlans: a region's plans by their bundle ID, for what a month of each
// costs in US dollars; those no longer offered too. Two pages at most; a
// key that may not read them leaves them out.
func lsPlans(x *awsX, cap *lsCap) map[string]float64 {
	by := map[string]float64{}
	token := ""
	for page := 0; page < 2; page++ {
		body := map[string]any{"includeInactive": true}
		if token != "" {
			body["pageToken"] = token
		}
		r := x.calmLS("GetBundles", body, cap)
		if r.fail != nil {
			break
		}
		for _, b := range jArr(r.data["bundles"]) {
			o := jObj(b)
			if id, ok := o["bundleId"].(string); ok {
				if p := jPos(o["price"]); p > 0 {
					by[id] = p
				}
			}
		}
		token = jStr(r.data["nextPageToken"])
		if token == "" {
			break
		}
	}
	return by
}

// The region's instances and what each has moved of its allowance this
// month: in and out, used (both, as Lightsail counts them), allowance, daily
// (both, a figure a day, null for one with no reading), price (the plan's
// month). The first twenty are read, two calls each, the running ones first;
// an instance whose figures could not be read has none (used null, not 0),
// and traffic_error says why.
func lsSummary(x *awsX) map[string]any {
	d := x.now.UTC()
	start := time.Date(d.Year(), d.Month(), 1, 0, 0, 0, 0, time.UTC)
	days := int(math.Round(time.Date(d.Year(), d.Month()+1, 1, 0, 0, 0, 0, time.UTC).Sub(start).Hours() / 24))
	cap := &lsCap{left: lsRequestsMax}
	got, more, fail := lsList(x, cap)
	if fail != nil {
		return fail
	}
	all := []map[string]any{}
	for _, i := range got {
		hw := jObj(i["hardware"])
		gb := jPos(jObj(jObj(i["networking"])["monthlyTransfer"])["gbPerMonthAllocated"])
		ip4, ip6, priv := lsAddrs(i)
		all = append(all, map[string]any{
			"id": jStr(i["name"]), "ref": lsRef(i), "name": jStr(i["name"]), "state": lsState(i), "zone": lsZone(i), "type": jText(i["bundleId"], 40),
			"cpu": jPos(hw["cpuCount"]), "mem": math.Round(jPos(hw["ramSizeInGb"])*10) / 10,
			"ip4": ip4, "ip6": ip6, "priv": priv,
			// AWS JSON writes a time as seconds
			"charge": "postpaid", "expires": 0, "created": math.Floor(jPos(i["createdAt"])), "allowance": math.Round(gb * lsGB), "in": nil, "out": nil, "used": nil,
		})
	}
	shown := []map[string]any{}
	for _, i := range all {
		if i["state"] == "running" {
			shown = append(shown, i)
		}
	}
	for _, i := range all {
		if i["state"] != "running" {
			shown = append(shown, i)
		}
	}
	shown = shown[:min(lsShownMax, len(shown))]
	from, to := start.Unix(), x.now.Unix()
	read := shown[:min(lsInstancesMax, len(shown))]
	var tfail map[string]any
	var mu sync.Mutex
	cap.Lock()
	cap.due = 2*len(read) + 2
	cap.Unlock()
	price := map[string]float64{}
	var wg sync.WaitGroup
	if len(all) > 0 {
		wg.Add(1)
		go func() { defer wg.Done(); price = lsPlans(x, cap) }()
	}
	cloudEach(lsAtOnce, len(read), func(n int) {
		i := read[n]
		one := func(metric string) awsJ {
			return x.calmLS("GetInstanceMetricData", map[string]any{"instanceName": i["name"], "metricName": metric, "period": 86400, "startTime": from, "endTime": to, "unit": "Bytes", "statistics": []string{"Sum"}}, cap)
		}
		var inn, out awsJ
		var w2 sync.WaitGroup
		w2.Add(2)
		go func() { defer w2.Done(); inn = one("NetworkIn") }()
		go func() { defer w2.Done(); out = one("NetworkOut") }()
		w2.Wait()
		if inn.fail != nil || out.fail != nil {
			f := inn.fail
			if f == nil {
				f = out.fail
			}
			mu.Lock()
			if tfail == nil || f["error"] == "no-access" {
				tfail = f
			}
			mu.Unlock()
			return
		}
		daily := make([]*float64, days)
		add := func(r awsJ) float64 {
			sum := 0.0
			for _, p := range jArr(r.data["metricData"]) {
				o := jObj(p)
				v, t := jPos(o["sum"]), jPos(o["timestamp"])*1000
				at := int(math.Floor((t - float64(start.UnixMilli())) / 86400000))
				if at < 0 || at >= days {
					continue
				}
				sum += v
				nv := v
				if daily[at] != nil {
					nv += *daily[at]
				}
				daily[at] = &nv
			}
			return math.Round(sum)
		}
		a, b := add(inn), add(out)
		dd := make([]any, days)
		for k, v := range daily {
			if v != nil {
				dd[k] = math.Round(*v)
			}
		}
		mu.Lock()
		i["in"], i["out"], i["used"], i["daily"] = a, b, a+b, dd
		mu.Unlock()
	})
	wg.Wait()
	list := []any{}
	for _, i := range shown {
		if p, ok := price[jStr(i["type"])]; ok {
			i["price"] = map[string]any{"amount": p, "currency": "USD"}
		}
		list = append(list, i)
	}
	out := map[string]any{"ok": true, "region": x.region, "captured_at": x.now.Unix(), "year": d.Year(), "month": int(d.Month()), "label": "", "instances": list, "count": len(all), "more": more}
	if tfail != nil {
		out["traffic_error"] = tfail["error"]
	}
	return out
}

// ── the firewall: each instance's public ports ──

// GetInstances names "all" -1
var lsProto = map[string]string{"tcp": "tcp", "udp": "udp", "all": "all", "-1": "all", "icmp": "icmp", "icmpv6": "icmp6"}

// lsPort: a rule as PutInstancePublicPorts takes it back: what was read,
// without what AWS adds of its own.
type lsPort struct {
	FromPort        float64  `json:"fromPort"`
	ToPort          float64  `json:"toPort"`
	Protocol        string   `json:"protocol"`
	Cidrs           []string `json:"cidrs,omitempty"`
	Ipv6Cidrs       []string `json:"ipv6Cidrs,omitempty"`
	CidrListAliases []string `json:"cidrListAliases,omitempty"`
}

func (p *lsPort) key() string {
	return p.Protocol + ":" + jsNum(p.FromPort) + ":" + jsNum(p.ToPort)
}

func (p *lsPort) field(f string) *[]string {
	switch f {
	case "cidrListAliases":
		return &p.CidrListAliases
	case "ipv6Cidrs":
		return &p.Ipv6Cidrs
	}
	return &p.Cidrs
}

func lsStrings(v any) []string {
	out := []string{}
	for _, s := range jArr(v) {
		if t, ok := s.(string); ok {
			out = append(out, t)
		}
	}
	return out
}

func lsPorts(i map[string]any) []*lsPort {
	out := []*lsPort{}
	for _, v := range jArr(jObj(i["networking"])["ports"]) {
		p := jObj(v)
		if p == nil {
			continue
		}
		// no direction named is inbound
		switch d := p["accessDirection"].(type) {
		case nil:
		case string:
			if d != "" && d != "inbound" {
				continue
			}
		case bool:
			if d {
				continue
			}
		case json.Number:
			if f, _ := d.Float64(); f != 0 {
				continue
			}
		default:
			continue
		}
		proto := ""
		switch x := p["protocol"].(type) {
		case string:
			proto = x
		case json.Number:
			proto = x.String()
		}
		if proto == "-1" {
			proto = "all"
		}
		n0 := func(v any) float64 { f, _ := jNum(v); return f }
		o := &lsPort{FromPort: n0(p["fromPort"]), ToPort: n0(p["toPort"]), Protocol: proto}
		if l := lsStrings(p["cidrs"]); len(jArr(p["cidrs"])) > 0 {
			o.Cidrs = l
		}
		if l := lsStrings(p["ipv6Cidrs"]); len(jArr(p["ipv6Cidrs"])) > 0 {
			o.Ipv6Cidrs = l
		}
		if l := lsStrings(p["cidrListAliases"]); len(jArr(p["cidrListAliases"])) > 0 {
			o.CidrListAliases = l
		}
		out = append(out, o)
	}
	return out
}

func lsShown(p *lsPort) []any {
	proto, ok := lsProto[p.Protocol]
	if !ok {
		proto = "p" + cloudCut(p.Protocol, 6)
	}
	ranged := proto == "tcp" || proto == "udp"
	whole := ranged && p.FromPort <= 0 && p.ToPort >= 65535
	base := func(ref, src, kind string) map[string]any {
		o := map[string]any{"ref": ref, "src": src, "proto": proto, "from": nil, "to": nil, "kind": kind}
		if ranged && !whole {
			o["from"], o["to"] = p.FromPort, p.ToPort
		}
		if (proto == "icmp" || proto == "icmp6") && p.FromPort >= 0 {
			var code any
			if p.ToPort >= 0 {
				code = p.ToPort
			}
			o["icmp"] = []any{p.FromPort, code}
		}
		return o
	}
	out := []any{}
	for _, s := range append(append([]string{}, p.Cidrs...), p.Ipv6Cidrs...) {
		out = append(out, base("p:"+p.key()+"|"+s, cloudCut(s, 60), "cidr"))
	}
	for _, a := range p.CidrListAliases {
		out = append(out, base("p:"+p.key()+"|@"+a, cloudCut(a, 40), "alias"))
	}
	return out
}

func lsFirewall(x *awsX) map[string]any {
	list, more, fail := lsList(x, nil)
	if fail != nil {
		return fail
	}
	machines, sets := []any{}, []any{}
	for _, i := range list[:min(lsRulesMax, len(list))] {
		name := jStr(i["name"])
		id := "ls:" + name
		ip4, _, _ := lsAddrs(i)
		ip6 := []string{}
		for _, v := range jArr(i["ipv6Addresses"]) {
			if s, ok := v.(string); ok {
				ip6 = append(ip6, cloudCut(s, 60))
			}
		}
		priv := []string{}
		if s, ok := i["privateIpAddress"].(string); ok {
			priv = append(priv, cloudCut(s, 40))
		}
		machines = append(machines, map[string]any{"key": name, "name": name, "state": lsState(i), "shape": jText(i["bundleId"], 40), "ad": lsZone(i), "ip4": ip4, "ip6": ip6, "priv": priv, "sets": []string{id}})
		rules := []any{}
		for _, p := range lsPorts(i) {
			rules = append(rules, lsShown(p)...)
		}
		sets = append(sets, map[string]any{"id": id, "kind": "lightsail", "name": name, "of": []string{name}, "rules": rules})
	}
	return map[string]any{"ok": true, "region": x.region, "captured_at": x.now.Unix(), "machines": machines, "sets": sets, "partial": "", "count": len(list), "more": more || len(list) > lsRulesMax}
}

type lsWant struct {
	key  string
	info lsPort
	src  string
	v6   bool
}

// lsRule: a rule from the card as a port range and protocol with one
// source; none when it is not one this card makes.
func lsRule(raw json.RawMessage) (lsWant, bool) {
	x, ok := cloudRuleOf(raw)
	if !ok {
		return lsWant{}, false
	}
	pn, _ := x.Proto.(string)
	proto, ok := map[string]string{"tcp": "tcp", "udp": "udp", "all": "all", "icmp": "icmp", "icmp6": "icmpv6"}[pn]
	s, _ := x.Src.(string)
	src := strings.TrimSpace(s)
	v4 := lsV4Re.MatchString(src)
	v6 := !v4 && lsV6Re.MatchString(src)
	if !ok || (!v4 && !v6) {
		return lsWant{}, false
	}
	from, to := 0.0, 65535.0
	// no ports named is every port, 0 to 65535 as the console writes it
	if (proto == "tcp" || proto == "udp") && !(x.From == nil && x.To == nil) {
		f, fok := jsPlus(x.From)
		t, tok := jsPlus(x.To)
		if !fok || !tok || !(f >= 1 && t >= f && t <= 65535) || f != math.Trunc(f) || t != math.Trunc(t) {
			return lsWant{}, false
		}
		from, to = f, t
	} else if proto == "icmp" || proto == "icmpv6" {
		l, _ := x.Icmp.([]any)
		t, k := -1.0, -1.0
		tok, kok := true, true
		if len(l) > 0 && l[0] != nil {
			t, tok = jsPlus(l[0])
		}
		if len(l) > 1 && l[1] != nil {
			k, kok = jsPlus(l[1])
		}
		if !tok || !kok || !(t >= -1 && t <= 255) || !(k >= -1 && k <= 255) {
			return lsWant{}, false
		}
		from, to = t, k
	}
	info := lsPort{FromPort: from, ToPort: to, Protocol: proto}
	return lsWant{key: info.key(), info: info, src: src, v6: v6}, true
}

// Rules added to one instance's firewall and others taken from it, in one
// PutInstancePublicPorts: { ok, added, existed, removed, gone, did } or a
// refusal. A rule to be taken that is no longer there while others are added
// (a source moved) writes nothing (changed): what was read is not what is
// there.
func lsChange(x *awsX, set string, add []json.RawMessage, remove []string) map[string]any {
	name := ""
	if lsSetRe.MatchString(set) {
		name = set[3:]
	}
	if name == "" || len(add)+len(remove) < 1 || len(add) > 50 || len(remove) > 50 {
		return cloudFail("bad-request")
	}
	want := make([]lsWant, len(add))
	for i, a := range add {
		w, ok := lsRule(a)
		if !ok {
			return cloudFail("bad-rule")
		}
		want[i] = w
	}
	for _, r := range remove {
		if !lsRmRe.MatchString(r) {
			return cloudFail("bad-request")
		}
	}
	g := x.lightsail("GetInstance", map[string]any{"instanceName": name})
	var inst map[string]any
	if g.fail == nil {
		inst = jObj(g.data["instance"])
	}
	// a key that may not call GetInstance (the transfer card's needs only
	// GetInstances) finds it in the list
	if inst == nil {
		list, _, fail := lsList(x, nil)
		if fail != nil {
			return fail
		}
		for _, i := range list {
			if jStr(i["name"]) == name {
				inst = i
				break
			}
		}
		if inst == nil {
			return cloudFail("gone")
		}
	}
	infos := lsPorts(inst)
	didAdd, didRm := make([]string, len(want)), make([]string, len(remove))
	lost := false
	asked := map[string]bool{}
	for i, ref := range remove {
		// the same rule named twice is taken once
		if asked[ref] {
			didRm[i] = "gone"
			continue
		}
		asked[ref] = true
		bar := strings.Index(ref, "|")
		key, src := ref[2:bar], ref[bar+1:]
		at := -1
		for k, p := range infos {
			if p.key() == key {
				at = k
				break
			}
		}
		field, val := "cidrs", src
		if strings.HasPrefix(src, "@") {
			field, val = "cidrListAliases", src[1:]
		} else if strings.Contains(src, ":") {
			field = "ipv6Cidrs"
		}
		var p *lsPort
		if at >= 0 {
			p = infos[at]
		}
		has := false
		if p != nil {
			for _, s := range *p.field(field) {
				has = has || s == val
			}
		}
		if !has {
			didRm[i] = "gone"
			lost = true
			continue
		}
		f := p.field(field)
		keep := []string{}
		for _, s := range *f {
			if s != val {
				keep = append(keep, s)
			}
		}
		if len(keep) == 0 {
			keep = nil
		}
		*f = keep
		// a rule left open to no one is closed
		if len(p.Cidrs) == 0 && len(p.Ipv6Cidrs) == 0 && len(p.CidrListAliases) == 0 {
			infos = append(infos[:at], infos[at+1:]...)
		}
		didRm[i] = "removed"
	}
	if lost && len(want) > 0 {
		return cloudFail("changed")
	}
	// then what comes: the whole of it is written at once, so a rule taken
	// away and let in again stays
	for i, w := range want {
		var p *lsPort
		for _, q := range infos {
			if q.key() == w.key {
				p = q
				break
			}
		}
		field := "cidrs"
		if w.v6 {
			field = "ipv6Cidrs"
		}
		if p != nil {
			there := false
			for _, s := range *p.field(field) {
				there = there || s == w.src
			}
			if there {
				didAdd[i] = "existed"
				continue
			}
		}
		if p == nil {
			c := w.info
			p = &c
			infos = append(infos, p)
		}
		f := p.field(field)
		*f = append(append([]string{}, *f...), w.src)
		didAdd[i] = "added"
	}
	t := cloudTally(didAdd, didRm, nil)
	if t["added"].(int) == 0 && t["removed"].(int) == 0 {
		return t
	}
	ports := []any{}
	for _, p := range infos {
		ports = append(ports, p)
	}
	put := x.lightsail("PutInstancePublicPorts", map[string]any{"instanceName": name, "portInfos": ports})
	if put.fail != nil {
		return put.fail
	}
	// AWS answers with the operation it started: one it calls failed changed
	// nothing
	if op := jObj(put.data["operation"]); op != nil && strings.Contains(strings.ToLower(jsString2(op["status"])), "fail") {
		return cloudFail("refused")
	}
	return t
}

// jsString2: String(v) for a value an answer holds.
func jsString2(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		if x {
			return "true"
		}
		return "false"
	case nil:
		return ""
	}
	return ""
}

// ── one instance ──

// lsCan: what each state lets be asked.
var lsCan = map[string][]string{"running": {"stop", "reboot", "poweroff"}, "stopped": {"start"}, "stopping": {"poweroff"}}

func lsCanOf(state string) []string {
	return append([]string{}, lsCan[state]...)
}

// lsOne: the instance a ref names, read with GetInstance: gone when the
// region has no instance of that name or the one that has it now has another
// ID, refused when Lightsail's answer names no ID to tell.
func lsOne(x *awsX, name, id string) (map[string]any, map[string]any) {
	g := x.calmLS("GetInstance", map[string]any{"instanceName": name}, nil)
	if g.fail != nil {
		if strings.Contains(g.typ, "NotFound") {
			return nil, cloudFail("gone")
		}
		return nil, g.fail
	}
	i := jObj(g.data["instance"])
	own := ""
	if i != nil {
		own = lsArnID(i)
	}
	if i == nil || own == "" {
		return nil, cloudFail("refused")
	}
	if own != id {
		return nil, cloudFail("gone")
	}
	return i, nil
}

// Its last 24 hours, an hour at a time: GetInstanceMetricData, one call a
// metric, at period 3600 from the start of the hour 23 hours before this one
// to now: CPUUtilization's Average and Maximum (cpu, cpu_max), and the Sum in
// bytes of NetworkIn and NetworkOut and of DiskReadBytes and DiskWriteBytes
// (its system disk alone). Lightsail keeps no reading of an instance's
// memory. A metric that could not be read is left out, and error says why.
func lsReadings(x *awsX, name string) (map[string]any, string) {
	const hour = int64(3600000)
	from := (x.now.UnixMilli()/hour)*hour - 23*hour
	type ask struct {
		metric, unit string
		stats        []string
	}
	asks := []ask{{"CPUUtilization", "Percent", []string{"Average", "Maximum"}}, {"NetworkIn", "Bytes", []string{"Sum"}}, {"NetworkOut", "Bytes", []string{"Sum"}}, {"DiskReadBytes", "Bytes", []string{"Sum"}}, {"DiskWriteBytes", "Bytes", []string{"Sum"}}}
	got := make([]awsJ, len(asks))
	var wg sync.WaitGroup
	for n, a := range asks {
		wg.Add(1)
		go func(n int, a ask) {
			defer wg.Done()
			got[n] = x.calmLS("GetInstanceMetricData", map[string]any{"instanceName": name, "metricName": a.metric, "period": 3600, "startTime": from / 1000, "endTime": x.now.Unix(), "unit": a.unit, "statistics": a.stats}, nil)
		}(n, a)
	}
	wg.Wait()
	hours := func(r awsJ, stat string, f func(float64) any) []any {
		list := make([]any, 24)
		for _, p := range jArr(r.data["metricData"]) {
			o := jObj(p)
			ts, tok := o["timestamp"].(json.Number)
			v, vok := jNum(o[stat])
			if !tok || !vok {
				continue
			}
			t, _ := ts.Float64()
			at := int(math.Floor((t*1000 - float64(from)) / float64(hour)))
			if at >= 0 && at < 24 {
				list[at] = f(v)
			}
		}
		return list
	}
	tenth := func(v float64) any { return math.Round(v*10) / 10 }
	bytes := func(v float64) any { return math.Max(0, math.Round(v)) }
	series := map[string]any{"from": from / 1000, "step": 3600}
	cpu, inn, out, rd, wr := got[0], got[1], got[2], got[3], got[4]
	if cpu.fail == nil {
		series["cpu"], series["cpu_max"] = hours(cpu, "average", tenth), hours(cpu, "maximum", tenth)
	}
	if inn.fail == nil {
		series["net_in"] = hours(inn, "sum", bytes)
	}
	if out.fail == nil {
		series["net_out"] = hours(out, "sum", bytes)
	}
	if rd.fail == nil {
		series["disk_r"] = hours(rd, "sum", bytes)
	}
	if wr.fail == nil {
		series["disk_w"] = hours(wr, "sum", bytes)
	}
	var fails []map[string]any
	for _, r := range got {
		if r.fail != nil {
			fails = append(fails, r.fail)
		}
	}
	if len(fails) == 0 {
		return series, ""
	}
	e := fails[0]["error"].(string)
	for _, f := range fails {
		if f["error"] == "no-access" {
			e = "no-access"
			break
		}
	}
	// none read: no hours to show
	if len(fails) == len(got) {
		return map[string]any{}, e
	}
	return series, e
}

// One instance, opened on its card. GetInstance for it (lsOne), then its
// readings. info: os (its blueprint's name, else its ID), disks (each by its
// name, else the path it is attached at, its size in GB, boot for the system
// disk), tags, backups (the AutoSnapshot add-on enabled). actions: lsCan's
// for its state.
func lsDetail(x *awsX, ref string) map[string]any {
	m := lsRefRe.FindStringSubmatch(ref)
	if m == nil {
		return cloudFail("bad-request")
	}
	i, fail := lsOne(x, m[1], m[2])
	if fail != nil {
		return fail
	}
	state := lsState(i)
	info := map[string]any{}
	os := jText(i["blueprintName"], 80)
	if os == "" {
		os = jText(i["blueprintId"], 80)
	}
	if os != "" {
		info["os"] = os
	}
	disks := []any{}
	for _, v := range jArr(jObj(i["hardware"])["disks"]) {
		d := jObj(v)
		if d == nil {
			continue
		}
		if len(disks) >= 20 {
			break
		}
		name := jText(d["name"], 80)
		if name == "" {
			name = jText(d["path"], 40)
		}
		o := map[string]any{"name": name}
		if gb := jPos(d["sizeInGb"]); gb > 0 {
			o["gb"] = gb
		}
		o["boot"] = d["isSystemDisk"] == true
		disks = append(disks, o)
	}
	if len(disks) > 0 {
		info["disks"] = disks
	}
	tags := []string{}
	n := 0
	for _, v := range jArr(i["tags"]) {
		t := jObj(v)
		if _, ok := t["key"].(string); !ok {
			continue
		}
		if n >= 50 {
			break
		}
		n++
		k, val := jText(t["key"], 128), jText(t["value"], 256)
		switch {
		case k != "" && val != "":
			tags = append(tags, k+"="+val)
		case k != "":
			tags = append(tags, k)
		}
	}
	if len(tags) > 0 {
		info["tags"] = tags
	}
	if adds, ok := i["addOns"].([]any); ok {
		on := false
		for _, a := range adds {
			o := jObj(a)
			on = on || (o["name"] == "AutoSnapshot" && o["status"] == "Enabled")
		}
		info["backups"] = on
	}
	series, serr := lsReadings(x, m[1])
	out := map[string]any{"ok": true, "captured_at": x.now.Unix(), "ref": ref, "name": m[1], "state": state, "actions": lsCanOf(state), "info": info, "series": series}
	if serr != "" {
		out["series_error"] = serr
	}
	return out
}

var lsSwitch = map[string]struct {
	action string
	force  bool
}{"start": {"StartInstance", false}, "stop": {"StopInstance", false}, "poweroff": {"StopInstance", true}, "reboot": {"RebootInstance", false}}

// An action asked of one instance: { ok: true, state: "" } once Lightsail
// has taken it, or a refusal. The instance is read first (lsOne): gone when
// the name is no instance's or another's now, conflict when its state does
// not let the action be asked (lsCan), and only then is the action asked,
// which Lightsail may still refuse: gone (deleted meanwhile), the refusal's
// own kind, or refused when the operation it started failed.
func lsPower(x *awsX, ref, action string) map[string]any {
	m := lsRefRe.FindStringSubmatch(ref)
	how, ok := lsSwitch[action]
	if !ok || m == nil {
		return cloudFail("bad-request")
	}
	i, fail := lsOne(x, m[1], m[2])
	if fail != nil {
		return fail
	}
	can := false
	for _, a := range lsCanOf(lsState(i)) {
		can = can || a == action
	}
	if !can {
		return cloudFail("conflict")
	}
	body := map[string]any{"instanceName": m[1]}
	if how.force {
		body["force"] = true
	}
	r := x.calmLS(how.action, body, nil)
	if r.fail != nil {
		if strings.Contains(r.typ, "NotFound") {
			return cloudFail("gone")
		}
		return r.fail
	}
	for _, o := range jArr(r.data["operations"]) {
		if strings.Contains(strings.ToLower(jsString2(jObj(o)["status"])), "fail") {
			return cloudFail("refused")
		}
	}
	return map[string]any{"ok": true, "state": ""}
}
