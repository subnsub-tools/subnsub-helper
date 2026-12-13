package main

// ── Amazon EC2, one region at a time (cloud_aws.go) ──
//
// As functions/_lib/ec2.js answered. What is read: DescribeInstances (the
// region's instances), DescribeInstanceTypes (the memory and vCPUs of their
// types), CloudWatch's NetworkOut for each (what it sent out this month),
// DescribeSecurityGroups and DescribeSecurityGroupRules (the groups' names
// and inbound rules); for one instance opened on its card, DescribeInstances
// for it alone, DescribeVolumes, DescribeImages, DescribeInstanceAttribute
// and CloudWatch's GetMetricData. What is changed: rules added to one
// security group with AuthorizeSecurityGroupIngress (an existing one is not
// added twice), or taken away with RevokeSecurityGroupIngress by their IDs
// (those still there); an instance started, stopped or rebooted.
//
// EC2 is asked through its Query API (Version 2016-11-15), answered in XML
// whose lists are <item> elements; CloudWatch through its own (2010-08-01),
// whose lists are <member> elements.

import (
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ec2InstanceRe = regexp.MustCompile(`^i-[0-9a-f]{8,17}$`)
	ec2SGRe       = regexp.MustCompile(`^sg-[0-9a-f]{8,17}$`)
	ec2RuleIDRe   = regexp.MustCompile(`^sgr-[0-9a-f]{8,17}$`)
	ec2RefRe      = regexp.MustCompile(`^id:(sgr-[0-9a-f]{8,17})~([0-9a-f]{18})$`)
	ec2VolumeRe   = regexp.MustCompile(`^vol-[0-9a-f]{8,17}$`)
	ec2ImageRe    = regexp.MustCompile(`^ami-[0-9a-f]{8,17}$`)
	ec2TypeRe     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}\.[a-z0-9][a-z0-9-]{0,30}$`)
	ec2V4Re       = regexp.MustCompile(`^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:/(\d{1,2}))?$`)
	ec2V6Re       = regexp.MustCompile(`^([0-9a-f:]+)(?:/(\d{1,3}))?$`)
	ec2GroupRe    = regexp.MustCompile(`^[0-9a-f]{1,4}$`)
	ec2PortRe     = regexp.MustCompile(`^-?\d{1,5}$`)
	ec2ProtoNumRe = regexp.MustCompile(`^\d{1,3}$`)
	ec2ProtoRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,15}$`)
	ec2NoteRe     = regexp.MustCompile(`[^a-zA-Z0-9 ._\-:/()#,@\[\]+=&;{}!$*]`)
	ec2SpacesRe   = regexp.MustCompile(` {2,}`)
)

func (x *awsX) ec2(action string, params map[string]string) awsQ {
	return x.calmQ("ec2", action, params)
}

// ── addresses ──

// An address block as the card writes it, "" when it is not one: IPv4
// a.b.c.d/n from the block's start (an address alone is /32), IPv6 as RFC
// 5952 writes it (lower case, no leading zeros, the longest run of zero
// groups as ::) from the block's start (an address alone is /128).
func cloudCIDR(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if m := ec2V4Re.FindStringSubmatch(s); m != nil {
		var p [4]uint32
		for i := 0; i < 4; i++ {
			n, _ := strconv.Atoi(m[i+1])
			if n > 255 {
				return ""
			}
			p[i] = uint32(n)
		}
		bits := 32
		if m[5] != "" {
			bits, _ = strconv.Atoi(m[5])
		}
		if bits > 32 {
			return ""
		}
		v := p[0]<<24 | p[1]<<16 | p[2]<<8 | p[3]
		net := uint32(0)
		if bits > 0 {
			net = v & (0xffffffff << (32 - bits))
		}
		return strconv.Itoa(int(net>>24)) + "." + strconv.Itoa(int(net>>16&255)) + "." + strconv.Itoa(int(net>>8&255)) + "." + strconv.Itoa(int(net&255)) + "/" + strconv.Itoa(bits)
	}
	m := ec2V6Re.FindStringSubmatch(s)
	if m == nil || !strings.Contains(m[1], ":") {
		return ""
	}
	bits := 128
	if m[2] != "" {
		bits, _ = strconv.Atoi(m[2])
	}
	halves := strings.Split(m[1], "::")
	if bits > 128 || len(halves) > 2 {
		return ""
	}
	var head, tail []string
	if halves[0] != "" {
		head = strings.Split(halves[0], ":")
	}
	if len(halves) > 1 && halves[1] != "" {
		tail = strings.Split(halves[1], ":")
	}
	if (len(halves) == 1 && len(head) != 8) || (len(halves) > 1 && len(head)+len(tail) > 7) {
		return ""
	}
	w := append([]string{}, head...)
	for i := 0; i < 8-len(head)-len(tail); i++ {
		w = append(w, "0")
	}
	w = append(w, tail...)
	var n [8]int
	for k, g := range w {
		if !ec2GroupRe.MatchString(g) {
			return ""
		}
		v, _ := strconv.ParseInt(g, 16, 32)
		keep := bits - k*16
		if keep > 16 {
			keep = 16
		}
		if keep < 0 {
			keep = 0
		}
		if keep == 0 {
			n[k] = 0
		} else {
			n[k] = int(v) & ((0xffff << (16 - keep)) & 0xffff)
		}
	}
	bs, bl := -1, 0
	for i := 0; i < 8; {
		if n[i] != 0 {
			i++
			continue
		}
		j := i
		for j < 8 && n[j] == 0 {
			j++
		}
		if j-i > bl {
			bl, bs = j-i, i
		}
		i = j
	}
	hx := make([]string, 8)
	for i, v := range n {
		hx[i] = strconv.FormatInt(int64(v), 16)
	}
	if bl < 2 {
		return strings.Join(hx, ":") + "/" + strconv.Itoa(bits)
	}
	return strings.Join(hx[:bs], ":") + "::" + strings.Join(hx[bs+bl:], ":") + "/" + strconv.Itoa(bits)
}

// cloudIP: one address, as the card writes it; "" when it is none.
func cloudIP(s string) string {
	n := cloudCIDR(s)
	full := "/32"
	if strings.Contains(n, ":") {
		full = "/128"
	}
	if strings.HasSuffix(n, full) {
		return n[:len(n)-len(full)]
	}
	return ""
}

func cloudKeep(list *[]string, v string) {
	if v == "" {
		return
	}
	for _, s := range *list {
		if s == v {
			return
		}
	}
	*list = append(*list, v)
}

// ── instances ──

type ec2Inst struct {
	id, name, host, state, zone, typ string
	cpu                              float64
	ip4, ip6, priv, sets             []string
	created                          int64
	names                            map[string]string
}

// One instance as DescribeInstances gives it, or nil. Its addresses are the
// instance's own and each network interface's: public IPv4 (auto-assigned or
// elastic, also those on secondary private addresses), IPv6, private IPv4.
// Its security groups are those of the instance and of each network
// interface. created is when its primary network interface (device 0) was
// attached, which is when the instance was first launched; launchTime, when
// there is no such interface, is when it was last started. vCPUs are cores ×
// threads per core.
func ec2Instance(n *axNode) *ec2Inst {
	id, state := axVal(n, "instanceId"), strings.ToLower(cloudCut(axVal(axKid(n, "instanceState"), "name"), 20))
	if !ec2InstanceRe.MatchString(id) || state == "terminated" {
		return nil
	}
	var tag *axNode
	for _, t := range axItems(n, "tagSet") {
		if axVal(t, "key") == "Name" {
			tag = t
			break
		}
	}
	i := &ec2Inst{id: id, state: state, ip4: []string{}, ip6: []string{}, priv: []string{}, sets: []string{}, names: map[string]string{}}
	groups := func(g *axNode) {
		for _, s := range axItems(g, "groupSet") {
			gid := axVal(s, "groupId")
			if ec2SGRe.MatchString(gid) {
				cloudKeep(&i.sets, gid)
				if i.names[gid] == "" {
					i.names[gid] = cloudCut(axVal(s, "groupName"), 80)
				}
			}
		}
	}
	cloudKeep(&i.ip4, cloudIP(axVal(n, "ipAddress")))
	cloudKeep(&i.ip6, cloudIP(axVal(n, "ipv6Address")))
	cloudKeep(&i.priv, cloudIP(axVal(n, "privateIpAddress")))
	groups(n)
	var first int64
	for _, e := range axItems(n, "networkInterfaceSet") {
		cloudKeep(&i.ip4, cloudIP(axVal(axKid(e, "association"), "publicIp")))
		cloudKeep(&i.priv, cloudIP(axVal(e, "privateIpAddress")))
		for _, a := range axItems(e, "privateIpAddressesSet") {
			cloudKeep(&i.priv, cloudIP(axVal(a, "privateIpAddress")))
			cloudKeep(&i.ip4, cloudIP(axVal(axKid(a, "association"), "publicIp")))
		}
		for _, a := range axItems(e, "ipv6AddressesSet") {
			cloudKeep(&i.ip6, cloudIP(axVal(a, "ipv6Address")))
		}
		groups(e)
		at := axKid(e, "attachment")
		if t := cloudWhen(axVal(at, "attachTime")); axVal(at, "deviceIndex") == "0" && t != 0 && (first == 0 || t < first) {
			first = t
		}
	}
	cpu := axKid(n, "cpuOptions")
	cores, threads := cloudFin(axVal(cpu, "coreCount")), cloudFin(axVal(cpu, "threadsPerCore"))
	name := ""
	if tag != nil {
		name = cloudCut(axVal(tag, "value"), 80)
	}
	if name == "" {
		name = id
	}
	i.name, i.host, i.zone, i.typ = name, cloudCut(axVal(n, "privateDnsName"), 120), cloudCut(axVal(axKid(n, "placement"), "availabilityZone"), 40), cloudCut(axVal(n, "instanceType"), 40)
	if cores > 0 && threads > 0 {
		i.cpu = cores * threads
	}
	i.created = first
	if first == 0 {
		i.created = cloudWhen(axVal(n, "launchTime"))
	}
	return i
}

// The region's instances, 100 a page, at most 3 pages, filtered on
// instance-state-name to leave out terminated ones, which AWS goes on
// listing for a while. more: a page was left unread.
func ec2Instances(x *awsX) ([]*ec2Inst, bool, map[string]any) {
	list := []*ec2Inst{}
	token := ""
	for page := 0; page < 3; page++ {
		params := map[string]string{"MaxResults": "100", "Filter.1.Name": "instance-state-name"}
		for n, s := range awsAlive {
			params["Filter.1.Value."+strconv.Itoa(n+1)] = s
		}
		if token != "" {
			params["NextToken"] = token
		}
		r := x.ec2("DescribeInstances", params)
		if r.fail != nil {
			return nil, false, r.fail
		}
		for _, rv := range axItems(r.doc, "reservationSet") {
			for _, n := range axItems(rv, "instancesSet") {
				if i := ec2Instance(n); i != nil {
					list = append(list, i)
				}
			}
		}
		token = axVal(r.doc, "nextToken")
		if token == "" || len(token) > 8192 {
			break
		}
	}
	return list, token != "", nil
}

func cloudISO(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// What each instance sent out this month, a day at a time (bytes):
// CloudWatch's NetworkOut for it, its Sum a day from the first of the month,
// UTC, to now. NetworkOut counts all traffic out of the instance, not only
// what went to the internet, so it is no reading of the data transfer AWS
// bills. A day with no reading is null, not 0. At most 10 instances are
// asked, running ones first.
func ec2Traffic(x *awsX, list []*ec2Inst) (map[string][]any, map[string]any) {
	d := x.now.UTC()
	start := time.Date(d.Year(), d.Month(), 1, 0, 0, 0, 0, time.UTC)
	days := int(math.Round(time.Date(d.Year(), d.Month()+1, 1, 0, 0, 0, 0, time.UTC).Sub(start).Hours() / 24))
	order := []*ec2Inst{}
	for _, i := range list {
		if i.state == "running" {
			order = append(order, i)
		}
	}
	for _, i := range list {
		if i.state != "running" {
			order = append(order, i)
		}
	}
	order = order[:min(10, len(order))]
	out := map[string][]any{}
	var fail map[string]any
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, i := range order {
		wg.Add(1)
		go func(i *ec2Inst) {
			defer wg.Done()
			r := x.calmQ("monitoring", "GetMetricStatistics", map[string]string{
				"Namespace": "AWS/EC2", "MetricName": "NetworkOut", "Dimensions.member.1.Name": "InstanceId", "Dimensions.member.1.Value": i.id,
				"StartTime": cloudISO(start), "EndTime": cloudISO(x.now), "Period": "86400", "Statistics.member.1": "Sum", "Unit": "Bytes",
			})
			mu.Lock()
			defer mu.Unlock()
			if r.fail != nil {
				if fail == nil {
					fail = r.fail
				}
				return
			}
			dd := make([]*float64, days)
			if pts := axFind(r.doc, "Datapoints"); pts != nil {
				for _, p := range pts.k {
					t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(axVal(p, "Timestamp")))
					if err != nil || t.Before(start) {
						continue
					}
					at := int(math.Floor(float64(t.Sub(start).Milliseconds()) / 86400000))
					if at >= days {
						continue
					}
					v := cloudFin(axVal(p, "Sum"))
					if dd[at] != nil {
						v += *dd[at]
					}
					dd[at] = &v
				}
			}
			o := make([]any, days)
			for k, v := range dd {
				if v != nil {
					o[k] = math.Round(*v)
				}
			}
			out[i.id] = o
		}(i)
	}
	wg.Wait()
	if len(out) > 0 || fail == nil {
		return out, nil
	}
	return nil, fail
}

// What each type of the instances shown has: its memory (as GB to one
// decimal) and its default vCPUs, from one DescribeInstanceTypes request
// naming each type once, at most 100, those the region no longer offers too.
// The figures are an addition: a refusal leaves them out and nothing is
// said.
func ec2Sizes(x *awsX, shown []*ec2Inst) map[string][2]float64 {
	out := map[string][2]float64{}
	types := []string{}
	for _, i := range shown {
		if ec2TypeRe.MatchString(i.typ) {
			cloudKeep(&types, i.typ)
		}
	}
	types = cloudFirst(types, 100)
	if len(types) == 0 {
		return out
	}
	params := map[string]string{"IncludeUnsupportedInRegion": "true"}
	for k, t := range types {
		params["InstanceType."+strconv.Itoa(k+1)] = t
	}
	r := x.ec2("DescribeInstanceTypes", params)
	if r.fail != nil {
		return out
	}
	for _, it := range axItems(r.doc, "instanceTypeSet") {
		t := axVal(it, "instanceType")
		mib, cpu := cloudFin(axVal(axKid(it, "memoryInfo"), "sizeInMiB")), cloudFin(axVal(axKid(it, "vCpuInfo"), "defaultVCpus"))
		has := false
		for _, s := range types {
			has = has || s == t
		}
		if _, seen := out[t]; has && !seen {
			var v [2]float64
			if mib > 0 {
				v[0] = math.Round(mib/1024*10) / 10
			}
			if cpu == math.Trunc(cpu) && cpu > 0 {
				v[1] = cpu
			}
			out[t] = v
		}
	}
	return out
}

// The region's instances and what each sent out this month. EC2 charges as
// an instance runs (postpaid); no instance has an end.
func ec2Summary(x *awsX) map[string]any {
	ins, more, fail := ec2Instances(x)
	if fail != nil {
		return fail
	}
	shown := ins[:min(40, len(ins))]
	var (
		tr    map[string][]any
		tfail map[string]any
		kinds map[string][2]float64
		wg    sync.WaitGroup
	)
	wg.Add(2)
	go func() { defer wg.Done(); tr, tfail = ec2Traffic(x, shown) }()
	go func() { defer wg.Done(); kinds = ec2Sizes(x, shown) }()
	wg.Wait()
	d := x.now.UTC()
	list := []any{}
	for _, i := range shown {
		k, has := kinds[i.typ]
		cpu := i.cpu
		if cpu == 0 && has {
			cpu = k[1]
		}
		mem := 0.0
		if has {
			mem = k[0]
		}
		o := map[string]any{"id": i.id, "ref": i.id, "name": i.name, "state": i.state, "zone": i.zone, "type": i.typ, "cpu": cpu, "mem": mem, "ip4": i.ip4, "ip6": i.ip6, "priv": i.priv, "charge": "postpaid", "expires": 0, "created": i.created, "out": nil}
		if dd, ok := tr[i.id]; ok {
			o["daily"] = dd
			sum, any := 0.0, false
			for _, v := range dd {
				if v != nil {
					any = true
					sum += v.(float64)
				}
			}
			if any {
				o["out"] = sum
			}
		}
		list = append(list, o)
	}
	out := map[string]any{"ok": true, "region": x.region, "captured_at": x.now.Unix(), "year": d.Year(), "month": int(d.Month()), "label": "", "instances": list, "count": len(ins), "more": more}
	if tfail != nil {
		out["traffic_error"] = tfail["error"]
	}
	return out
}

// ── rules ──

// cloudTally: what became of each rule asked for: add[i] is 'added' or
// 'existed', rm[i] 'removed' or 'gone', "" when it was not reached.
func cloudTally(add, rm []string, out map[string]any) map[string]any {
	n := func(l []string, v string) int {
		c := 0
		for _, s := range l {
			if s == v {
				c++
			}
		}
		return c
	}
	if out == nil {
		out = map[string]any{"ok": true}
	}
	out["added"], out["existed"], out["removed"], out["gone"] = n(add, "added"), n(add, "existed"), n(rm, "removed"), n(rm, "gone")
	out["did"] = map[string]any{"add": append([]string{}, add...), "rm": append([]string{}, rm...)}
	return out
}

// cloudFailed: a refusal with what became of each rule as far as it went.
func cloudFailed(f map[string]any, add, rm []string) map[string]any {
	o := map[string]any{"ok": false, "error": f["error"]}
	return cloudTally(add, rm, o)
}

// what a rule lets in, as AWS keeps it: a rule edited in place keeps its ID,
// so a removal names this too; its description is not part of it
var ec2Access = []string{"isEgress", "ipProtocol", "fromPort", "toPort", "cidrIpv4", "cidrIpv6", "prefixListId"}

func ec2Mark(p *axNode) string {
	g := axKid(p, "referencedGroupInfo")
	l := []any{}
	for _, k := range ec2Access {
		l = append(l, axVal(p, k))
	}
	l = append(l, axVal(g, "groupId"), axVal(g, "userId"))
	b, _ := ociJSON(l)
	return sha256Hex(string(b))[:18]
}

var (
	ec2Proto = map[string]string{"tcp": "tcp", "6": "tcp", "udp": "udp", "17": "udp", "icmp": "icmp", "1": "icmp", "icmpv6": "icmp6", "58": "icmp6", "-1": "all"}
	ec2Wire  = map[string]string{"tcp": "tcp", "6": "tcp", "udp": "udp", "17": "udp", "icmp": "icmp", "1": "icmp", "icmpv6": "icmpv6", "58": "icmpv6", "-1": "-1"}
	ec2Add   = map[string]string{"tcp": "tcp", "udp": "udp", "icmp": "icmp", "icmp6": "icmpv6", "all": "-1"}
)

// ec2Port: a port as AWS writes it, and whether it is one.
func ec2Port(s string) (int, bool) {
	if !ec2PortRe.MatchString(s) {
		return 0, false
	}
	n, _ := strconv.Atoi(s)
	return n, true
}

// A rule as the card reads it. tcp and udp from 0 to 65535 are every port;
// ICMP's FromPort and ToPort are its type and code, -1 every one; other
// protocols have no ports. The source is an address block, another security
// group or a prefix list. A security group has no deny, no priority and no
// source ports.
func ec2Shown(p *axNode) map[string]any {
	raw := strings.ToLower(axVal(p, "ipProtocol"))
	proto, ok := ec2Proto[raw]
	if !ok {
		switch {
		case ec2ProtoNumRe.MatchString(raw):
			n, _ := strconv.Atoi(raw)
			proto = "p" + strconv.Itoa(n)
		case ec2ProtoRe.MatchString(raw):
			proto = raw
		default:
			proto = "other"
		}
	}
	var from, to any
	var icmp []any
	if proto == "tcp" || proto == "udp" {
		f, fok := ec2Port(axVal(p, "fromPort"))
		t, tok := ec2Port(axVal(p, "toPort"))
		if fok && f < 0 {
			fok = false
		}
		if tok && t < 0 {
			tok = false
		}
		if (!fok || f == 0) && (!tok || t == 65535) {
			fok, tok = false, false
		}
		if fok {
			from = f
		}
		if tok {
			to = t
		}
	} else if proto == "icmp" || proto == "icmp6" {
		typ, tok := ec2Port(axVal(p, "fromPort"))
		code, cok := ec2Port(axVal(p, "toPort"))
		if tok && typ >= 0 {
			icmp = []any{typ, nil}
			if cok && code >= 0 {
				icmp[1] = code
			}
		}
	}
	v4, v6, g, pl := axVal(p, "cidrIpv4"), axVal(p, "cidrIpv6"), axKid(p, "referencedGroupInfo"), axVal(p, "prefixListId")
	src, kind := "", "other"
	switch {
	case v4 != "" || v6 != "":
		raw := v4
		if raw == "" {
			raw = v6
		}
		src = cloudCIDR(raw)
		if src != "" {
			kind = "cidr"
		} else {
			src = cloudCut(raw, 60)
		}
	case g != nil:
		src, kind = cloudCut(axVal(g, "groupId"), 40), "group"
	case pl != "":
		src, kind = cloudCut(pl, 40), "list"
	}
	o := map[string]any{"ref": "id:" + axVal(p, "securityGroupRuleId") + "~" + ec2Mark(p), "proto": proto, "from": from, "to": to, "src": src, "kind": kind, "note": cloudCut(axVal(p, "description"), 200)}
	if icmp != nil {
		o["icmp"] = icmp
	}
	return o
}

// The inbound rules of some security groups (DescribeSecurityGroupRules with
// a group-id filter, 1,000 a page, at most 3 pages), each with its ID, which
// RevokeSecurityGroupIngress takes. Outbound rules come too and are left out
// here.
func ec2Rules(x *awsX, ids []string) ([]*axNode, bool, map[string]any) {
	raw := []*axNode{}
	token := ""
	for page := 0; page < 3; page++ {
		params := map[string]string{"Filter.1.Name": "group-id", "MaxResults": "1000"}
		for n, id := range ids {
			params["Filter.1.Value."+strconv.Itoa(n+1)] = id
		}
		if token != "" {
			params["NextToken"] = token
		}
		r := x.ec2("DescribeSecurityGroupRules", params)
		if r.fail != nil {
			return nil, false, r.fail
		}
		for _, p := range axItems(r.doc, "securityGroupRuleSet") {
			gid := axVal(p, "groupId")
			in := false
			for _, id := range ids {
				in = in || id == gid
			}
			if axVal(p, "isEgress") == "false" && ec2RuleIDRe.MatchString(axVal(p, "securityGroupRuleId")) && in {
				raw = append(raw, p)
			}
		}
		token = axVal(r.doc, "nextToken")
		if token == "" || len(token) > 8192 {
			break
		}
	}
	return raw, token != "", nil
}

const (
	ec2SetsMax    = 50
	ec2SetsAtCall = 10
)

// Each instance with its security groups (those of the instance and of each
// network interface), each group with its name (DescribeSecurityGroups;
// where it may not be read, the name the instance gives it) and its inbound
// rules. A group whose rules could not be read says why; more: instances or
// groups (past 50) or rules left unread.
func ec2Firewall(x *awsX) map[string]any {
	ins, more, fail := ec2Instances(x)
	if fail != nil {
		return fail
	}
	type set struct {
		o  map[string]any
		of []any
	}
	sets, order := map[string]*set{}, []string{}
	for _, i := range ins {
		for _, id := range i.sets {
			if sets[id] != nil {
				continue
			}
			if len(sets) >= ec2SetsMax {
				more = true
				continue
			}
			sets[id] = &set{o: map[string]any{"id": id, "kind": "sg", "name": i.names[id]}, of: []any{}}
			order = append(order, id)
		}
	}
	machines := []any{}
	for _, i := range ins {
		own := []string{}
		for _, id := range i.sets {
			if s := sets[id]; s != nil {
				own = append(own, id)
				s.of = append(s.of, i.id)
			}
		}
		machines = append(machines, map[string]any{"key": i.id, "name": i.name, "host": i.host, "state": i.state, "shape": i.typ, "ad": i.zone, "ip4": i.ip4, "ip6": i.ip6, "priv": i.priv, "sets": own})
	}
	var fails []map[string]any
	if len(order) > 0 {
		chunks := [][]string{}
		for n := 0; n < len(order); n += ec2SetsAtCall {
			chunks = append(chunks, order[n:min(n+ec2SetsAtCall, len(order))])
		}
		named := map[string]string{"Filter.1.Name": "group-id", "MaxResults": "1000"}
		for n, id := range order {
			named["Filter.1.Value."+strconv.Itoa(n+1)] = id
		}
		type got struct {
			raw  []*axNode
			more bool
			fail map[string]any
		}
		var names awsQ
		gots := make([]got, len(chunks))
		var wg sync.WaitGroup
		wg.Add(1 + len(chunks))
		go func() { defer wg.Done(); names = x.ec2("DescribeSecurityGroups", named) }()
		for n := range chunks {
			go func(n int) {
				defer wg.Done()
				r, m, f := ec2Rules(x, chunks[n])
				gots[n] = got{r, m, f}
			}(n)
		}
		wg.Wait()
		if names.doc != nil {
			for _, g := range axItems(names.doc, "securityGroupInfo") {
				if st := sets[axVal(g, "groupId")]; st != nil {
					if n := cloudCut(axVal(g, "groupName"), 80); n != "" {
						st.o["name"] = n
					}
				}
			}
		}
		for n, c := range chunks {
			r := gots[n]
			if r.fail != nil {
				for _, id := range c {
					sets[id].o["error"] = r.fail["error"]
				}
				fails = append(fails, r.fail)
				continue
			}
			if r.more {
				more = true
			}
			rules := map[string][]any{}
			for _, id := range c {
				rules[id] = []any{}
			}
			for _, p := range r.raw {
				gid := axVal(p, "groupId")
				rules[gid] = append(rules[gid], ec2Shown(p))
			}
			for _, id := range c {
				sets[id].o["rules"] = rules[id]
			}
		}
	}
	list := []any{}
	for _, id := range order {
		s := sets[id]
		s.o["of"] = s.of
		list = append(list, s.o)
	}
	partial := ""
	if len(fails) > 0 {
		partial, _ = fails[0]["error"].(string)
	}
	return map[string]any{"ok": true, "region": x.region, "captured_at": x.now.Unix(), "machines": machines, "sets": list, "partial": partial, "count": len(ins), "more": more}
}

// ec2Want: a rule as AuthorizeSecurityGroupIngress takes it.
type ec2Want struct {
	proto    string
	from, to int
	ports    bool
	cidr     string
	v6       bool
	note     string
}

func (w ec2Want) lets() string {
	s := w.proto + "|"
	if w.proto != "-1" {
		s += strconv.Itoa(w.from) + "/" + strconv.Itoa(w.to)
	}
	return s + "|" + w.cidr
}

// cloudRuleIn: a rule as the card writes it.
type cloudRuleIn struct {
	Proto any `json:"proto"`
	From  any `json:"from"`
	To    any `json:"to"`
	Src   any `json:"src"`
	Note  any `json:"note"`
	Icmp  any `json:"icmp"`
	Prio  any `json:"prio"`
}

func cloudRuleOf(raw json.RawMessage) (cloudRuleIn, bool) {
	var r cloudRuleIn
	t := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(t, "{") {
		return r, false
	}
	dec := json.NewDecoder(strings.NewReader(t))
	dec.UseNumber()
	if dec.Decode(&r) != nil {
		return r, false
	}
	return r, true
}

// jsPlus: +v as JavaScript has it for a card's number (a number, a string of
// one, null as 0), and whether it is a number at all.
func jsPlus(v any) (float64, bool) {
	switch x := v.(type) {
	case nil:
		return 0, true
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	case string:
		t := strings.TrimSpace(x)
		if t == "" {
			return 0, true
		}
		f, err := strconv.ParseFloat(t, 64)
		return f, err == nil
	}
	return jNum(v)
}

// A rule from the card as AuthorizeSecurityGroupIngress takes it: an
// IpPermission with one address range, or none when it is not one this card
// makes. No ports named on tcp or udp is every port, 0 to 65535; ICMP is
// every type and code (-1, -1) unless icmp names one; all is IpProtocol -1.
// ICMP goes with IPv4 and ICMPv6 with IPv6. A description takes only some
// characters: any other is written as a space.
func ec2Rule(raw json.RawMessage) (ec2Want, bool) {
	x, ok := cloudRuleOf(raw)
	if !ok {
		return ec2Want{}, false
	}
	pn, _ := x.Proto.(string)
	P, ok := ec2Add[pn]
	if !ok {
		return ec2Want{}, false
	}
	s, _ := x.Src.(string)
	src := cloudCIDR(s)
	v6 := strings.Contains(src, ":")
	if src == "" || (pn == "icmp" && v6) || (pn == "icmp6" && !v6) {
		return ec2Want{}, false
	}
	w := ec2Want{proto: P, cidr: src, v6: v6}
	switch pn {
	case "tcp", "udp":
		w.ports = true
		if x.From == nil && x.To == nil {
			w.from, w.to = 0, 65535
		} else {
			f, fok := jsPlus(x.From)
			t, tok := jsPlus(x.To)
			if !fok || !tok || f != math.Trunc(f) || t != math.Trunc(t) || f < 1 || t < f || t > 65535 {
				return ec2Want{}, false
			}
			w.from, w.to = int(f), int(t)
		}
	case "icmp", "icmp6":
		w.ports = true
		var l []any
		if x.Icmp != nil {
			a, isArr := x.Icmp.([]any)
			if !isArr {
				return ec2Want{}, false
			}
			l = a
		}
		typ, code := -1.0, -1.0
		tok, cok := true, true
		if len(l) > 0 && l[0] != nil {
			typ, tok = jsPlus(l[0])
		}
		if len(l) > 1 && l[1] != nil {
			code, cok = jsPlus(l[1])
		}
		if !tok || !cok || typ != math.Trunc(typ) || code != math.Trunc(code) || typ < -1 || typ > 255 || code < -1 || code > 255 || (typ == -1 && code != -1) {
			return ec2Want{}, false
		}
		w.from, w.to = int(typ), int(code)
	}
	if n, isStr := x.Note.(string); isStr {
		n = strings.TrimSpace(ec2SpacesRe.ReplaceAllString(ec2NoteRe.ReplaceAllString(n, " "), " "))
		if len(n) > 200 {
			n = n[:200]
		}
		w.note = n
	}
	return w, true
}

// ec2Held: what a rule lets in, in the terms ec2Rule writes; "" for a rule
// whose source is no address range.
func ec2Held(p *axNode) string {
	P, ok := ec2Wire[strings.ToLower(axVal(p, "ipProtocol"))]
	src := axVal(p, "cidrIpv4")
	if src == "" {
		src = axVal(p, "cidrIpv6")
	}
	src = cloudCIDR(src)
	if !ok || src == "" {
		return ""
	}
	s := P + "|"
	if P != "-1" {
		s += ec2PortText(axVal(p, "fromPort")) + "/" + ec2PortText(axVal(p, "toPort"))
	}
	return s + "|" + src
}

// ec2PortText: a port as the site's held() wrote it: the number, or null.
func ec2PortText(s string) string {
	if n, ok := ec2Port(s); ok {
		return strconv.Itoa(n)
	}
	return "null"
}

// Rules added to one security group and others taken from it: { ok, added,
// existed, removed, gone, did } or a refusal (with did, as far as it went,
// once something was written). A rule to be taken is named by its ID and
// what it let in when it was read: one changed in place since is not taken,
// and nothing is written (changed). New rules are added in one request, old
// ones taken by their IDs in another.
func ec2Change(x *awsX, set, kind string, add []json.RawMessage, remove []string) map[string]any {
	if kind != "sg" || !ec2SGRe.MatchString(set) || len(add)+len(remove) < 1 || len(add) > 50 || len(remove) > 50 {
		return cloudFail("bad-request")
	}
	want := make([]ec2Want, len(add))
	for i, a := range add {
		w, ok := ec2Rule(a)
		if !ok {
			return cloudFail("bad-rule")
		}
		want[i] = w
	}
	named := make([][]string, len(remove))
	for i, r := range remove {
		m := ec2RefRe.FindStringSubmatch(r)
		if m == nil {
			return cloudFail("bad-request")
		}
		named[i] = m
	}
	cur, more, fail := ec2Rules(x, []string{set})
	if fail != nil {
		return fail
	}
	// more rules than were read: what the group holds is not known well
	// enough to change it
	if more {
		return cloudFail("refused")
	}
	didAdd, didRm := make([]string, len(want)), make([]string, len(remove))
	type here struct {
		i  int
		id string
		p  *axNode
	}
	heres := []here{}
	for i, nm := range named {
		var p *axNode
		for _, r := range cur {
			if axVal(r, "securityGroupRuleId") == nm[1] {
				p = r
				break
			}
		}
		dup := false
		for _, h := range heres {
			dup = dup || h.id == nm[1]
		}
		if p == nil || dup {
			didRm[i] = "gone"
			continue
		}
		if ec2Mark(p) != nm[2] {
			return cloudFail("changed")
		}
		heres = append(heres, here{i, nm[1], p})
	}
	// a rule taken away and the same let back in, in one request, is not a
	// change this makes
	for _, w := range want {
		for _, h := range heres {
			if ec2Held(h.p) == w.lets() {
				return cloudFail("bad-request")
			}
		}
	}
	type fresh struct {
		i int
		w ec2Want
	}
	fr := []fresh{}
	for i, w := range want {
		there := false
		for _, p := range cur {
			there = there || ec2Held(p) == w.lets()
		}
		for _, f := range fr {
			there = there || f.w.lets() == w.lets()
		}
		if there {
			didAdd[i] = "existed"
		} else {
			fr = append(fr, fresh{i, w})
		}
	}
	// what is added first: a source moved to a new address keeps its way in
	// until the old one goes
	if len(fr) > 0 {
		params := map[string]string{"GroupId": set}
		for n, f := range fr {
			k := "IpPermissions." + strconv.Itoa(n+1) + "."
			rng := k + "IpRanges.1."
			if f.w.v6 {
				rng = k + "Ipv6Ranges.1."
			}
			params[k+"IpProtocol"] = f.w.proto
			if f.w.ports {
				params[k+"FromPort"] = strconv.Itoa(f.w.from)
				params[k+"ToPort"] = strconv.Itoa(f.w.to)
			}
			if f.w.v6 {
				params[rng+"CidrIpv6"] = f.w.cidr
			} else {
				params[rng+"CidrIp"] = f.w.cidr
			}
			if f.w.note != "" {
				params[rng+"Description"] = f.w.note
			}
		}
		a := x.ec2("AuthorizeSecurityGroupIngress", params)
		if a.fail != nil {
			return cloudFailed(a.fail, didAdd, didRm)
		}
		if axVal(a.doc, "return") == "false" {
			return cloudFailed(cloudFail("refused"), didAdd, didRm)
		}
		for _, f := range fr {
			didAdd[f.i] = "added"
		}
	}
	if len(heres) > 0 {
		params := map[string]string{"GroupId": set}
		for n, h := range heres {
			params["SecurityGroupRuleId."+strconv.Itoa(n+1)] = h.id
		}
		d := x.ec2("RevokeSecurityGroupIngress", params)
		if d.fail != nil {
			return cloudFailed(d.fail, didAdd, didRm)
		}
		if axVal(d.doc, "return") == "false" {
			return cloudFailed(cloudFail("refused"), didAdd, didRm)
		}
		for _, h := range heres {
			didRm[h.i] = "removed"
		}
	}
	return cloudTally(didAdd, didRm, nil)
}

// ── one instance: what its card shows when it is opened, and an action asked of it ──

const ec2VolumesMax = 40

// A refusal of a call about one instance, as the card is told it: an ID EC2
// does not know is gone; its state not allowing what was asked is a
// conflict; any other the refusal's own kind.
func ec2About(r awsQ) map[string]any {
	switch r.code {
	case "InvalidInstanceID.NotFound":
		return cloudFail("gone")
	case "InvalidInstanceID.Malformed":
		return cloudFail("bad-request")
	case "IncorrectInstanceState", "IncorrectState", "IncorrectSpotRequestState":
		return cloudFail("conflict")
	}
	return r.fail
}

// Its last 24 hours, an hour at a time, from GetMetricData: each measure at
// Period 3600 from the start of the hour 23 hours before this one to now.
//
//	cpu, cpu_max    AWS/EC2 CPUUtilization, the hour's Average and Maximum
//	mem             CWAgent mem_used_percent, where the CloudWatch agent
//	                publishes it with the InstanceId dimension alone
//	net_in, net_out AWS/EC2 NetworkIn and NetworkOut, their Sum
//	disk_r, disk_w  the Sum of AWS/EBS VolumeReadBytes and VolumeWriteBytes
//	                of each EBS volume attached to it, and of AWS/EC2
//	                DiskReadBytes and DiskWriteBytes, added up for the hour
//
// CloudWatch may split its answer into pages; two are read at most. A query
// not Complete after them, Forbidden or InternalError on a page, or not
// answered at all, leaves out what it was for rather than show it short,
// and error says so.
func ec2Readings(x *awsX, id string, vols []string) (map[string]any, string) {
	const hour = int64(3600000)
	from := (x.now.UnixMilli()/hour)*hour - 23*hour
	type mq struct{ id, ns, name, dim, value, stat string }
	q := []mq{
		{"cpu", "AWS/EC2", "CPUUtilization", "InstanceId", id, "Average"}, {"cpu_max", "AWS/EC2", "CPUUtilization", "InstanceId", id, "Maximum"},
		{"mem", "CWAgent", "mem_used_percent", "InstanceId", id, "Average"},
		{"net_in", "AWS/EC2", "NetworkIn", "InstanceId", id, "Sum"}, {"net_out", "AWS/EC2", "NetworkOut", "InstanceId", id, "Sum"},
	}
	disk := len(vols) <= ec2VolumesMax
	if disk {
		q = append(q, mq{"sr", "AWS/EC2", "DiskReadBytes", "InstanceId", id, "Sum"}, mq{"sw", "AWS/EC2", "DiskWriteBytes", "InstanceId", id, "Sum"})
		for n, v := range vols {
			q = append(q, mq{"vr" + strconv.Itoa(n), "AWS/EBS", "VolumeReadBytes", "VolumeId", v, "Sum"}, mq{"vw" + strconv.Itoa(n), "AWS/EBS", "VolumeWriteBytes", "VolumeId", v, "Sum"})
		}
	}
	params := map[string]string{"StartTime": cloudISO(time.UnixMilli(from)), "EndTime": cloudISO(x.now)}
	asked := map[string]bool{}
	for n, m := range q {
		k := "MetricDataQueries.member." + strconv.Itoa(n+1) + "."
		mm := k + "MetricStat.Metric."
		params[k+"Id"] = m.id
		params[mm+"Namespace"] = m.ns
		params[mm+"MetricName"] = m.name
		params[mm+"Dimensions.member.1.Name"] = m.dim
		params[mm+"Dimensions.member.1.Value"] = m.value
		params[k+"MetricStat.Period"] = "3600"
		params[k+"MetricStat.Stat"] = m.stat
		asked[m.id] = true
	}
	got, said := map[string][]*float64{}, map[string]string{}
	token, late := "", ""
	for page := 0; page < 2; page++ {
		p := params
		if token != "" {
			p = map[string]string{}
			for k, v := range params {
				p[k] = v
			}
			p["NextToken"] = token
		}
		r := x.calmQ("monitoring", "GetMetricData", p)
		if r.fail != nil {
			if page == 0 {
				return map[string]any{}, r.fail["error"].(string)
			}
			late = r.fail["error"].(string)
			break
		}
		if res := axFind(r.doc, "MetricDataResults"); res != nil {
			for _, m := range axKids(res, "member") {
				qid, status := axVal(m, "Id"), axVal(m, "StatusCode")
				was := said[qid]
				if !asked[qid] || was == "Forbidden" || was == "InternalError" {
					continue
				}
				said[qid] = status
				if status == "Forbidden" || status == "InternalError" {
					continue
				}
				list := got[qid]
				if list == nil {
					list = make([]*float64, 24)
				}
				t, v := axKids(axKid(m, "Timestamps"), "member"), axKids(axKid(m, "Values"), "member")
				for j := 0; j < len(t) && j < len(v); j++ {
					ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(t[j].t))
					if err != nil {
						continue
					}
					at := int(math.Floor(float64(ts.UnixMilli()-from) / float64(hour)))
					n, err := strconv.ParseFloat(strings.TrimSpace(v[j].t), 64)
					if at >= 0 && at < 24 && err == nil && !math.IsInf(n, 0) && !math.IsNaN(n) {
						nn := n
						list[at] = &nn
					}
				}
				got[qid] = list
			}
		}
		token = axVal(axKid(r.doc, "GetMetricDataResult"), "NextToken")
		pending := false
		for qid := range asked {
			if s, ok := said[qid]; !ok || s == "PartialData" {
				pending = true
			}
		}
		if token == "" || !pending {
			break
		}
	}
	// a query not answered in full is left out, not shown short
	short, forbidden := 0, false
	for _, m := range q {
		if said[m.id] != "Complete" {
			short++
			forbidden = forbidden || said[m.id] == "Forbidden"
			delete(got, m.id)
		}
	}
	errText := ""
	if short > 0 {
		switch {
		case forbidden:
			errText = "no-access"
		case late != "":
			errText = late
		default:
			errText = "refused"
		}
	}
	tenth := func(v float64) any { return math.Round(v*10) / 10 }
	bytes := func(v float64) any { return math.Max(0, math.Round(v)) }
	series := map[string]any{"from": from / 1000, "step": 3600}
	put := func(key, qid string, f func(float64) any) bool {
		l := got[qid]
		if l == nil {
			return false
		}
		o := make([]any, 24)
		any := false
		for i, v := range l {
			if v != nil {
				o[i] = f(*v)
				any = true
			}
		}
		series[key] = o
		return any
	}
	put("cpu", "cpu", tenth)
	put("cpu_max", "cpu_max", tenth)
	if has := put("mem", "mem", tenth); !has {
		delete(series, "mem")
	}
	put("net_in", "net_in", bytes)
	put("net_out", "net_out", bytes)
	if disk {
		for _, d := range [][3]string{{"disk_r", "sr", "vr"}, {"disk_w", "sw", "vw"}} {
			parts := [][]*float64{got[d[1]]}
			for n := range vols {
				parts = append(parts, got[d[2]+strconv.Itoa(n)])
			}
			whole := true
			for _, l := range parts {
				whole = whole && l != nil
			}
			if !whole {
				continue
			}
			o := make([]any, 24)
			for h := 0; h < 24; h++ {
				sum, any := 0.0, false
				for _, l := range parts {
					if l[h] != nil {
						any = true
						sum += *l[h]
					}
				}
				if any {
					o[h] = bytes(sum)
				}
			}
			series[d[0]] = o
		}
	}
	return series, errText
}

// One instance, opened on its card: { ok, captured_at, ref, name, state,
// actions, info, series[, series_error] } or a refusal (gone: EC2 knows no
// such instance, or it was terminated). info: os (its image's name, else its
// platform as EC2 names it for billing), arch, host (its private DNS name
// where its name is something else), net (its VPC's ID), disks (its EBS
// volumes by device name, their size in GiB, volume type, boot for the root
// device), tags, protect (termination protection). actions: start when
// stopped; stop, reboot and poweroff when running, reboot alone for an
// instance store-backed one; poweroff while it is stopping.
func ec2Detail(x *awsX, ref string) map[string]any {
	if !ec2InstanceRe.MatchString(ref) {
		return cloudFail("bad-request")
	}
	r := x.ec2("DescribeInstances", map[string]string{"InstanceId.1": ref})
	if r.fail != nil {
		return ec2About(r)
	}
	var n *axNode
	for _, rv := range axItems(r.doc, "reservationSet") {
		for _, m := range axItems(rv, "instancesSet") {
			if axVal(m, "instanceId") == ref {
				n = m
			}
		}
	}
	var i *ec2Inst
	if n != nil {
		i = ec2Instance(n)
	}
	if i == nil {
		return cloudFail("gone")
	}
	type mapping struct{ dev, vol string }
	maps := []mapping{}
	for _, b := range axItems(n, "blockDeviceMapping") {
		vol := axVal(axKid(b, "ebs"), "volumeId")
		dup := false
		for _, m := range maps {
			dup = dup || m.vol == vol
		}
		if ec2VolumeRe.MatchString(vol) && !dup {
			maps = append(maps, mapping{cloudCut(axVal(b, "deviceName"), 64), vol})
		}
	}
	vols := []string{}
	for _, m := range maps {
		vols = append(vols, m.vol)
	}
	told := maps[:min(ec2VolumesMax, len(maps))]
	image := axVal(n, "imageId")
	var (
		vs, im, at awsQ
		series     map[string]any
		serr       string
		wg         sync.WaitGroup
	)
	wg.Add(4)
	go func() {
		defer wg.Done()
		if len(told) > 0 {
			p := map[string]string{}
			for k, m := range told {
				p["VolumeId."+strconv.Itoa(k+1)] = m.vol
			}
			vs = x.ec2("DescribeVolumes", p)
		}
	}()
	go func() {
		defer wg.Done()
		if ec2ImageRe.MatchString(image) {
			im = x.ec2("DescribeImages", map[string]string{"ImageId.1": image, "IncludeDeprecated": "true", "IncludeDisabled": "true"})
		}
	}()
	go func() {
		defer wg.Done()
		at = x.ec2("DescribeInstanceAttribute", map[string]string{"InstanceId": ref, "Attribute": "disableApiTermination"})
	}()
	go func() { defer wg.Done(); series, serr = ec2Readings(x, ref, vols) }()
	wg.Wait()
	info := map[string]any{}
	var img *axNode
	if im.doc != nil {
		for _, m := range axItems(im.doc, "imagesSet") {
			if axVal(m, "imageId") == image {
				img = m
				break
			}
		}
	}
	os := ""
	if img != nil {
		os = cloudCut(axVal(img, "name"), 128)
	}
	if os == "" {
		os = cloudCut(axVal(n, "platformDetails"), 80)
	}
	if os != "" {
		info["os"] = os
	}
	if arch := cloudCut(axVal(n, "architecture"), 20); arch != "" {
		info["arch"] = arch
	}
	if i.host != "" && i.host != i.name {
		info["host"] = i.host
	}
	if vpc := cloudCut(axVal(n, "vpcId"), 40); vpc != "" {
		info["net"] = vpc
	}
	sized := map[string]*axNode{}
	if vs.doc != nil {
		for _, v := range axItems(vs.doc, "volumeSet") {
			sized[axVal(v, "volumeId")] = v
		}
	}
	root := axVal(n, "rootDeviceName")
	if len(told) > 0 {
		disks := []any{}
		for _, m := range told {
			name := m.dev
			if name == "" {
				name = m.vol
			}
			d := map[string]any{"name": name}
			if v := sized[m.vol]; v != nil {
				if gb := cloudFin(axVal(v, "size")); gb > 0 {
					d["gb"] = gb
				}
				if kind := cloudCut(axVal(v, "volumeType"), 20); kind != "" {
					d["kind"] = kind
				}
			}
			d["boot"] = root != "" && m.dev == root
			disks = append(disks, d)
		}
		info["disks"] = disks
	}
	tags := []string{}
	for k, t := range axItems(n, "tagSet") {
		if k >= 50 {
			break
		}
		key, v := cloudCut(axVal(t, "key"), 128), cloudCut(axVal(t, "value"), 256)
		switch {
		case key != "" && v != "":
			tags = append(tags, key+"="+v)
		case key != "":
			tags = append(tags, key)
		}
	}
	if len(tags) > 0 {
		info["tags"] = tags
	}
	if at.doc != nil {
		if g := axVal(axKid(at.doc, "disableApiTermination"), "value"); g == "true" || g == "false" {
			info["protect"] = g == "true"
		}
	}
	stops := axVal(n, "rootDeviceType") != "instance-store"
	actions := []string{}
	switch {
	case i.state == "running" && stops:
		actions = []string{"stop", "reboot", "poweroff"}
	case i.state == "running":
		actions = []string{"reboot"}
	case i.state == "stopped":
		actions = []string{"start"}
	case i.state == "stopping":
		actions = []string{"poweroff"}
	}
	out := map[string]any{"ok": true, "captured_at": x.now.Unix(), "ref": ref, "name": i.name, "state": i.state, "actions": actions, "info": info, "series": series}
	if serr != "" {
		out["series_error"] = serr
	}
	return out
}

// What each action asks of EC2: start StartInstances; stop StopInstances,
// which shuts the OS down first; poweroff StopInstances with SkipOsShutdown
// and Force, stopped at once; reboot RebootInstances. EC2 has no reset of
// its own.
var ec2Switch = map[string][2]any{
	"start":    {"StartInstances", map[string]string{}},
	"stop":     {"StopInstances", map[string]string{}},
	"poweroff": {"StopInstances", map[string]string{"Force": "true", "SkipOsShutdown": "true"}},
	"reboot":   {"RebootInstances", map[string]string{}},
}

// An action asked of one instance: { ok: true, state } once EC2 has taken
// it (the state StartInstances or StopInstances says it went into; "" for a
// reboot), or a refusal: gone, conflict, bad-request.
func ec2Power(x *awsX, ref, action string) map[string]any {
	how, ok := ec2Switch[action]
	if !ok || !ec2InstanceRe.MatchString(ref) {
		return cloudFail("bad-request")
	}
	params := map[string]string{"InstanceId.1": ref}
	for k, v := range how[1].(map[string]string) {
		params[k] = v
	}
	r := x.ec2(how[0].(string), params)
	if r.fail != nil {
		return ec2About(r)
	}
	if axVal(r.doc, "return") == "false" {
		return cloudFail("refused")
	}
	state := ""
	for _, m := range axItems(r.doc, "instancesSet") {
		if axVal(m, "instanceId") == ref {
			state = strings.ToLower(cloudCut(axVal(axKid(m, "currentState"), "name"), 20))
			break
		}
	}
	return map[string]any{"ok": true, "state": state}
}
