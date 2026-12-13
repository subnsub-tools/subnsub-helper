package main

// ── What else an AWS account has (cloud_aws.go) ──
//
// As functions/_lib/awslist.js answered. One kind of thing is asked for at a
// time (what), over the regions open to the account:
//
//   vol   volumes (Amazon EBS), each with how many snapshots it has and the
//         latest, and the snapshots a region has
//   net   Elastic IP addresses and NAT gateways
//   elb   load balancers, with how many of their targets are healthy
//   rds   databases (RDS, Aurora, DocumentDB, Neptune), with their storage,
//         CPU and connections
//   s3    buckets, with what is stored in each
//   dom   Route 53's hosted zones and registered domains, and Certificate
//         Manager's certificates
//   cdn   CloudFront's distributions, with what they have sent this month
//   alm   CloudWatch's alarms
//   lsx   Lightsail's disks, static IPs, snapshots, databases, load balancers
//         and alarms
//   lsb   Lightsail's buckets, DNS zones, distributions and certificates
//
// Nothing here changes anything. CloudWatch is asked with ListMetrics,
// DescribeAlarms and GetMetricStatistics, within its free requests, never
// with GetMetricData. An answer sends at most 48 requests (as the site's
// server could), six of them second tries, and begins none after 45 seconds;
// where they run out, rest says what to ask next, and the card asks again.
//
// → { ok, what, captured_at, regions, lists, rest? } or a refusal. lists:
// by kind, { items, more, missed } or { error }. What was not told, or not
// read yet, is null. Times are in seconds, sizes in bytes unless named gb.

import (
	"context"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	alRoom     = 48
	alRedo     = 6
	alSpare    = 4
	alAtOnce   = 6
	alCallMS   = 8 * time.Second
	alAllMS    = 45 * time.Second
	alPages    = 5
	alShown    = 500
	alHold     = 10
	alID       = 255
	alGB       = 1073741824.0
	alDay      = int64(86400000)
	alArnField = "\x00arn"
)

var (
	alOff     = map[string]bool{"bad-key": true, "no-access": true, "not-open": true}
	alCounted = map[string]bool{"healthy": true, "unhealthy": true, "initial": true, "unused": true}
	alAcctRe  = regexp.MustCompile(`^\d{12}$`)
	alFnRe    = regexp.MustCompile(`^(?:function:|loadbalancer/app/)`)
	alBytesRe = regexp.MustCompile(`Bytes|(?:Space|Memory|Storage|SwapUsage|DiskUsage)$|^Network(?:In|Out)$`)
	alUtilRe  = regexp.MustCompile(`^(?:CPU|Memory)Utilization$`)
	alCounts  = map[string]bool{"AWS/RDS": true, "AWS/DocDB": true, "AWS/Neptune": true, "AWS/ElastiCache": true, "AWS/EC2": true, "AWS/EBS": true, "AWS/EFS": true, "AWS/S3": true, "AWS/ApplicationELB": true, "AWS/NetworkELB": true, "AWS/ELB": true, "AWS/NATGateway": true}
	alNoLogs  = map[string]bool{"me-central-1": true, "me-south-1": true}
	alKeys    = []any{"RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"}
	alOF      = map[string]string{"docdb": "AWS/DocDB", "neptune": "AWS/Neptune"}
	alShared  = regexp.MustCompile(`^(?:aurora|docdb|neptune)`)
)

type alItem = map[string]any

// alList: one kind's list, or why it could not be read.
type alList struct {
	err    string
	items  []alItem
	more   []string
	missed []string
}

func (l *alList) out() map[string]any {
	if l.err != "" {
		return map[string]any{"error": l.err}
	}
	items := make([]any, len(l.items))
	for i, it := range l.items {
		delete(it, alArnField)
		items[i] = it
	}
	return map[string]any{"items": items, "more": cloudOrEmpty(l.more), "missed": cloudOrEmpty(l.missed)}
}

func cloudOrEmpty(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// alDesk: what one answer has to spend. ask makes a call and, where AWS
// throttles it, once more a little later; with no request or no time left it
// answers without asking. What a key may not do (key: the name of the call)
// is asked once. sure: the regions are those the card found open to the key.
type alDesk struct {
	mu   sync.Mutex
	ctx  context.Context
	key  awsKey
	now  time.Time
	sure bool
	left int
	redo int
	t0   time.Time
	shut map[string]bool
}

type alR struct {
	doc  *axNode
	data map[string]any
	rows []alItem
	next string
	fail map[string]any
}

func (B *alDesk) at(region string) *awsX { return awsAt(B.ctx, B.key, region, B.now, alCallMS) }

func (B *alDesk) lefts() int {
	B.mu.Lock()
	defer B.mu.Unlock()
	return B.left
}

func (B *alDesk) ask(x *awsX, call func(*awsX) alR, key string) alR {
	B.mu.Lock()
	if key != "" && B.shut[key] {
		B.mu.Unlock()
		return alR{fail: cloudFail("no-access")}
	}
	if B.left <= 0 || time.Since(B.t0) > alAllMS {
		B.mu.Unlock()
		return alR{fail: cloudFail("unreachable")}
	}
	B.left--
	B.mu.Unlock()
	r := call(x)
	if r.fail != nil && r.fail["error"] == "rate-limited" {
		B.mu.Lock()
		again := B.redo > 0 && B.left > 0
		if again {
			B.redo--
			B.left--
		}
		B.mu.Unlock()
		if again {
			cloudPause(x.ctx, x.wait)
			r = call(x)
		}
	}
	if key != "" && r.fail != nil && r.fail["error"] == "no-access" {
		B.mu.Lock()
		B.shut[key] = true
		B.mu.Unlock()
	}
	return r
}

// set changes items under the desk's lock: the reads that fill them in run
// side by side.
func (B *alDesk) set(f func()) {
	B.mu.Lock()
	defer B.mu.Unlock()
	f()
}

type alAsk struct {
	kind string
	fn   func(x *awsX, token string) alR
}

// Lists read region by region. The first region is asked first: a key
// us-east-1, which no account can turn off, does not take is asked nothing
// more; and where it is not known which regions are open to the key, a list
// it may not read there is asked for nowhere else. The pages after a
// region's first are read with what is left. → lists; full: by kind, the
// regions read to the end. hold: the requests left for what is read of each
// thing besides.
func alOver(B *alDesk, regions []string, asks []alAsk, hold int) (map[string]*alList, map[string]map[string]bool) {
	type st struct {
		rows     []alItem
		next     string
		fail     map[string]any
		cut, put bool
	}
	lists, full := map[string]*alList{}, map[string]map[string]bool{}
	if len(regions) == 0 {
		for _, a := range asks {
			lists[a.kind] = &alList{items: []alItem{}, more: []string{}, missed: []string{}}
			full[a.kind] = map[string]bool{}
		}
		return lists, full
	}
	s := map[string][]*st{}
	for _, a := range asks {
		l := make([]*st, len(regions))
		for i := range l {
			l[i] = &st{rows: []alItem{}}
		}
		s[a.kind] = l
	}
	type job struct {
		a alAsk
		i int
	}
	one := func(j job) {
		c := s[j.a.kind][j.i]
		B.mu.Lock()
		token := c.next
		B.mu.Unlock()
		r := B.ask(B.at(regions[j.i]), func(x *awsX) alR { return j.a.fn(x, token) }, "")
		B.mu.Lock()
		defer B.mu.Unlock()
		c.put = true
		switch {
		case r.fail == nil:
			c.rows = append(c.rows, r.rows...)
			c.next = ""
			if len(r.next) <= 8192 {
				c.next = r.next
			}
		case c.next != "":
			c.cut, c.next = true, ""
		default:
			c.fail = r.fail
		}
	}
	run := func(jobs []job) { cloudEach(alAtOnce, len(jobs), func(i int) { one(jobs[i]) }) }
	first := []job{}
	for _, a := range asks {
		first = append(first, job{a, 0})
	}
	run(first)
	said := func(k string) string {
		if f := s[k][0].fail; f != nil {
			return f["error"].(string)
		}
		return ""
	}
	allBad := regions[0] == "us-east-1"
	for _, a := range asks {
		allBad = allBad && said(a.kind) == "bad-key"
	}
	if !allBad {
		others := []job{}
		for i := 1; i < len(regions); i++ {
			for _, a := range asks {
				if B.sure || said(a.kind) != "no-access" {
					others = append(others, job{a, i})
				}
			}
		}
		run(others)
	}
	for page := 1; page < alPages; page++ {
		on := []job{}
		for _, a := range asks {
			for i := range regions {
				if s[a.kind][i].next != "" {
					on = append(on, job{a, i})
				}
			}
		}
		on = on[:min(len(on), max(0, B.lefts()-alSpare-hold))]
		if len(on) == 0 {
			break
		}
		run(on)
	}
	for _, a := range asks {
		l := s[a.kind]
		f := map[string]bool{}
		errs, put := []string{}, 0
		for i, c := range l {
			if c.put {
				put++
				if c.fail != nil {
					errs = append(errs, c.fail["error"].(string))
				}
			}
			if c.put && c.fail == nil && c.next == "" && !c.cut {
				f[regions[i]] = true
			}
		}
		full[a.kind] = f
		if len(errs) == put {
			e := ""
			for _, x := range errs {
				if !alOff[x] {
					e = x
					break
				}
			}
			if e == "" {
				for _, x := range errs {
					if x != "bad-key" {
						e = x
						break
					}
				}
			}
			if e == "" && len(errs) > 0 {
				e = errs[0]
			}
			if e == "" {
				e = "refused"
			}
			lists[a.kind] = &alList{err: e}
			continue
		}
		o := &alList{items: []alItem{}, more: []string{}, missed: []string{}}
		for i, c := range l {
			o.items = append(o.items, c.rows...)
			if c.next != "" || c.cut {
				o.more = append(o.more, regions[i])
			}
			if c.fail != nil && !alOff[c.fail["error"].(string)] {
				o.missed = append(o.missed, regions[i])
			}
		}
		lists[a.kind] = o
	}
	return lists, full
}

func alRegionsOf(l []alItem) []string {
	out := []string{}
	for _, i := range l {
		cloudKeep(&out, jStr(i["region"]))
		if i["region"] == "" {
			found := false
			for _, r := range out {
				found = found || r == ""
			}
			if !found {
				out = append(out, "")
			}
		}
	}
	return out
}

func alUnion(a, b []string) []string {
	out := append([]string{}, a...)
	for _, s := range b {
		has := false
		for _, t := range out {
			has = has || t == s
		}
		if !has {
			out = append(out, s)
		}
	}
	return out
}

// alShort: a list's first 500 things; the regions of the rest are more.
func alShort(l *alList) []alItem {
	if l.err != "" {
		return []alItem{}
	}
	if len(l.items) > alShown {
		cut := l.items[alShown:]
		l.items = l.items[:alShown]
		l.more = alUnion(l.more, alRegionsOf(cut))
	}
	return l.items
}

// alUnit: what is read one thing at a time: how many requests it takes, and
// the reading.
type alUnit struct {
	n   int
	go_ func()
}

// What is read one thing at a time, in order, from the from-th on, as far as
// the requests go (one is not begun without all it takes). → the first that
// was not read, where the next answer goes on; -1 when all were.
func alSpend(B *alDesk, units []alUnit, from int) int {
	B.mu.Lock()
	left := B.left - min(alSpare, B.redo)
	B.mu.Unlock()
	i := min(from, len(units))
	todo := []alUnit{}
	for ; i < len(units) && units[i].n <= left; i++ {
		left -= units[i].n
		todo = append(todo, units[i])
	}
	most := 1
	for _, u := range todo {
		most = max(most, u.n)
	}
	cloudEach(max(1, alAtOnce/most), len(todo), func(k int) { todo[k].go_() })
	if i < len(units) {
		return i
	}
	return -1
}

func alNext(regions []string, i int) map[string]any {
	if i < 0 {
		return nil
	}
	o := map[string]any{"from": i}
	if regions != nil {
		o["regions"] = regions
	}
	return o
}

// alWalk: the same a region at a time, in their order: plan(region) gives the
// things to read there, nil when the requests did not go that far.
func alWalk(B *alDesk, regions []string, from int, plan func(g string) []alUnit) map[string]any {
	for r := range regions {
		at := 0
		if r == 0 {
			at = from
		}
		var units []alUnit
		planned := false
		if B.lefts() > alSpare {
			units = plan(regions[r])
			planned = units != nil
		}
		i := at
		if planned {
			i = alSpend(B, units, at)
		}
		if i >= 0 {
			return map[string]any{"regions": append([]string{}, regions[r:]...), "from": i}
		}
	}
	return nil
}

// ── the figures ──

type alPoint struct {
	t int64
	v float64
}

// alFigure: an answer's figure, and whether it has one.
func alFigure(v any) (float64, bool) {
	if s, ok := v.(string); ok {
		f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		return f, err == nil && !math.IsInf(f, 0) && !math.IsNaN(f)
	}
	return jNum(v)
}

func alPoints(l [][2]any) []alPoint {
	out := []alPoint{}
	for _, p := range l {
		t, _ := p[0].(int64)
		v, ok := alFigure(p[1])
		if t > 0 && ok {
			out = append(out, alPoint{t, v})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].t < out[j].t })
	return out
}

func alLatest(l []alPoint) (float64, bool) {
	if len(l) == 0 {
		return 0, false
	}
	return l[len(l)-1].v, true
}

func alTotal(l []alPoint, ok bool) any {
	if !ok {
		return nil
	}
	s := 0.0
	for _, p := range l {
		s += p.v
	}
	return math.Round(s)
}

type alDim struct{ name, value string }

// One of CloudWatch's metrics from since on, the latest last, or not told
// (false): GetMetricStatistics through the Query API.
func alMetric(B *alDesk, region, ns, name string, dims []alDim, stat string, period int, since int64) ([]alPoint, bool) {
	p := map[string]string{"Namespace": ns, "MetricName": name, "StartTime": alISO(since), "EndTime": alISO(B.now.UnixMilli()), "Period": strconv.Itoa(period), "Statistics.member.1": stat}
	for i, d := range dims {
		p["Dimensions.member."+strconv.Itoa(i+1)+".Name"] = d.name
		p["Dimensions.member."+strconv.Itoa(i+1)+".Value"] = d.value
	}
	r := B.ask(B.at(region), func(x *awsX) alR {
		q := x.query("monitoring", "GetMetricStatistics", p)
		return alR{doc: q.doc, fail: q.fail}
	}, "metric")
	if r.fail != nil {
		return nil, false
	}
	l := [][2]any{}
	for _, m := range axKids(axFind(r.doc, "Datapoints"), "member") {
		l = append(l, [2]any{cloudWhen(axVal(m, "Timestamp")), axVal(m, stat)})
	}
	return alPoints(l), true
}

func alISO(ms int64) string { return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05") + "Z" }

func alStr(v any, n int) string { return cloudCut(jStr(v), n) }
func alSec(v any) int64         { return int64(math.Floor(jFin(v))) }

func alTagged(n *axNode) string {
	for _, t := range axItems(n, "tagSet") {
		if axVal(t, "key") == "Name" {
			return cloudCut(axVal(t, "value"), 80)
		}
	}
	return ""
}

func alObjs(v any) []map[string]any {
	out := []map[string]any{}
	for _, o := range jArr(v) {
		if m := jObj(o); m != nil {
			out = append(out, m)
		}
	}
	return out
}

func alPage(params map[string]string, k, token string) map[string]string {
	if token != "" {
		params[k] = token
	}
	return params
}

func alQ(q awsQ) alR { return alR{doc: q.doc, fail: q.fail} }

// ── volumes and their snapshots ──

func alVolumes(x *awsX, token string) alR {
	r := x.query("ec2", "DescribeVolumes", alPage(map[string]string{"MaxResults": "500"}, "NextToken", token))
	if r.fail != nil {
		return alQ(r)
	}
	rows := []alItem{}
	for _, n := range axItems(r.doc, "volumeSet") {
		if strings.HasPrefix(axVal(n, "status"), "delet") {
			continue
		}
		var a *axNode
		if l := axItems(n, "attachmentSet"); len(l) > 0 {
			a = l[0]
		}
		rows = append(rows, alItem{"id": cloudCut(axVal(n, "volumeId"), 40), "name": alTagged(n), "region": x.region, "zone": cloudCut(axVal(n, "availabilityZone"), 40), "gb": cloudFin(axVal(n, "size")), "kind": cloudCut(axVal(n, "volumeType"), 20), "state": cloudCut(axVal(n, "status"), 20), "to": cloudCut(axVal(a, "instanceId"), 40), "dev": cloudCut(axVal(a, "device"), 40), "enc": axVal(n, "encrypted") == "true", "created": cloudWhen(axVal(n, "createTime"))})
	}
	return alR{next: axVal(r.doc, "nextToken"), rows: rows}
}

func alSnapshots(x *awsX, token string) alR {
	r := x.query("ec2", "DescribeSnapshots", alPage(map[string]string{"Owner.1": "self", "MaxResults": "1000"}, "NextToken", token))
	if r.fail != nil {
		return alQ(r)
	}
	rows := []alItem{}
	for _, n := range axItems(r.doc, "snapshotSet") {
		if axVal(n, "status") == "error" {
			continue
		}
		rows = append(rows, alItem{"region": x.region, "of": axVal(n, "volumeId"), "at": cloudWhen(axVal(n, "startTime")), "done": axVal(n, "status") != "pending"})
	}
	return alR{next: axVal(r.doc, "nextToken"), rows: rows}
}

// alPerRegion: the snapshots a region has, { region, n, last } (last: when
// the latest finished one was begun).
func alPerRegion(snap *alList) *alList {
	if snap.err != "" {
		return snap
	}
	by, order := map[string]alItem{}, []string{}
	for _, s := range snap.items {
		g := jStr(s["region"])
		o := by[g]
		if o == nil {
			o = alItem{"region": g, "n": 0, "last": int64(0)}
			by[g] = o
			order = append(order, g)
		}
		o["n"] = o["n"].(int) + 1
		if at, _ := s["at"].(int64); s["done"] == true && at > o["last"].(int64) {
			o["last"] = at
		}
	}
	items := []alItem{}
	for _, g := range order {
		items = append(items, by[g])
	}
	return &alList{items: items, more: snap.more, missed: snap.missed}
}

// alBacked: each volume's snapshots, n and the latest, where its region's
// were all read.
func alBacked(vols []alItem, snap *alList, full map[string]bool) {
	type c struct {
		n    int
		last int64
	}
	by := map[string]*c{}
	if snap.err == "" {
		for _, s := range snap.items {
			k := jStr(s["region"]) + " " + jStr(s["of"])
			o := by[k]
			if o == nil {
				o = &c{}
				by[k] = o
			}
			o.n++
			if at, _ := s["at"].(int64); s["done"] == true && at > o.last {
				o.last = at
			}
		}
	}
	for _, v := range vols {
		g := jStr(v["region"])
		o := by[g+" "+jStr(v["id"])]
		if full[g] {
			if o != nil {
				v["snaps"] = o.n
			} else {
				v["snaps"] = 0
			}
		} else {
			v["snaps"] = nil
		}
		if full[g] && o != nil {
			v["last"] = o.last
		} else {
			v["last"] = nil
		}
	}
}

// ── addresses ──

func alAddresses(x *awsX, token string) alR {
	r := x.query("ec2", "DescribeAddresses", map[string]string{})
	if r.fail != nil {
		return alQ(r)
	}
	rows := []alItem{}
	or := func(a, b string) string {
		if a != "" {
			return a
		}
		return b
	}
	for _, n := range axItems(r.doc, "addressesSet") {
		rows = append(rows, alItem{"id": cloudCut(or(axVal(n, "allocationId"), axVal(n, "publicIp")), 60), "ip": cloudCut(or(axVal(n, "publicIp"), axVal(n, "carrierIp")), 40), "name": alTagged(n), "region": x.region, "to": cloudCut(axVal(n, "instanceId"), 40), "used": axVal(n, "associationId") != "" || axVal(n, "instanceId") != "", "by": cloudCut(axVal(n, "serviceManaged"), 20)})
	}
	return alR{rows: rows}
}

func alNats(x *awsX, token string) alR {
	r := x.query("ec2", "DescribeNatGateways", alPage(map[string]string{"MaxResults": "1000"}, "NextToken", token))
	if r.fail != nil {
		return alQ(r)
	}
	rows := []alItem{}
	for _, n := range axItems(r.doc, "natGatewaySet") {
		if strings.HasPrefix(axVal(n, "state"), "delet") {
			continue
		}
		ips := []string{}
		for _, a := range axItems(n, "natGatewayAddressSet") {
			if ip := cloudCut(axVal(a, "publicIp"), 40); ip != "" {
				ips = append(ips, ip)
			}
		}
		rows = append(rows, alItem{"id": cloudCut(axVal(n, "natGatewayId"), 40), "name": alTagged(n), "region": x.region, "state": cloudCut(axVal(n, "state"), 20), "ips": ips, "created": cloudWhen(axVal(n, "createTime"))})
	}
	return alR{next: axVal(r.doc, "nextToken"), rows: rows}
}

// ── load balancers ──

func alUnknown(o alItem) alItem {
	o["ok"], o["all"], o["bad"], o["down"] = nil, nil, []string{}, 0
	return o
}

func alBalancers(x *awsX, token string) alR {
	r := x.query("elb", "DescribeLoadBalancers", alPage(map[string]string{"PageSize": "400"}, "Marker", token))
	if r.fail != nil {
		return alQ(r)
	}
	top := axKid(r.doc, "DescribeLoadBalancersResult")
	rows := []alItem{}
	for _, n := range axKids(axKid(top, "LoadBalancers"), "member") {
		arn := axVal(n, "LoadBalancerArn")
		id := ""
		if i := strings.Index(arn, ":loadbalancer/"); i >= 0 {
			id = strings.SplitN(arn[i+len(":loadbalancer/"):], ":loadbalancer/", 2)[0]
		}
		if id == "" {
			id = axVal(n, "LoadBalancerName")
		}
		o := alUnknown(alItem{"id": cloudCut(id, 120), "name": cloudCut(axVal(n, "LoadBalancerName"), 60), "region": x.region, "kind": cloudCut(axVal(n, "Type"), 20), "state": cloudCut(axVal(axKid(n, "State"), "Code"), 30), "dns": cloudCut(axVal(n, "DNSName"), 160), "open": axVal(n, "Scheme") == "internet-facing"})
		o["got"], o["tg"], o[alArnField] = 0, nil, arn
		rows = append(rows, o)
	}
	return alR{next: axVal(top, "NextMarker"), rows: rows}
}

func alClassics(x *awsX, token string) alR {
	r := x.query("clb", "DescribeLoadBalancers", alPage(map[string]string{"PageSize": "400"}, "Marker", token))
	if r.fail != nil {
		return alQ(r)
	}
	top := axKid(r.doc, "DescribeLoadBalancersResult")
	rows := []alItem{}
	for _, n := range axKids(axKid(top, "LoadBalancerDescriptions"), "member") {
		name := cloudCut(axVal(n, "LoadBalancerName"), 60)
		rows = append(rows, alUnknown(alItem{"id": "classic/" + name, "name": name, "region": x.region, "kind": "classic", "state": "", "dns": cloudCut(axVal(n, "DNSName"), 160), "open": axVal(n, "Scheme") != "internal"}))
	}
	return alR{next: axVal(top, "NextMarker"), rows: rows}
}

// alGroupsOf: a region's target groups by the load balancer they are behind,
// nil when not all were read.
func alGroupsOf(B *alDesk, region string) map[string][]string {
	by := map[string][]string{}
	token := ""
	for page := 0; page < 3; page++ {
		t := token
		r := B.ask(B.at(region), func(x *awsX) alR {
			return alQ(x.query("elb", "DescribeTargetGroups", alPage(map[string]string{"PageSize": "400"}, "Marker", t)))
		}, "groups")
		if r.fail != nil {
			return nil
		}
		top := axKid(r.doc, "DescribeTargetGroupsResult")
		for _, n := range axKids(axKid(top, "TargetGroups"), "member") {
			for _, a := range axKids(axKid(n, "LoadBalancerArns"), "member") {
				k := strings.TrimSpace(a.t)
				by[k] = append(by[k], axVal(n, "TargetGroupArn"))
			}
		}
		token = axVal(top, "NextMarker")
		if token == "" {
			return by
		}
	}
	return nil
}

// alCalled: the unhealthy, by the instance's id or the address it has, a
// function or a load balancer, told by its ARN, by its name.
func alCalled(s string) string {
	if !strings.HasPrefix(s, "arn:") {
		return s
	}
	parts := strings.Split(s, ":")
	rest := ""
	if len(parts) > 5 {
		rest = strings.Join(parts[5:], ":")
	}
	return strings.Split(alFnRe.ReplaceAllString(rest, ""), "/")[0]
}

func alBehind(ok, all int, bad []string) alItem {
	names := []string{}
	for _, s := range bad {
		names = append(names, cloudCut(alCalled(cloudCut(s, 2048)), alID))
	}
	names = alUnion([]string{}, names)
	names = names[:min(20, len(names))]
	down := 0
	if len(bad) > 0 && ok == 0 {
		down = 1
	}
	return alItem{"ok": ok, "all": all, "bad": names, "down": down}
}

func alHealth(B *alDesk, region, arn string) alItem {
	r := B.ask(B.at(region), func(x *awsX) alR {
		return alQ(x.query("elb", "DescribeTargetHealth", map[string]string{"TargetGroupArn": arn}))
	}, "health")
	if r.fail != nil {
		return nil
	}
	ok, all, bad := 0, 0, []string{}
	for _, n := range axKids(axKid(axKid(r.doc, "DescribeTargetHealthResult"), "TargetHealthDescriptions"), "member") {
		st := axVal(axKid(n, "TargetHealth"), "State")
		if !alCounted[st] {
			continue
		}
		all++
		if st == "healthy" {
			ok++
		}
		if st == "unhealthy" {
			bad = append(bad, axVal(axKid(n, "Target"), "Id"))
		}
	}
	return alBehind(ok, all, bad)
}

func alServed(B *alDesk, i alItem) alItem {
	region, name := jStr(i["region"]), jStr(i["name"])
	r := B.ask(B.at(region), func(x *awsX) alR {
		return alQ(x.query("clb", "DescribeInstanceHealth", map[string]string{"LoadBalancerName": name}))
	}, "served")
	if r.fail != nil {
		return nil
	}
	l := axKids(axKid(axKid(r.doc, "DescribeInstanceHealthResult"), "InstanceStates"), "member")
	ok, bad := 0, []string{}
	for _, n := range l {
		switch axVal(n, "State") {
		case "InService":
			ok++
		case "OutOfService":
			bad = append(bad, axVal(n, "InstanceId"))
		}
	}
	return alBehind(ok, len(l), bad)
}

// alAdd: one more of a load balancer's target groups.
func alAdd(i, h alItem) {
	i["ok"] = i["ok"].(int) + h["ok"].(int)
	i["all"] = i["all"].(int) + h["all"].(int)
	i["down"] = i["down"].(int) + h["down"].(int)
	bad := alUnion(i["bad"].([]string), h["bad"].([]string))
	i["bad"] = bad[:min(20, len(bad))]
	i["got"] = i["got"].(int) + 1
}

// ── databases ──

func alDatabases(x *awsX, token string) alR {
	r := x.query("rds", "DescribeDBInstances", alPage(map[string]string{"MaxRecords": "100"}, "Marker", token))
	if r.fail != nil {
		return alQ(r)
	}
	top := axKid(r.doc, "DescribeDBInstancesResult")
	rows := []alItem{}
	for _, n := range axKids(axKid(top, "DBInstances"), "DBInstance") {
		engine, id := cloudCut(axVal(n, "Engine"), 40), cloudCut(axVal(n, "DBInstanceIdentifier"), 80)
		var gb any = cloudFin(axVal(n, "AllocatedStorage"))
		top := cloudFin(axVal(n, "MaxAllocatedStorage"))
		if alShared.MatchString(engine) {
			gb, top = nil, 0
		}
		rows = append(rows, alItem{"id": id, "name": id, "region": x.region, "engine": engine, "ver": cloudCut(axVal(n, "EngineVersion"), 40), "size": cloudCut(axVal(n, "DBInstanceClass"), 40), "state": cloudCut(axVal(n, "DBInstanceStatus"), 60),
			"gb": gb, "top": top, "pub": axVal(n, "PubliclyAccessible") == "true", "multi": axVal(n, "MultiAZ") == "true",
			"backup": cloudFin(axVal(n, "BackupRetentionPeriod")), "until": cloudWhen(axVal(n, "LatestRestorableTime")), "cluster": cloudCut(axVal(n, "DBClusterIdentifier"), 80), "used": nil, "cpu": nil, "conn": nil})
	}
	return alR{next: axVal(top, "Marker"), rows: rows}
}

// ── buckets ──

func alBuckets(x *awsX, token string) alR {
	q := map[string]string{"max-buckets": "1000"}
	if token != "" {
		q["continuation-token"] = token
	}
	r := x.rest("s3.us-east-1.amazonaws.com", "s3", "/", q, "ListAllMyBucketsResult")
	if r.fail != nil {
		return alQ(r)
	}
	rows := []alItem{}
	for _, n := range axKids(axKid(r.doc, "Buckets"), "Bucket") {
		name := cloudCut(axVal(n, "Name"), 80)
		rows = append(rows, alItem{"id": name, "name": name, "region": cloudCut(axVal(n, "BucketRegion"), 40), "created": cloudWhen(axVal(n, "CreationDate")), "bytes": nil, "count": nil})
	}
	return alR{next: axVal(r.doc, "ContinuationToken"), rows: rows}
}

// alClassesOf: the storage classes each of a region's buckets has something
// in (ListMetrics), nil when not all were read.
func alClassesOf(B *alDesk, region string) map[string][]string {
	by := map[string][]string{}
	token := ""
	for page := 0; page < 4; page++ {
		t := token
		r := B.ask(B.at(region), func(x *awsX) alR {
			return alQ(x.query("monitoring", "ListMetrics", alPage(map[string]string{"Namespace": "AWS/S3", "MetricName": "BucketSizeBytes"}, "NextToken", t)))
		}, "metrics")
		if r.fail != nil {
			return nil
		}
		top := axKid(r.doc, "ListMetricsResult")
		for _, m := range axKids(axKid(top, "Metrics"), "member") {
			d := map[string]string{}
			for _, n := range axKids(axKid(m, "Dimensions"), "member") {
				d[axVal(n, "Name")] = axVal(n, "Value")
			}
			name, kind := d["BucketName"], d["StorageType"]
			if name != "" && kind != "" && len(d) == 2 {
				by[name] = append(by[name], kind)
			}
		}
		token = axVal(top, "NextToken")
		if token == "" {
			return by
		}
	}
	return nil
}

// ── domains and certificates ──

var alDotRe = regexp.MustCompile(`\.$`)

func alBareName(s string) string {
	s = alDotRe.ReplaceAllString(s, "")
	if strings.HasPrefix(s, `\052`) {
		s = "*" + s[4:]
	}
	return cloudCut(s, 120)
}

func alZones(x *awsX, token string) alR {
	q := map[string]string{"maxitems": "100"}
	if token != "" {
		q["marker"] = token
	}
	r := x.rest("route53.amazonaws.com", "route53", "/2013-04-01/hostedzone", q, "ListHostedZonesResponse")
	if r.fail != nil {
		return alQ(r)
	}
	next := ""
	if axVal(r.doc, "IsTruncated") == "true" {
		next = axVal(r.doc, "NextMarker")
	}
	rows := []alItem{}
	for _, n := range axKids(axKid(r.doc, "HostedZones"), "HostedZone") {
		id := axVal(n, "Id")
		id = id[strings.LastIndex(id, "/")+1:]
		rows = append(rows, alItem{"id": cloudCut(id, 40), "name": alBareName(axVal(n, "Name")), "region": "", "priv": axVal(axKid(n, "Config"), "PrivateZone") == "true", "n": cloudFin(axVal(n, "ResourceRecordSetCount"))})
	}
	return alR{next: next, rows: rows}
}

func alDomains(x *awsX, token string) alR {
	body := map[string]any{"MaxItems": 100}
	if token != "" {
		body["Marker"] = token
	}
	r := x.json("route53domains.us-east-1.amazonaws.com", "us-east-1", "route53domains", "Route53Domains_v20140515.ListDomains", body)
	if r.fail != nil {
		return alR{fail: r.fail}
	}
	rows := []alItem{}
	for _, o := range alObjs(r.data["Domains"]) {
		rows = append(rows, alItem{"id": alStr(o["DomainName"], alID), "name": alStr(o["DomainName"], 120), "region": "", "expires": alSec(o["Expiry"]), "renew": o["AutoRenew"] == true})
	}
	return alR{next: jStr(r.data["NextPageMarker"]), rows: rows}
}

func alCertificates(x *awsX, token string) alR {
	body := map[string]any{"MaxItems": 1000, "Includes": map[string]any{"keyTypes": alKeys}}
	if token != "" {
		body["NextToken"] = token
	}
	r := x.json("acm."+x.region+".amazonaws.com", x.region, "acm", "CertificateManager.ListCertificates", body)
	if r.fail != nil {
		return alR{fail: r.fail}
	}
	rows := []alItem{}
	for _, o := range alObjs(r.data["CertificateSummaryList"]) {
		name, alt := alStr(o["DomainName"], 120), 0
		for _, s := range jArr(o["SubjectAlternativeNameSummaries"]) {
			if t, ok := s.(string); ok && !jsSame(t, o["DomainName"], true) {
				alt++
			}
		}
		arn := jsString2(o["CertificateArn"])
		typ := jStr(o["Type"])
		rows = append(rows, alItem{"id": cloudCut(arn[strings.LastIndex(arn, "/")+1:], 60), "name": name, "region": x.region, "alt": alt, "state": alStr(o["Status"], 30), "to": alSec(o["NotAfter"]), "used": o["InUse"] == true, "renew": typ != "IMPORTED" && o["RenewalEligibility"] == "ELIGIBLE", "own": typ == "IMPORTED"})
	}
	return alR{next: jStr(r.data["NextToken"]), rows: rows}
}

// ── distributions ──

func alDistributions(x *awsX, token string) alR {
	q := map[string]string{"MaxItems": "100"}
	if token != "" {
		q["Marker"] = token
	}
	r := x.rest("cloudfront.amazonaws.com", "cloudfront", "/2020-05-31/distribution", q, "DistributionList")
	if r.fail != nil {
		return alQ(r)
	}
	next := ""
	if axVal(r.doc, "IsTruncated") == "true" {
		next = axVal(r.doc, "NextMarker")
	}
	rows := []alItem{}
	for _, n := range axKids(axKid(r.doc, "Items"), "DistributionSummary") {
		names := []string{}
		for _, c := range axKids(axKid(axKid(n, "Aliases"), "Items"), "CNAME") {
			if t := strings.TrimSpace(c.t); t != "" {
				names = append(names, t)
			}
		}
		dns := cloudCut(axVal(n, "DomainName"), 120)
		first := dns
		if len(names) > 0 {
			first = names[0]
		}
		rows = append(rows, alItem{"id": cloudCut(axVal(n, "Id"), 40), "name": cloudCut(first, 120), "region": "", "on": axVal(n, "Enabled") != "false", "state": cloudCut(axVal(n, "Status"), 30), "alt": max(0, len(names)-1), "dns": dns, "bytes": nil, "reqs": nil, "cap": 0})
	}
	return alR{next: next, rows: rows}
}

// ── alarms ──

func alUnitOf(ns, metric string) string {
	switch {
	case strings.HasPrefix(ns, "AWS/") && alUtilRe.MatchString(metric):
		return "Percent"
	case alCounts[ns] && alBytesRe.MatchString(metric):
		return "Bytes"
	}
	return ""
}

var alLogStarRe = regexp.MustCompile(`:\*$`)

func alAlarms(x *awsX, token string) alR {
	p := map[string]string{"AlarmTypes.member.1": "MetricAlarm", "AlarmTypes.member.2": "CompositeAlarm", "MaxRecords": "100"}
	if !alNoLogs[x.region] {
		p["AlarmTypes.member.3"] = "LogAlarm"
	}
	r := x.query("monitoring", "DescribeAlarms", alPage(p, "NextToken", token))
	if r.fail != nil {
		return alQ(r)
	}
	top := axKid(r.doc, "DescribeAlarmsResult")
	row := func(n *axNode, metric, unit, whose string) alItem {
		name, acts := axVal(n, "AlarmName"), axKids(axKid(n, "AlarmActions"), "member")
		auto := strings.HasPrefix(name, "TargetTracking-")
		if len(acts) > 0 {
			auto = true
			for _, a := range acts {
				auto = auto && strings.Contains(a.t, ":autoscaling:")
			}
		}
		since := cloudWhen(axVal(n, "StateTransitionedTimestamp"))
		if since == 0 {
			since = cloudWhen(axVal(n, "StateUpdatedTimestamp"))
		}
		var at any
		if f, ok := alFigure(axVal(n, "Threshold")); ok {
			at = f
		}
		return alItem{"id": cloudCut(name, alID), "name": cloudCut(name, 120), "region": x.region, "state": cloudCut(axVal(n, "StateValue"), 20), "since": since, "metric": cloudCut(metric, 80), "cmp": cloudCut(axVal(n, "ComparisonOperator"), 60), "at": at, "unit": cloudCut(unit, 20), "of": cloudCut(whose, 80), "auto": auto}
	}
	rows := []alItem{}
	for _, n := range axKids(axKid(top, "MetricAlarms"), "member") {
		unit := axVal(n, "Unit")
		if unit == "" {
			unit = alUnitOf(axVal(n, "Namespace"), axVal(n, "MetricName"))
		}
		whose := ""
		for _, d := range axKids(axKid(n, "Dimensions"), "member") {
			if v := axVal(d, "Value"); !alAcctRe.MatchString(v) && !strings.HasPrefix(v, "arn:") {
				whose = v
				break
			}
		}
		rows = append(rows, row(n, axVal(n, "MetricName"), unit, whose))
	}
	for _, n := range axKids(axKid(top, "CompositeAlarms"), "member") {
		rows = append(rows, row(n, "", "", ""))
	}
	for _, n := range axKids(axKid(top, "LogAlarms"), "member") {
		q := axKid(n, "ScheduledQueryConfiguration")
		g := ""
		if l := axKids(axKid(q, "LogGroupIdentifiers"), "member"); len(l) > 0 {
			g = strings.TrimSpace(l[0].t)
		}
		if strings.HasPrefix(g, "arn:") {
			parts := strings.SplitN(g, ":log-group:", 3)
			g = ""
			if len(parts) > 1 {
				g = parts[1]
			}
			g = alLogStarRe.ReplaceAllString(g, "")
		}
		rows = append(rows, row(n, axVal(q, "AggregationExpression"), "", g))
	}
	return alR{next: axVal(top, "NextToken"), rows: rows}
}

// ── Lightsail ──

// alLS: one of its lists, each with its own name for what it holds; its
// times are seconds already. make gives nil for what is left out.
func alLS(action, key string, make func(o map[string]any, region string) alItem, body map[string]any) func(*awsX, string) alR {
	return func(x *awsX, token string) alR {
		b := map[string]any{}
		for k, v := range body {
			b[k] = v
		}
		if token != "" {
			b["pageToken"] = token
		}
		r := x.lightsail(action, b)
		if r.fail != nil {
			return alR{fail: r.fail}
		}
		rows := []alItem{}
		for _, o := range jArr(r.data[key]) {
			var it alItem
			if m := jObj(o); m != nil {
				it = make(m, x.region)
			} else if alTruthy(o) {
				it = make(map[string]any{}, x.region)
			}
			if it != nil {
				rows = append(rows, it)
			}
		}
		return alR{next: jStr(r.data["nextPageToken"]), rows: rows}
	}
}

func alTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	}
	if f, ok := jNum(v); ok {
		return f != 0
	}
	return true
}

func alNamed(o map[string]any, region string) alItem {
	return alItem{"id": alStr(o["name"], alID), "name": alStr(o["name"], 120), "region": region}
}

func alWith(a alItem, b alItem) alItem {
	for k, v := range b {
		a[k] = v
	}
	return a
}

var alLSmake = map[string]func(*awsX, string) alR{
	"disk": alLS("GetDisks", "disks", func(o map[string]any, g string) alItem {
		if o["isSystemDisk"] == true {
			return nil
		}
		to := ""
		if o["isAttached"] == true {
			to = alStr(o["attachedTo"], alID)
		}
		return alWith(alNamed(o, g), alItem{"zone": alStr(jObj(o["location"])["availabilityZone"], 40), "gb": jFin(o["sizeInGb"]), "kind": "", "state": alStr(o["state"], 20), "to": to, "dev": alStr(o["path"], 40), "enc": true, "created": alSec(o["createdAt"])})
	}, nil),
	"ip": alLS("GetStaticIps", "staticIps", func(o map[string]any, g string) alItem {
		to := ""
		if o["isAttached"] == true {
			to = alStr(o["attachedTo"], alID)
		}
		return alWith(alNamed(o, g), alItem{"ip": alStr(o["ipAddress"], 40), "to": to, "used": o["isAttached"] == true, "by": ""})
	}, nil),
	"isnap": alLS("GetInstanceSnapshots", "instanceSnapshots", func(o map[string]any, g string) alItem {
		if o["state"] == "error" {
			return nil
		}
		return alItem{"region": g, "of": "", "at": alSec(o["createdAt"]), "done": o["state"] != "pending"}
	}, nil),
	"dsnap": alLS("GetDiskSnapshots", "diskSnapshots", func(o map[string]any, g string) alItem {
		if o["state"] == "error" {
			return nil
		}
		return alItem{"region": g, "of": alStr(o["fromDiskName"], alID), "at": alSec(o["createdAt"]), "done": o["state"] != "pending"}
	}, nil),
	"db": alLS("GetRelationalDatabases", "relationalDatabases", func(o map[string]any, g string) alItem {
		gb := 0.0
		if hw := jObj(o["hardware"]); hw != nil {
			gb = jFin(hw["diskSizeInGb"])
		}
		backup := 0
		if o["backupRetentionEnabled"] == true {
			backup = 7
		}
		return alWith(alNamed(o, g), alItem{"engine": strings.ToLower(alStr(o["engine"], 40)), "ver": alStr(o["engineVersion"], 40), "size": alStr(o["relationalDatabaseBundleId"], 40), "state": alStr(o["state"], 60), "gb": gb, "top": 0,
			"pub": o["publiclyAccessible"] == true, "multi": alStr(o["secondaryAvailabilityZone"], 120) != "", "backup": backup, "until": alSec(o["latestRestorableTime"]), "cluster": "", "used": nil, "cpu": nil, "conn": nil})
	}, nil),
	"elb": alLS("GetLoadBalancers", "loadBalancers", func(o map[string]any, g string) alItem {
		ok, all, bad := 0, 0, []string{}
		for _, h := range alObjs(o["instanceHealthSummary"]) {
			st := jStr(h["instanceHealth"])
			if !alCounted[st] {
				continue
			}
			all++
			if st == "healthy" {
				ok++
			}
			if st == "unhealthy" {
				bad = append(bad, jStr(h["instanceName"]))
			}
		}
		return alWith(alWith(alNamed(o, g), alItem{"kind": "lightsail", "state": alStr(o["state"], 30), "dns": alStr(o["dnsName"], 160), "open": true}), alBehind(ok, all, bad))
	}, nil),
	"alm": alLS("GetAlarms", "alarms", func(o map[string]any, g string) alItem {
		var at any
		if f, ok := alFigure(o["threshold"]); ok {
			at = f
		}
		return alWith(alNamed(o, g), alItem{"state": alStr(o["state"], 20), "since": 0, "metric": alStr(o["metricName"], 80), "cmp": alStr(o["comparisonOperator"], 60), "at": at, "unit": alStr(o["unit"], 20), "of": alStr(jObj(o["monitoredResourceInfo"])["name"], alID), "auto": false})
	}, nil),
	"bkt": alLS("GetBuckets", "buckets", func(o map[string]any, g string) alItem {
		return alWith(alNamed(o, g), alItem{"created": alSec(o["createdAt"]), "bytes": nil, "count": nil, "plan": alStr(o["bundleId"], 40), "cap": 0.0, "pub": jObj(o["accessRules"]) != nil && jObj(o["accessRules"])["getObject"] == "public"})
	}, nil),
	"zone": alLS("GetDomains", "domains", func(o map[string]any, g string) alItem {
		return alWith(alNamed(o, ""), alItem{"priv": false, "n": len(alObjs(o["domainEntries"]))})
	}, nil),
	"cdn": alLS("GetDistributions", "distributions", func(o map[string]any, g string) alItem {
		names := []string{}
		for _, s := range jArr(o["alternativeDomainNames"]) {
			if t, ok := s.(string); ok && t != "" {
				names = append(names, t)
			}
		}
		dns := alStr(o["domainName"], 120)
		first := ""
		switch {
		case len(names) > 0:
			first = names[0]
		case dns != "":
			first = dns
		default:
			first = jStr(o["name"])
		}
		return alItem{"id": alStr(o["name"], alID), "name": cloudCut(first, 120), "region": "", "on": o["isEnabled"] != false, "state": alStr(o["status"], 30), "alt": max(0, len(names)-1), "dns": dns, "bytes": nil, "reqs": nil, "plan": alStr(o["bundleId"], 40), "cap": 0.0}
	}, nil),
	// a distribution's are in us-east-1, a container service's in its own region
	"crt": alLS("GetCertificates", "certificates", func(o map[string]any, g string) alItem {
		d := jObj(o["certificateDetail"])
		if d == nil {
			d = map[string]any{}
		}
		dn := jStr(o["domainName"])
		if dn == "" {
			dn = jStr(d["domainName"])
		}
		name := cloudCut(dn, 120)
		alt := 0
		for _, s := range jArr(d["subjectAlternativeNames"]) {
			if t, ok := s.(string); ok && t != name {
				alt++
			}
		}
		return alItem{"id": alStr(o["certificateName"], alID), "name": name, "region": g, "alt": alt, "state": alStr(d["status"], 30), "to": alSec(d["notAfter"]), "used": jFin(d["inUseResourceCount"]) > 0, "renew": d["eligibleToRenew"] == "ELIGIBLE", "own": false}
	}, map[string]any{"includeCertificateDetails": true}),
	// the names of all it has in a region: a region with none is asked nothing more
	"any": alLS("GetActiveNames", "activeNames", func(o map[string]any, g string) alItem { return alItem{"region": g} }, nil),
}

// alLSMetric: one of its metrics, as alMetric gives CloudWatch's.
func alLSMetric(B *alDesk, region, action string, body map[string]any, stat string, since int64, key string) ([]alPoint, bool) {
	b := map[string]any{"startTime": since / 1000, "endTime": B.now.Unix(), "statistics": []string{strings.ToUpper(stat[:1]) + stat[1:]}}
	for k, v := range body {
		b[k] = v
	}
	r := B.ask(B.at(region), func(x *awsX) alR { j := x.lightsail(action, b); return alR{data: j.data, fail: j.fail} }, key)
	if r.fail != nil {
		return nil, false
	}
	l := [][2]any{}
	for _, p := range alObjs(r.data["metricData"]) {
		l = append(l, [2]any{alSec(p["timestamp"]), p[stat]})
	}
	return alPoints(l), true
}

// alPlans: what its plans for buckets or distributions come with, by their ids.
func alPlans(B *alDesk, action, gb string) map[string]float64 {
	body := map[string]any{}
	if action == "GetBucketBundles" {
		body["includeInactive"] = true
	}
	r := B.ask(B.at("us-east-1"), func(x *awsX) alR { j := x.lightsail(action, body); return alR{data: j.data, fail: j.fail} }, action)
	out := map[string]float64{}
	if r.fail == nil {
		for _, b := range alObjs(r.data["bundles"]) {
			if id, ok := b["bundleId"].(string); ok {
				out[id] = math.Round(jFin(b[gb]) * alGB)
			}
		}
	}
	return out
}

// ── one kind of thing at a time ──

func alAt0(now time.Time) int64 {
	d := now.UTC()
	return time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, time.UTC).UnixMilli()
}
func alMonth(now time.Time) int64 {
	d := now.UTC()
	return time.Date(d.Year(), d.Month(), 1, 0, 0, 0, 0, time.UTC).UnixMilli()
}

type alWhat struct {
	known []string
	most  int
	order []string // the lists, in the order the old answer made them
	run   func(B *alDesk, regions []string, from int) (map[string]*alList, map[string]any)
}

func alIn(l []alItem, g string) []alItem {
	out := []alItem{}
	for _, i := range l {
		if jStr(i["region"]) == g {
			out = append(out, i)
		}
	}
	return out
}

func alHas(l []alItem, g string) bool { return len(alIn(l, g)) > 0 }

var alWhats map[string]alWhat

func init() {
	alWhats = map[string]alWhat{
		"vol": {known: awsEC2Regions, most: 20, order: []string{"vol", "snp"}, run: func(B *alDesk, regions []string, from int) (map[string]*alList, map[string]any) {
			lists, full := alOver(B, regions, []alAsk{{"vol", alVolumes}, {"snp", alSnapshots}}, 0)
			alBacked(lists["vol"].items, lists["snp"], full["snp"])
			return map[string]*alList{"vol": lists["vol"], "snp": alPerRegion(lists["snp"])}, nil
		}},
		"net": {known: awsEC2Regions, most: 20, order: []string{"ip", "nat"}, run: func(B *alDesk, regions []string, from int) (map[string]*alList, map[string]any) {
			lists, _ := alOver(B, regions, []alAsk{{"ip", alAddresses}, {"nat", alNats}}, 0)
			return lists, nil
		}},
		"elb": {known: awsEC2Regions, most: 20, order: []string{"elb", "clb"}, run: func(B *alDesk, regions []string, from int) (map[string]*alList, map[string]any) {
			lists, _ := alOver(B, regions, []alAsk{{"elb", alBalancers}, {"clb", alClassics}}, alHold)
			all := append(append([]alItem{}, alShort(lists["elb"])...), alShort(lists["clb"])...)
			at := []string{}
			for _, g := range regions {
				if alHas(all, g) {
					at = append(at, g)
				}
			}
			rest := alWalk(B, at, from, func(g string) []alUnit {
				here := alIn(all, g)
				var by map[string][]string
				for _, i := range here {
					if _, ok := i[alArnField]; ok {
						by = alGroupsOf(B, g)
						break
					}
				}
				if by == nil && B.lefts() <= alSpare {
					return nil
				}
				units := []alUnit{}
				for _, i := range here {
					i := i
					arn, ok := i[alArnField].(string)
					if !ok {
						units = append(units, alUnit{n: 1, go_: func() {
							if h := alServed(B, i); h != nil {
								B.set(func() { alWith(i, h) })
							}
						}})
						continue
					}
					if by == nil {
						continue
					}
					groups := by[arn]
					B.set(func() { i["ok"], i["all"], i["tg"] = 0, 0, len(groups) })
					for _, a := range groups {
						a := a
						units = append(units, alUnit{n: 1, go_: func() {
							if h := alHealth(B, g, a); h != nil {
								B.set(func() { alAdd(i, h) })
							}
						}})
					}
				}
				return units
			})
			return lists, rest
		}},
		"rds": {known: awsEC2Regions, most: 40, order: []string{"db"}, run: func(B *alDesk, regions []string, from int) (map[string]*alList, map[string]any) {
			lists, _ := alOver(B, regions, []alAsk{{"db", alDatabases}}, alHold)
			all := alShort(lists["db"])
			on := []alItem{}
			for _, i := range all {
				if s := jStr(i["state"]); s != "stopped" && s != "creating" {
					on = append(on, i)
				}
			}
			back := B.now.UnixMilli() - 1200000
			ns := func(i alItem) string {
				if n, ok := alOF[jStr(i["engine"])]; ok {
					return n
				}
				return "AWS/RDS"
			}
			type once struct {
				sync.Once
				l  []alPoint
				ok bool
			}
			var seenMu sync.Mutex
			seen := map[string]*once{}
			units := []alUnit{}
			// what a job asks with is taken from the item before any job runs:
			// two jobs of one item run side by side, and each writes it (under
			// the desk's lock) while the other would still be reading it
			type dbAt struct{ region, id, cluster, ns string }
			at := func(i alItem) dbAt { return dbAt{jStr(i["region"]), jStr(i["id"]), jStr(i["cluster"]), ns(i)} }
			for _, i := range on {
				i, d := i, at(i)
				gb, has := i["gb"].(float64)
				units = append(units, alUnit{n: 1, go_: func() {
					if has {
						l, _ := alMetric(B, d.region, d.ns, "FreeStorageSpace", []alDim{{"DBInstanceIdentifier", d.id}}, "Average", 300, back)
						if v, ok := alLatest(l); ok {
							B.set(func() { i["used"] = math.Max(0, math.Round(gb*alGB-v)) })
						}
						return
					}
					// one volume for all of a cluster's instances, measured every few hours
					k := d.region + " " + d.cluster
					seenMu.Lock()
					o := seen[k]
					if o == nil {
						o = &once{}
						seen[k] = o
					}
					seenMu.Unlock()
					o.Do(func() {
						o.l, o.ok = alMetric(B, d.region, d.ns, "VolumeBytesUsed", []alDim{{"DBClusterIdentifier", d.cluster}}, "Average", 3600, B.now.UnixMilli()-alDay)
					})
					if v, ok := alLatest(o.l); ok {
						B.set(func() { i["used"] = math.Round(v) })
					}
				}})
			}
			for _, i := range on {
				i, d := i, at(i)
				units = append(units, alUnit{n: 2, go_: func() {
					one := func(name string) []alPoint {
						l, _ := alMetric(B, d.region, d.ns, name, []alDim{{"DBInstanceIdentifier", d.id}}, "Average", 300, back)
						return l
					}
					var cpu, conn []alPoint
					var wg sync.WaitGroup
					wg.Add(2)
					go func() { defer wg.Done(); cpu = one("CPUUtilization") }()
					go func() { defer wg.Done(); conn = one("DatabaseConnections") }()
					wg.Wait()
					B.set(func() {
						i["cpu"], i["conn"] = nil, nil
						if v, ok := alLatest(cpu); ok {
							i["cpu"] = math.Round(v*10) / 10
						}
						if v, ok := alLatest(conn); ok {
							i["conn"] = math.Round(v)
						}
					})
				}})
			}
			return lists, alNext(alRegionsOf(all), alSpend(B, units, from))
		}},
		"s3": {most: 40, order: []string{"bkt"}, run: func(B *alDesk, only []string, from int) (map[string]*alList, map[string]any) {
			lists, _ := alOver(B, []string{"us-east-1"}, []alAsk{{"bkt", alBuckets}}, alHold)
			all := alShort(lists["bkt"])
			since := alAt0(B.now) - 3*alDay
			at := []string{}
			for _, g := range alRegionsOf(all) {
				if awsRegionOK(g) {
					at = append(at, g)
				}
			}
			// a bucket's two jobs run side by side: each takes its region and
			// name before either runs (rds, above)
			of := func(region, id, name, kind string) ([]alPoint, bool) {
				return alMetric(B, region, "AWS/S3", name, []alDim{{"BucketName", id}, {"StorageType", kind}}, "Average", 86400, since)
			}
			walk := at
			if len(only) > 0 {
				walk = []string{}
				for _, g := range only {
					for _, a := range at {
						if a == g {
							walk = append(walk, g)
							break
						}
					}
				}
			}
			rest := alWalk(B, walk, from, func(g string) []alUnit {
				kinds := alClassesOf(B, g)
				here := alIn(all, g)
				if kinds == nil {
					if B.lefts() > alSpare {
						return []alUnit{}
					}
					return nil
				}
				// an empty bucket is not measured; nor is a new one, whose first
				// figure is a day or two away
				B.set(func() {
					for _, i := range here {
						c, _ := i["created"].(int64)
						if _, has := kinds[jStr(i["id"])]; !has && c != 0 && float64(B.now.UnixMilli())/1000-float64(c) > 2*86400 {
							i["bytes"], i["count"] = 0, 0
						}
					}
				})
				some := []alItem{}
				for _, i := range here {
					if _, has := kinds[jStr(i["id"])]; has {
						some = append(some, i)
					}
				}
				units := []alUnit{}
				for _, i := range some {
					i, region, id := i, jStr(i["region"]), jStr(i["id"])
					ks := kinds[id]
					// a class everything has moved out of has no figure any more; a
					// bucket without one at all was not measured
					units = append(units, alUnit{n: len(ks), go_: func() {
						got := make([][]alPoint, len(ks))
						oks := make([]bool, len(ks))
						cloudEach(3, len(ks), func(k int) { got[k], oks[k] = of(region, id, "BucketSizeBytes", ks[k]) })
						every, some := true, false
						sum := 0.0
						for k := range ks {
							every = every && oks[k]
							some = some || len(got[k]) > 0
							if v, ok := alLatest(got[k]); ok {
								sum += v
							}
						}
						if every && some {
							B.set(func() { i["bytes"] = math.Round(sum) })
						}
					}})
				}
				for _, i := range some {
					i, region, id := i, jStr(i["region"]), jStr(i["id"])
					units = append(units, alUnit{n: 1, go_: func() {
						l, _ := of(region, id, "NumberOfObjects", "AllStorageTypes")
						if v, ok := alLatest(l); ok {
							B.set(func() { i["count"] = math.Round(v) })
						}
					}})
				}
				return units
			})
			return lists, rest
		}},
		"dom": {known: awsEC2Regions, most: 36, order: []string{"zone", "dom", "crt"}, run: func(B *alDesk, regions []string, from int) (map[string]*alList, map[string]any) {
			var a, b map[string]*alList
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				a, _ = alOver(B, []string{"us-east-1"}, []alAsk{{"zone", alZones}, {"dom", alDomains}}, 0)
			}()
			go func() { defer wg.Done(); b, _ = alOver(B, regions, []alAsk{{"crt", alCertificates}}, 0) }()
			wg.Wait()
			a["crt"] = b["crt"]
			return a, nil
		}},
		"cdn": {most: 0, order: []string{"cdn"}, run: func(B *alDesk, none []string, from int) (map[string]*alList, map[string]any) {
			lists, _ := alOver(B, []string{"us-east-1"}, []alAsk{{"cdn", alDistributions}}, alHold)
			since := alMonth(B.now)
			of := func(i alItem, name string) ([]alPoint, bool) {
				return alMetric(B, "us-east-1", "AWS/CloudFront", name, []alDim{{"DistributionId", jStr(i["id"])}, {"Region", "Global"}}, "Sum", 86400, since)
			}
			units := []alUnit{}
			for _, i := range alShort(lists["cdn"]) {
				i := i
				units = append(units, alUnit{n: 2, go_: func() {
					var b, q []alPoint
					var bok, qok bool
					var wg sync.WaitGroup
					wg.Add(2)
					go func() { defer wg.Done(); b, bok = of(i, "BytesDownloaded") }()
					go func() { defer wg.Done(); q, qok = of(i, "Requests") }()
					wg.Wait()
					B.set(func() { i["bytes"], i["reqs"] = alTotal(b, bok), alTotal(q, qok) })
				}})
			}
			return lists, alNext(nil, alSpend(B, units, from))
		}},
		"alm": {known: awsEC2Regions, most: 40, order: []string{"alm"}, run: func(B *alDesk, regions []string, from int) (map[string]*alList, map[string]any) {
			lists, _ := alOver(B, regions, []alAsk{{"alm", alAlarms}}, 0)
			return lists, nil
		}},
		"lsx": {known: awsLSRegions, most: 20, order: []string{"vol", "ip", "isn", "snp", "db", "elb", "alm", "crt"}, run: alLSX},
		"lsb": {known: awsLSRegions, most: 20, order: []string{"bkt", "crt", "zone", "cdn"}, run: func(B *alDesk, regions []string, from int) (map[string]*alList, map[string]any) {
			var b, u map[string]*alList
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				b, _ = alOver(B, regions, []alAsk{{"bkt", alLSmake["bkt"]}, {"crt", alLSmake["crt"]}}, alHold)
			}()
			go func() {
				defer wg.Done()
				u, _ = alOver(B, []string{"us-east-1"}, []alAsk{{"zone", alLSmake["zone"]}, {"cdn", alLSmake["cdn"]}}, alHold)
			}()
			wg.Wait()
			bkt, cdn := alShort(b["bkt"]), alShort(u["cdn"])
			since, first := alAt0(B.now)-3*alDay, alMonth(B.now)
			pb, pd := map[string]float64{}, map[string]float64{}
			wg.Add(2)
			go func() {
				defer wg.Done()
				if len(bkt) > 0 {
					pb = alPlans(B, "GetBucketBundles", "storagePerMonthInGb")
				}
			}()
			go func() {
				defer wg.Done()
				if len(cdn) > 0 {
					pd = alPlans(B, "GetDistributionBundles", "transferPerMonthInGb")
				}
			}()
			wg.Wait()
			for _, i := range bkt {
				i["cap"] = pb[jStr(i["plan"])]
			}
			for _, i := range cdn {
				i["cap"] = pd[jStr(i["plan"])]
			}
			// a bucket's two jobs run side by side: each takes its region and
			// name before either runs (rds, above)
			size := func(region string, id any, metric, unit, stat string) ([]alPoint, bool) {
				return alLSMetric(B, region, "GetBucketMetricData", map[string]any{"bucketName": id, "metricName": metric, "period": 86400, "unit": unit}, stat, since, "bkt")
			}
			sent := func(i alItem, metric string) ([]alPoint, bool) {
				return alLSMetric(B, "us-east-1", "GetDistributionMetricData", map[string]any{"distributionName": i["id"], "metricName": metric, "period": 86400, "unit": "None"}, "sum", first, "cdn")
			}
			units := []alUnit{}
			for _, i := range bkt {
				i, region, id := i, jStr(i["region"]), i["id"]
				units = append(units, alUnit{n: 1, go_: func() {
					l, _ := size(region, id, "BucketSizeBytes", "Bytes", "maximum")
					if v, ok := alLatest(l); ok {
						B.set(func() { i["bytes"] = math.Round(v) })
					}
				}})
			}
			for _, i := range cdn {
				i := i
				units = append(units, alUnit{n: 2, go_: func() {
					var v, q []alPoint
					var vok, qok bool
					var w2 sync.WaitGroup
					w2.Add(2)
					go func() { defer w2.Done(); v, vok = sent(i, "BytesDownloaded") }()
					go func() { defer w2.Done(); q, qok = sent(i, "Requests") }()
					w2.Wait()
					B.set(func() { i["bytes"], i["reqs"] = alTotal(v, vok), alTotal(q, qok) })
				}})
			}
			for _, i := range bkt {
				i, region, id := i, jStr(i["region"]), i["id"]
				units = append(units, alUnit{n: 1, go_: func() {
					l, _ := size(region, id, "NumberOfObjects", "Count", "average")
					if v, ok := alLatest(l); ok {
						B.set(func() { i["count"] = math.Round(v) })
					}
				}})
			}
			on := alSpend(B, units, from)
			lists := map[string]*alList{}
			for k, v := range b {
				lists[k] = v
			}
			for k, v := range u {
				lists[k] = v
			}
			at := alRegionsOf(bkt)
			if len(at) == 0 {
				at = []string{"us-east-1"}
			}
			return lists, alNext(at, on)
		}},
	}
}

// Lightsail's disks, static IPs, snapshots, databases, load balancers and
// alarms: seven lists a region. Of many regions, those with anything in them
// are found first; a key that may read none of it in the first is not asked
// for it in the others.
func alLSX(B *alDesk, regions []string, from int) (map[string]*alList, map[string]any) {
	asks := []alAsk{{"vol", alLSmake["disk"]}, {"ip", alLSmake["ip"]}, {"isn", alLSmake["isnap"]}, {"snp", alLSmake["dsnap"]}, {"db", alLSmake["db"]}, {"elb", alLSmake["elb"]}, {"alm", alLSmake["alm"]}}
	none := func() *alList { return &alList{items: []alItem{}, more: []string{}, missed: []string{}} }
	act, left := regions, []string{}
	if len(regions)*len(asks) > alRoom-alSpare {
		a, _ := alOver(B, regions, []alAsk{{"any", alLSmake["any"]}}, 0)
		an := a["any"]
		if an.err != "" && an.err != "no-access" {
			out := map[string]*alList{}
			for _, k := range []string{"vol", "ip", "isn", "snp", "db", "elb", "alm", "crt"} {
				out[k] = &alList{err: an.err}
			}
			return out, nil
		}
		if an.err == "" {
			act, left = alRegionsOf(an.items), an.missed
		}
	}
	now := act[:min(len(act), max(1, (B.lefts()-alSpare-alHold)/len(asks)))]
	var lists map[string]*alList
	var full map[string]map[string]bool
	if len(now) > 0 {
		lists, full = alOver(B, now, asks, alHold)
	} else {
		lists, full = map[string]*alList{}, map[string]map[string]bool{"snp": {}}
		for _, a := range asks {
			lists[a.kind] = none()
		}
	}
	readable := B.sure
	for _, a := range asks {
		readable = readable || lists[a.kind].err != "no-access"
	}
	later := []string{}
	if readable {
		later = append(later, act[len(now):]...)
	}
	alBacked(lists["vol"].items, lists["snp"], full["snp"])
	dbs := []alItem{}
	for _, i := range lists["db"].items {
		if jStr(i["state"]) != "stopped" {
			dbs = append(dbs, i)
		}
	}
	lbs := lists["elb"].items
	crt := none()
	back := B.now.UnixMilli() - 1200000
	shut := false
	both := append(append([]alItem{}, dbs...), lbs...)
	at := []string{}
	for _, g := range now {
		if alHas(both, g) {
			at = append(at, g)
		}
	}
	rest := alWalk(B, at, from, func(g string) []alUnit {
		units := []alUnit{}
		for _, i := range alIn(dbs, g) {
			i := i
			units = append(units, alUnit{n: 3, go_: func() {
				one := func(metric, unit string) (float64, bool) {
					l, _ := alLSMetric(B, g, "GetRelationalDatabaseMetricData", map[string]any{"relationalDatabaseName": i["id"], "metricName": metric, "period": 300, "unit": unit}, "average", back, "db")
					return alLatest(l)
				}
				var free, cpu, conn float64
				var fok, cok, nok bool
				var wg sync.WaitGroup
				wg.Add(3)
				go func() { defer wg.Done(); free, fok = one("FreeStorageSpace", "Bytes") }()
				go func() { defer wg.Done(); cpu, cok = one("CPUUtilization", "Percent") }()
				go func() { defer wg.Done(); conn, nok = one("DatabaseConnections", "Count") }()
				wg.Wait()
				B.set(func() {
					if gb, _ := i["gb"].(float64); fok && gb != 0 {
						i["used"] = math.Max(0, math.Round(gb*alGB-free))
					}
					if cok {
						i["cpu"] = math.Round(cpu*10) / 10
					}
					if nok {
						i["conn"] = math.Round(conn)
					}
				})
			}})
		}
		for _, i := range alIn(lbs, g) {
			i := i
			// a load balancer's own certificates, which Lightsail renews
			units = append(units, alUnit{n: 1, go_: func() {
				id := jStr(i["id"])
				r := B.ask(B.at(g), func(x *awsX) alR {
					j := x.lightsail("GetLoadBalancerTlsCertificates", map[string]any{"loadBalancerName": id})
					return alR{data: j.data, fail: j.fail}
				}, "tls")
				B.set(func() {
					switch {
					case r.fail == nil:
						for _, o := range alObjs(r.data["tlsCertificates"]) {
							alt := 0
							dn, has := o["domainName"]
							for _, s := range jArr(o["subjectAlternativeNames"]) {
								if !jsSame(s, dn, has) {
									alt++
								}
							}
							crt.items = append(crt.items, alItem{"id": id + "/" + alStr(o["name"], alID), "name": alStr(o["domainName"], 120), "region": g, "alt": max(0, alt), "state": alStr(o["status"], 30), "to": alSec(o["notAfter"]), "used": o["isAttached"] == true, "renew": o["isAttached"] == true, "own": false})
						}
					case r.fail["error"] == "no-access":
						shut = true
					default:
						crt.missed = append(crt.missed, g)
					}
				})
			}})
		}
		return units
	})
	on := []string{}
	if rest != nil {
		on = rest["regions"].([]string)
	}
	more := append(append([]string{}, on...), later...)
	// so they are read where the load balancers are, and missed where those
	// were, or where this did not get to
	miss := append([]string{}, lists["elb"].missed...)
	for _, g := range on {
		if alHas(lbs, g) {
			miss = append(miss, g)
		}
	}
	crt.missed = alUnion(crt.missed, miss)
	switch {
	case lists["elb"].err != "":
		lists["crt"] = &alList{err: lists["elb"].err}
	case shut && len(crt.items) == 0:
		lists["crt"] = &alList{err: "no-access"}
	default:
		lists["crt"] = crt
	}
	for _, l := range lists {
		if l.err == "" {
			l.missed = alUnion(l.missed, append(append([]string{}, left...), later...))
		}
	}
	lists["isn"] = alPerRegion(lists["isn"])
	lists["snp"] = alPerRegion(lists["snp"])
	if len(more) == 0 {
		return lists, nil
	}
	f := 0
	if rest != nil {
		f = rest["from"].(int)
	}
	return lists, map[string]any{"regions": more, "from": f}
}

var alClosed = map[string]bool{"no-access": true, "not-open": true}

func awsList(ctx context.Context, k awsKey, what string, regions []string, from int, now time.Time) map[string]any {
	W, ok := alWhats[what]
	if !ok {
		return cloudFail("bad-request")
	}
	asked := []string{}
	for _, g := range cloudUniq(regions) {
		if awsRegionOK(g) {
			asked = append(asked, g)
		}
	}
	asked = cloudFirst(asked, min(W.most, awsRegionsMax))
	at := []string{}
	switch {
	case W.known == nil:
	case len(asked) > 0:
		at = asked
	default:
		at = cloudFirst(append([]string{}, W.known...), W.most)
	}
	if !(from > 0 && from <= 10000) {
		from = 0
	}
	B := &alDesk{ctx: ctx, key: k, now: now, sure: len(asked) > 0, left: alRoom, redo: alRedo, t0: time.Now(), shut: map[string]bool{}}
	in := asked
	if W.known != nil {
		in = at
	}
	lists, rest := W.run(B, in, from)
	errs := []string{}
	for _, l := range lists {
		if l.err != "" {
			errs = append(errs, l.err)
		}
	}
	if len(errs) == len(lists) {
		closed := false
		for _, e := range errs {
			closed = closed || alClosed[e]
		}
		if !closed {
			e := ""
			for _, n := range W.order {
				if l := lists[n]; l != nil && e == "" {
					e = l.err
				}
			}
			for _, n := range W.order {
				if l := lists[n]; l != nil && l.err != "bad-key" {
					e = l.err
					break
				}
			}
			return cloudFail(e)
		}
	}
	out := map[string]any{}
	for n, l := range lists {
		alShort(l)
		out[n] = l.out()
	}
	o := map[string]any{"ok": true, "what": what, "captured_at": now.Unix(), "regions": at, "lists": out}
	if rest != nil {
		o["rest"] = rest
	}
	return o
}

// jsSame: a === b, b being what an answer holds (has: it holds it at all).
func jsSame(a, b any, has bool) bool {
	if !has {
		return false
	}
	switch x := a.(type) {
	case string:
		y, ok := b.(string)
		return ok && x == y
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case nil:
		return b == nil
	}
	if x, ok := jNum(a); ok {
		if _, isBool := b.(bool); !isBool {
			if y, ok := jNum(b); ok {
				return x == y
			}
		}
	}
	return false
}
