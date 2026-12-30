package main

// ── Alibaba Cloud ──
//
// The Alibaba Cloud card's two services, read and changed with the
// AccessKey pair kept here: ECS (this file: a region's instances and when
// each runs out, the account's balance and bill, the instances' security
// groups, one instance opened, started, stopped or restarted) and Simple
// Application Server (cloud_swas.go). As functions/_lib/aliyun.js and
// aliyun-swas.js answered the site until 2026-12-14 (user 2026-12-13: every
// request is made by the helper), answer for answer.
//
// Each request is signed with the V3 signature (ACS3-HMAC-SHA256) and goes
// to Alibaba Cloud's own hosts alone: ecs, swas and metrics.<region>, sts
// (sts.cn-hangzhou where that does not answer) and business
// (business.ap-southeast-1 for an international account) .aliyuncs.com,
// never across a redirect. The mainland's hosts are not reached from every
// network abroad, so nothing hangs on one of them alone. Alibaba
// Cloud's own error text is not passed on, only which kind of refusal it was.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	alyKeysMax    = 4
	alyCallMS     = 15 * time.Second
	alyWhereMS    = 8 * time.Second
	alyPerMinute  = 120
	alyAtOnce     = 6
	alyRedo       = 6
	alyRegionsMax = 40
)

var (
	alyIDRe     = regexp.MustCompile(`^LTAI[A-Za-z0-9]{12,30}$`)
	alySecretRe = regexp.MustCompile(`^[A-Za-z0-9]{30}$`)
	alyRegionRe = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+){1,2}(?:-\d)?$`)
	alySGRe     = regexp.MustCompile(`^sg-[a-z0-9]{8,40}$`)
	alyRuleIDRe = regexp.MustCompile(`^sgr-[a-z0-9]{8,40}$`)
	alyInsRe    = regexp.MustCompile(`^i-[a-z0-9]{8,40}$`)
	alyImageRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	alyAcctRe   = regexp.MustCompile(`^\d{6,24}$`)
	alyRemoveRe = regexp.MustCompile(`^id:(sgr-[a-z0-9]{8,40})~([0-9a-f]{18})$`)
	alyPortsRe  = regexp.MustCompile(`^(-?\d+)/(-?\d+)$`)
	alyCidr4Re  = regexp.MustCompile(`^(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}$`)
	alyCidr6Re  = regexp.MustCompile(`(?i)^[0-9a-f:]+/\d{1,3}$`)
	// the codes of a refusal of the key's rights (RAM), not of what was asked
	alyNoAccRe  = regexp.MustCompile(`(?i)Forbidden|NoPermission|NotAuthorized|AccessDenied|NoAuth|UnauthorizedOperation`)
	alySlowRe   = regexp.MustCompile(`Throttling|ServiceUnavailable|Flow`)
	alyPlaceRe  = regexp.MustCompile(`AccessPolicyDenied`)
	alyBadKeyRe = regexp.MustCompile(`InvalidAccessKeyId|SignatureDoesNotMatch|IncompleteSignature|InvalidTimeStamp|SignatureNonceUsed|InvalidSecurityToken`)
	alyShutRe   = regexp.MustCompile(`(?i)NotApplicable|NotFound\.Account|NotOpen|NotActivated|Unsubscribed`)
	alyStateRe  = regexp.MustCompile(`^(?:IncorrectInstanceStatus|InstanceLockedForSecurity|InstanceExpired|InstanceNotReady)`)
	// Simple Application Server's own: a rule gone between the read and the
	// write, and the 403s that are not about the key
	sasChangedRe = regexp.MustCompile(`^(?:InvalidRuleId\.NotFound|InvalidFirewallRule\.NotFound|NotFoundfirewallRuleId)$`)
	sasNot403Re  = regexp.MustCompile(`^(?:FirewallRule|Incorrect|InvalidParam|InvalidInstance\.|PaymentFailed|SnapshotLimit)`)
)

// alyWait: the pause before a throttled request is tried again; alyURL:
// where a request for host goes; alyNow: the time a reading is of; alyNonce:
// a request's signature nonce. The tests set each.
var (
	alyWait  = 900 * time.Millisecond
	alyURL   = func(host, pathQuery string) string { return "https://" + host + pathQuery }
	alyNow   = time.Now
	alyNonce = func() string {
		b := make([]byte, 16)
		rand.Read(b)
		return hex.EncodeToString(b)
	}
)

func init() {
	cloudProviders["aly"] = &cloudProvider{
		Name:      "Alibaba Cloud",
		Max:       alyKeysMax,
		PerMinute: alyPerMinute,
		Check:     alyCheck,
		Public:    []string{"keyId"},
		Read:      alyRead,
		Change: func(ctx context.Context, k cloudKey, c cloudChange) map[string]any {
			if !alyRegionRe.MatchString(c.Region) {
				return cloudFail("bad-request")
			}
			x := alyAt(ctx, alyKeyOf(k), c.Region, alyNow())
			switch c.Svc {
			case "ecs":
				return cloudTold(alyChange(x, c.Set, c.Add, c.Remove))
			case "sas":
				return cloudTold(sasChange(x, c.Set, c.Kind, c.Add, c.Remove))
			}
			return cloudFail("bad-request")
		},
		Power: func(ctx context.Context, k cloudKey, q cloudQuery) map[string]any {
			if !alyRegionRe.MatchString(q.Region) || !cloudPowerAction[q.Action] || !cloudRefOK(q.Ref) {
				return cloudFail("bad-request")
			}
			x := alyAt(ctx, alyKeyOf(k), q.Region, alyNow())
			switch q.Svc {
			case "ecs":
				return cloudTold(alyPower(x, q.Ref, q.Action))
			case "sas":
				return cloudTold(sasPower(x, q.Ref, q.Action))
			}
			return cloudFail("bad-request")
		},
	}
}

// alyCheck: the pair, of no region (the card asks where the account has
// instances); the key's ID names it.
func alyCheck(f map[string]string) (map[string]string, string, string) {
	c := map[string]string{"keyId": strings.TrimSpace(f["keyId"]), "secret": strings.TrimSpace(f["secret"])}
	if !alyIDRe.MatchString(c["keyId"]) || !alySecretRe.MatchString(c["secret"]) {
		return nil, "", "bad-token-shape"
	}
	return c, c["keyId"], ""
}

type alyKey struct{ id, secret string }

func alyKeyOf(k cloudKey) alyKey { return alyKey{id: k.F["keyId"], secret: k.F["secret"]} }

func alyRead(ctx context.Context, k cloudKey, q cloudQuery) any {
	key, now := alyKeyOf(k), alyNow()
	var out map[string]any
	switch q.Op {
	case "where":
		out = alyWhere(ctx, key, q.Svc, q.Known, now)
	case "bill":
		out = alyBill(alyAt(ctx, key, "", now))
	case "summary", "firewall", "detail":
		if !alyRegionRe.MatchString(q.Region) || (q.Op == "detail" && !cloudRefOK(q.Ref)) {
			return cloudFail("bad-request")
		}
		x := alyAt(ctx, key, q.Region, now)
		switch {
		case q.Svc == "ecs" && q.Op == "summary":
			out = alySummary(x)
		case q.Svc == "ecs" && q.Op == "firewall":
			out = alyFirewall(x)
		case q.Svc == "ecs":
			out = cloudBare(alyDetail(x, q.Ref))
		case q.Svc == "sas" && q.Op == "summary":
			out = sasSummary(x)
		case q.Svc == "sas" && q.Op == "firewall":
			out = sasFirewall(x)
		case q.Svc == "sas":
			out = cloudBare(sasDetail(x, q.Ref))
		default:
			return cloudFail("bad-request")
		}
	default:
		return cloudFail("bad-request")
	}
	return cloudTold(out)
}

// ── signing and calling ──

// alySign: the V3 signature over one request, the headers to send (host
// among them) and the canonical query string.
func alySign(keyID, secret, method, host, action, version string, query map[string]string, date, nonce, body string) (map[string]string, string) {
	cq := cloudSearch(query)
	h := map[string]string{"host": host, "x-acs-action": action, "x-acs-content-sha256": sha256Hex(body), "x-acs-date": date, "x-acs-signature-nonce": nonce, "x-acs-version": version}
	signed := make([]string, 0, len(h))
	for k := range h {
		signed = append(signed, k)
	}
	sort.Strings(signed)
	lines := make([]string, len(signed))
	for i, k := range signed {
		lines[i] = k + ":" + strings.TrimSpace(h[k])
	}
	canonical := strings.Join([]string{method, "/", cq, strings.Join(lines, "\n") + "\n", strings.Join(signed, ";"), h["x-acs-content-sha256"]}, "\n")
	sig := hex.EncodeToString(hmacSHA256([]byte(secret), "ACS3-HMAC-SHA256\n"+sha256Hex(canonical)))
	h["authorization"] = "ACS3-HMAC-SHA256 Credential=" + keyID + ",SignedHeaders=" + strings.Join(signed, ";") + ",Signature=" + sig
	return h, cq
}

// alyX: what one operation asks with.
type alyX struct {
	ctx    context.Context
	key    alyKey
	region string
	now    time.Time
	wait   time.Duration
	// far: the region's CloudMonitor did not answer (metrics)
	far atomic.Bool
}

func alyAt(ctx context.Context, k alyKey, region string, now time.Time) *alyX {
	return &alyX{ctx: ctx, key: k, region: region, now: now, wait: alyWait}
}

func (x *alyX) ms() int64 { return x.now.UnixMilli() }

// alyR: an answer's body, or the refusal (code: Alibaba Cloud's own, for
// telling what it says of an instance; it goes no further).
type alyR struct {
	data map[string]any
	fail map[string]any
	code string
}

func alyRefusal(code string, status int, sas bool) string {
	switch {
	case alySlowRe.MatchString(code) || status == 429:
		return "rate-limited"
	case alyPlaceRe.MatchString(code):
		// InvalidAccessKeyId.AccessPolicyDenied: the key is good, but its
		// network access policy does not take this computer's address
		return "ip-blocked"
	case alyBadKeyRe.MatchString(code) || (sas && code == "" && status == 401):
		return "bad-key"
	case sas && sasChangedRe.MatchString(code):
		return "changed"
	case alyNoAccRe.MatchString(code) || (status == 403 && !(sas && sasNot403Re.MatchString(code))):
		return "no-access"
	case alyShutRe.MatchString(code):
		return "not-open"
	}
	return "refused"
}

// call: one signed call. BSS answers its successes with a Code of its own
// and Success: true; a refusal is Success: false or another status. sas: as
// Simple Application Server's refusals are read.
func (x *alyX) call(host, version, action string, params map[string]string, ms time.Duration, sas bool) alyR {
	if strings.HasPrefix(host, "metrics.") && !cloudFreeTake("aly", 1) {
		return alyR{fail: cloudFreeOut()}
	}
	hs, cq := alySign(x.key.id, x.key.secret, "POST", host, action, version, params, time.Now().UTC().Format("2006-01-02T15:04:05Z"), alyNonce(), "")
	ctx, cancel := context.WithTimeout(x.ctx, ms)
	defer cancel()
	pq := "/"
	if cq != "" {
		pq += "?" + cq
	}
	req, err := http.NewRequestWithContext(ctx, "POST", alyURL(host, pq), nil)
	if err != nil {
		return alyR{fail: cloudFail("unreachable")}
	}
	for k, v := range hs {
		if k != "host" {
			req.Header.Set(k, v)
		}
	}
	req.Header.Set("accept", "application/json")
	req.Host = host
	res, err := cloudHTTP.Do(req)
	if err != nil {
		return alyR{fail: cloudFail("unreachable")}
	}
	defer res.Body.Close()
	// a redirect is not followed: the request is not sent on
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return alyR{fail: cloudFail("unreachable")}
	}
	var j any
	raw, err := io.ReadAll(io.LimitReader(res.Body, awsBodyMax+1))
	if err != nil {
		// it began and did not come to its end
		return alyR{fail: cloudFail("unreachable")}
	}
	if len(raw) <= awsBodyMax {
		j = alyJSON(raw)
	}
	m, isMap := j.(map[string]any)
	_, isArr := j.([]any)
	if res.StatusCode == 200 && (isMap || isArr) && !(isMap && m["Success"] == false) {
		if !isMap {
			m = map[string]any{}
		}
		return alyR{data: m}
	}
	code := ""
	if isMap {
		code, _ = m["Code"].(string)
	}
	return alyR{fail: cloudFail(alyRefusal(code, res.StatusCode, sas)), code: code}
}

// alyJSON: a body read as JSON.parse reads it (numbers kept as written), nil
// where it is not JSON.
func alyJSON(raw []byte) any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var j any
	if dec.Decode(&j) != nil {
		return nil
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil
	}
	return j
}

// calm: a call throttled is tried once more, a little later.
func (x *alyX) calm(host, version, action string, params map[string]string, sas bool) alyR {
	r := x.call(host, version, action, params, alyCallMS, sas)
	if r.fail == nil || r.fail["error"] != "rate-limited" {
		return r
	}
	cloudPause(x.ctx, x.wait)
	return x.call(host, version, action, params, alyCallMS, sas)
}

// alyMetricsFar: CloudMonitor's host in Singapore answers for every region
// (2026-12-30: 480 hours of a Shanghai instance, the same from both), and is
// asked where a region's own does not answer: the mainland's often do not
// answer a network abroad.
const (
	alyMetricsFar  = "metrics.ap-southeast-1.aliyuncs.com"
	alyMetricsNear = 5 * time.Second
)

// metrics: one reading of CloudMonitor. Once the region's own host has not
// answered, the rest of what this operation asks goes to the other.
func (x *alyX) metrics(params map[string]string) alyR {
	near := "metrics." + x.region + ".aliyuncs.com"
	if near != alyMetricsFar && !x.far.Load() {
		r := x.call(near, "2019-01-01", "DescribeMetricList", params, alyMetricsNear, false)
		if r.fail == nil || r.fail["error"] != "unreachable" || x.ctx.Err() != nil {
			return r
		}
		x.far.Store(true)
	}
	return x.call(alyMetricsFar, "2019-01-01", "DescribeMetricList", params, alyCallMS, false)
}

func (x *alyX) ecs(action string, params map[string]string) alyR {
	p := map[string]string{"RegionId": x.region}
	for k, v := range params {
		p[k] = v
	}
	return x.calm("ecs."+x.region+".aliyuncs.com", "2014-05-26", action, p, false)
}

// ── what the answers hold ──

// alyIn: a list two levels down (Instances.Instance), [] where there is none.
func alyIn(m map[string]any, a, b string) []any { return jArr(jObj(m[a])[b]) }

func alyObjs(l []any) []map[string]any {
	out := []map[string]any{}
	for _, v := range l {
		if o := jObj(v); o != nil {
			out = append(out, o)
		}
	}
	return out
}

func alyOr(s, or string) string {
	if s != "" {
		return s
	}
	return or
}

// jsStringOf: String(v) of a value an answer holds.
func jsStringOf(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case json.Number:
		if f, err := x.Float64(); err == nil {
			return jsNum(f)
		}
		return x.String()
	case float64:
		return jsNum(x)
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			if e != nil {
				parts[i] = jsStringOf(e)
			}
		}
		return strings.Join(parts, ",")
	}
	return "[object Object]"
}

// jsS: String(m[k]), "undefined" where m has no k.
func jsS(m map[string]any, k string) string {
	v, has := m[k]
	if !has {
		return "undefined"
	}
	return jsStringOf(v)
}

// jsOr: m[a] || m[b] || …, nil where none holds anything.
func jsOr(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if alTruthy(m[k]) {
			return m[k]
		}
	}
	return nil
}

// ── instances ──

type alyIns = map[string]any

// alyInstances: the region's instances, every page (at most three of 100);
// more: a page was left unread.
func alyInstances(x *alyX) ([]alyIns, bool, map[string]any) {
	list := []alyIns{}
	token := ""
	for page := 0; page < 3; page++ {
		p := map[string]string{"MaxResults": "100"}
		if token != "" {
			p["NextToken"] = token
		}
		r := x.ecs("DescribeInstances", p)
		if r.fail != nil {
			return nil, false, r.fail
		}
		for _, v := range alyIn(r.data, "Instances", "Instance") {
			o := jObj(v)
			id, _ := o["InstanceId"].(string)
			if o == nil || !alyInsRe.MatchString(id) {
				continue
			}
			pub := []string{}
			for _, a := range append(alyIn(o, "PublicIpAddress", "IpAddress"), alyEip(o)...) {
				if s, ok := a.(string); ok && s != "" {
					pub = append(pub, cloudCut(s, 40))
				}
			}
			v6 := []string{}
			for _, n := range alyIn(o, "NetworkInterfaces", "NetworkInterface") {
				for _, a := range alyIn(jObj(n), "Ipv6Sets", "Ipv6Set") {
					if s, ok := jObj(a)["Ipv6Address"].(string); ok {
						v6 = append(v6, cloudCut(s, 60))
					}
				}
			}
			priv := []string{}
			for _, a := range alyIn(jObj(o["VpcAttributes"]), "PrivateIpAddress", "IpAddress") {
				if s, ok := a.(string); ok {
					priv = append(priv, cloudCut(s, 40))
				}
			}
			sets := []string{}
			for _, a := range alyIn(o, "SecurityGroupIds", "SecurityGroupId") {
				if s, ok := a.(string); ok && alySGRe.MatchString(s) {
					sets = append(sets, s)
				}
			}
			lock := ""
			if l := alyIn(o, "OperationLocks", "LockReason"); len(l) > 0 {
				lock = jText(jObj(l[0])["LockReason"], 30)
			}
			prepaid := o["InstanceChargeType"] == "PrePaid"
			charge, net, expires := "postpaid", "", int64(0)
			if prepaid {
				charge, expires = "prepaid", cloudWhen(jStr(o["ExpiredTime"]))
			}
			switch o["InternetChargeType"] {
			case "PayByTraffic":
				net = "traffic"
			case "PayByBandwidth":
				net = "bandwidth"
			}
			list = append(list, alyIns{
				"id": id, "ref": id, "name": alyOr(jText(o["InstanceName"], 80), id), "host": jText(o["HostName"], 80), "state": jText(o["Status"], 20), "type": jText(o["InstanceType"], 40),
				"cpu": jFin(o["Cpu"]), "mem": cloudR1(jFin(o["Memory"]) / 1024), "zone": jText(o["ZoneId"], 40), "os": jText(o["OSName"], 80),
				"charge": charge, "net": net, "mbps": jFin(o["InternetMaxBandwidthOut"]), "expires": expires, "release": cloudWhen(jStr(o["AutoReleaseTime"])), "created": cloudWhen(jStr(o["CreationTime"])),
				"stopped": jText(o["StoppedMode"], 30), "lock": lock, "ip4": pub, "ip6": v6, "priv": priv, "sets": sets,
			})
		}
		token = jStr(r.data["NextToken"])
		if token == "" {
			break
		}
	}
	return list, token != "", nil
}

// alyEip: an instance's elastic address, where it has one.
func alyEip(o map[string]any) []any {
	if e := jObj(o["EipAddress"]); alTruthy(e["IpAddress"]) {
		return []any{e["IpAddress"]}
	}
	return nil
}

// alyWhose: whose the pair is, as a mark made of the account's number, the
// same for every key of that account; "" when that was not answered.
// GetCallerIdentity, which any key may ask.
func alyWhose(x *alyX, ms time.Duration) string {
	who := func(host string) alyR {
		return x.call(host, "2015-04-01", "GetCallerIdentity", map[string]string{}, ms, false)
	}
	r := who("sts.aliyuncs.com")
	if r.fail != nil && r.fail["error"] == "unreachable" {
		r = who("sts.cn-hangzhou.aliyuncs.com")
	}
	n := ""
	if r.fail == nil && alTruthy(r.data["AccountId"]) {
		n = jsStringOf(r.data["AccountId"])
		if num, ok := r.data["AccountId"].(json.Number); ok {
			n = num.String()
		}
	}
	if !alyAcctRe.MatchString(n) {
		return ""
	}
	return sha256Hex("aly " + n)[:16]
}

// ── the regions an account has instances in ──

// alyKnown: those asked when the key may not list them, less the finance and
// dedicated regions, which take an account of their own, and those closed.
// Simple Application Server is in all but the last eight of ECS's.
var alyKnown = []string{"cn-hangzhou", "cn-shanghai", "cn-beijing", "cn-shenzhen", "cn-hongkong", "cn-qingdao", "cn-zhangjiakou", "cn-huhehaote", "cn-wulanchabu", "cn-nanjing", "cn-fuzhou", "cn-heyuan", "cn-guangzhou", "cn-chengdu", "cn-wuhan-lr",
	"ap-northeast-1", "ap-northeast-2", "ap-southeast-1", "ap-southeast-3", "ap-southeast-5", "ap-southeast-6", "ap-southeast-7", "us-east-1", "us-west-1", "eu-central-1", "eu-west-1", "me-central-1"}

type alyWhereSvc struct {
	known               []string
	host, version, list string
	names               func(d map[string]any) []any
	one                 string
	page                map[string]string
	some                func(d map[string]any) bool
}

var alyWheres = map[string]alyWhereSvc{
	"ecs": {
		known: append(append([]string{}, alyKnown...), "ap-southeast-8", "cn-zhongwei", "us-southeast-1", "na-south-1", "sa-east-1", "eu-west-2", "eu-west-3", "me-east-1"),
		host:  "ecs", version: "2014-05-26", list: "DescribeRegions",
		names: func(d map[string]any) []any { return alyIn(d, "Regions", "Region") },
		one:   "DescribeInstances", page: map[string]string{"MaxResults": "10"},
		some: func(d map[string]any) bool {
			return len(alyIn(d, "Instances", "Instance")) > 0 || jStr(d["NextToken"]) != ""
		},
	},
	"sas": {
		known: alyKnown, host: "swas", version: "2020-06-01", list: "ListRegions",
		names: func(d map[string]any) []any { return jArr(d["Regions"]) },
		one:   "ListInstances", page: map[string]string{"PageSize": "10", "PageNumber": "1"},
		some: func(d map[string]any) bool { return len(jArr(d["Instances"])) > 0 },
	},
}

// alyWhere: the regions with instances of one service, as awsWhere gives
// AWS's: { ok, svc, captured_at, owner, regions, missed } or a refusal.
// known: the regions the card knew some in, asked too where the key may not
// list them. At most 50 requests: the list, asked of two regions at once, as
// either has all of them and one may be out of reach; whose key it is; one a
// region, six of them tried twice.
func alyWhere(ctx context.Context, k alyKey, svc string, known []string, now time.Time) map[string]any {
	S, ok := alyWheres[svc]
	if !ok {
		return cloudFail("bad-request")
	}
	x := alyAt(ctx, k, "", now)
	var mu sync.Mutex
	redo := alyRedo
	ask := func(region, action string, params map[string]string) alyR {
		host := S.host + "." + region + ".aliyuncs.com"
		r := x.call(host, S.version, action, params, alyWhereMS, false)
		if r.fail == nil || r.fail["error"] != "rate-limited" {
			return r
		}
		mu.Lock()
		again := redo > 0
		if again {
			redo--
		}
		mu.Unlock()
		if !again {
			return r
		}
		cloudPause(ctx, x.wait)
		return x.call(host, S.version, action, params, alyWhereMS, false)
	}
	var here, there alyR
	var owner string
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); here = ask("cn-hangzhou", S.list, map[string]string{}) }()
	go func() { defer wg.Done(); there = ask("ap-southeast-1", S.list, map[string]string{}) }()
	go func() { defer wg.Done(); owner = alyWhose(x, alyWhereMS) }()
	wg.Wait()
	l := here
	if here.fail != nil && (there.fail == nil || here.fail["error"] == "unreachable") {
		l = there
	}
	if l.fail != nil {
		switch l.fail["error"] {
		case "bad-key", "ip-blocked", "unreachable", "rate-limited":
			return l.fail
		}
	}
	names := []string{}
	if l.fail == nil {
		for _, r := range S.names(l.data) {
			if n, ok := jObj(r)["RegionId"].(string); ok && alyRegionRe.MatchString(n) {
				names = append(names, n)
			}
		}
		names = cloudFirst(cloudUniq(names), alyRegionsMax)
	}
	if len(names) == 0 {
		all := append([]string{}, S.known...)
		for _, n := range known {
			if alyRegionRe.MatchString(n) {
				all = append(all, n)
			}
		}
		names = cloudFirst(cloudUniq(all), alyRegionsMax)
	}
	said := make([]alyR, len(names))
	cloudEach(alyAtOnce, len(names), func(i int) {
		p := map[string]string{"RegionId": names[i]}
		for k, v := range S.page {
			p[k] = v
		}
		said[i] = ask(names[i], S.one, p)
	})
	errs := []map[string]any{}
	for _, r := range said {
		if r.fail != nil {
			errs = append(errs, r.fail)
		}
	}
	// the key was taken for the list: a region that does not know it is
	// closed, and says less than one that answered otherwise
	if len(errs) == len(said) && len(errs) > 0 {
		for _, f := range errs {
			if f["error"] == "no-access" {
				return f
			}
		}
		for _, f := range errs {
			if f["error"] != "bad-key" {
				return f
			}
		}
		return errs[0]
	}
	regions, missed := []string{}, []string{}
	for i, n := range names {
		switch {
		case said[i].fail == nil && S.some(said[i].data):
			regions = append(regions, n)
		case said[i].fail != nil && !awsOff[said[i].fail["error"].(string)]:
			missed = append(missed, n)
		}
	}
	return map[string]any{"ok": true, "svc": svc, "captured_at": now.Unix(), "owner": owner, "regions": regions, "missed": missed}
}

// ── the account's balance and bill ──

// alyBSS: the China site's endpoint first; an international account answers
// on the other.
func (x *alyX) bss(action string, params map[string]string) alyR {
	r := x.calm("business.aliyuncs.com", "2017-12-14", action, params, false)
	if r.fail != nil && (r.fail["error"] == "not-open" || r.fail["error"] == "refused") {
		if i := x.calm("business.ap-southeast-1.aliyuncs.com", "2017-12-14", action, params, false); i.fail == nil {
			r = i
		}
	}
	return r
}

// alyBilled: a month's bill by product, in the order they came.
type alyBilled struct {
	sum   float64
	cur   string
	order []string
	by    map[string]float64
}

func alyBillOf(d map[string]any) *alyBilled {
	b := &alyBilled{by: map[string]float64{}}
	for _, it := range alyObjs(alyIn(d, "Items", "Item")) {
		v := jFin(it["PretaxAmount"])
		k := alyOr(jText(jsOr(it, "ProductName", "ProductCode"), 60), "—")
		b.sum += v
		if b.cur == "" && alTruthy(it["Currency"]) {
			b.cur = jText(it["Currency"], 8)
		}
		if _, has := b.by[k]; !has {
			b.order = append(b.order, k)
		}
		b.by[k] += v
	}
	return b
}

// alyBill: what the account has left and what it has cost, which no region
// divides: QueryAccountBalance, and QueryBillOverview for this month and last
// (Beijing time's months, UTC+8, as BSS counts them). { ok, captured_at,
// year, month, owner, balance | balance_error, bill | bill_error }, as
// awsBill gives AWS's: last, the whole of last month; same, null, as BSS
// gives a month's total alone. A key Alibaba Cloud does not take, or no
// answer, is a refusal.
func alyBill(x *alyX) map[string]any {
	b8 := x.now.Add(8 * time.Hour).UTC()
	y, m := b8.Year(), int(b8.Month())
	cycle := func(yy, mm int) string { return fmt.Sprintf("%d-%02d", yy, mm) }
	py, pm := y, m-1
	if m == 1 {
		py, pm = y-1, 12
	}
	var bal, bill, past alyR
	var owner string
	var wg sync.WaitGroup
	wg.Add(4)
	go func() { defer wg.Done(); bal = x.bss("QueryAccountBalance", map[string]string{}) }()
	go func() {
		defer wg.Done()
		bill = x.bss("QueryBillOverview", map[string]string{"BillingCycle": cycle(y, m)})
	}()
	go func() {
		defer wg.Done()
		past = x.bss("QueryBillOverview", map[string]string{"BillingCycle": cycle(py, pm)})
	}()
	go func() { defer wg.Done(); owner = alyWhose(x, alyCallMS) }()
	wg.Wait()
	if bal.fail != nil && bill.fail != nil {
		for _, e := range []string{"bad-key", "ip-blocked", "unreachable", "rate-limited"} {
			for _, f := range []map[string]any{bal.fail, bill.fail} {
				if f["error"] == e {
					return f
				}
			}
		}
	}
	out := map[string]any{"ok": true, "captured_at": x.now.Unix(), "year": y, "month": m, "owner": owner}
	balCur := ""
	if alTruthy(bal.data["Data"]) {
		d := jObj(bal.data["Data"])
		balCur = jText(d["Currency"], 8)
		out["balance"] = map[string]any{"amount": jFin(d["AvailableAmount"]), "credit": jFin(d["CreditAmount"]), "currency": balCur}
	} else {
		out["balance_error"] = alyErr(bal.fail)
	}
	if alTruthy(bill.data["Data"]) {
		b := alyBillOf(jObj(bill.data["Data"]))
		var p *alyBilled
		if alTruthy(past.data["Data"]) {
			p = alyBillOf(jObj(past.data["Data"]))
		}
		cur := b.cur
		if cur == "" {
			cur = balCur
		}
		if cur == "" && p != nil {
			cur = p.cur
		}
		type top struct {
			name   string
			amount float64
		}
		tops := []top{}
		for _, n := range b.order {
			tops = append(tops, top{n, cloudR2(b.by[n])})
		}
		sort.SliceStable(tops, func(i, j int) bool { return tops[i].amount > tops[j].amount })
		l := []any{}
		for _, t := range tops {
			if t.amount <= 0 || len(l) >= 14 {
				continue
			}
			o := map[string]any{"name": t.name, "amount": t.amount, "last": nil, "same": nil}
			if p != nil {
				o["last"] = cloudR2(p.by[t.name])
			}
			l = append(l, o)
		}
		bo := map[string]any{"amount": cloudR2(b.sum), "currency": cur, "last": nil, "same": nil, "top": l}
		if p != nil {
			bo["last"] = cloudR2(p.sum)
		}
		out["bill"] = bo
	} else {
		out["bill_error"] = alyErr(bill.fail)
	}
	return out
}

// alyErr: a refusal's kind, refused where there was none to say.
func alyErr(f map[string]any) any {
	if f != nil {
		return f["error"]
	}
	return "refused"
}

// ── the summary ──

// alyTraffic: what each instance sent to the internet this month, a day at a
// time (bytes): CloudMonitor keeps the public address's outbound rate as an
// average an hour, which times the hour, or the part of it gone, is what was
// sent. A day with no reading at all is null, not 0. The month is Beijing
// time's, as the bill's is. → days by instance, or the refusal.
func alyTraffic(x *alyX, list []alyIns) (map[string][]any, map[string]any) {
	b8 := x.now.Add(8 * time.Hour).UTC()
	first := time.Date(b8.Year(), b8.Month(), 1, 0, 0, 0, 0, time.UTC)
	start := first.UnixMilli() - 8*3600000
	days := int(math.Round(float64(first.AddDate(0, 1, 0).UnixMilli()-first.UnixMilli()) / 86400000))
	now := x.ms()
	some := []alyIns{}
	for _, i := range list {
		if len(i["ip4"].([]string)) > 0 && len(some) < 10 {
			some = append(some, i)
		}
	}
	out := map[string][]any{}
	var fail map[string]any
	var mu sync.Mutex
	cloudEach(len(some), len(some), func(k int) {
		id := some[k]["id"].(string)
		pts := []any{}
		token := ""
		for page := 0; page < 3; page++ {
			p := map[string]string{"Namespace": "acs_ecs_dashboard", "MetricName": "VPC_PublicIP_InternetOutRate", "Period": "3600",
				// the interval is open at its start: from a second before the
				// month, so its first hour is in
				"StartTime": strconv.FormatInt(start-1000, 10), "EndTime": strconv.FormatInt(now, 10),
				"Dimensions": alyDims(id), "Length": "1000"}
			if token != "" {
				p["NextToken"] = token
			}
			r := x.metrics(p)
			if r.fail != nil && r.fail["error"] == "rate-limited" {
				cloudPause(x.ctx, x.wait)
				r = x.metrics(p)
			}
			if r.fail != nil {
				if len(pts) == 0 {
					mu.Lock()
					if fail == nil {
						fail = r.fail
					}
					mu.Unlock()
					return
				}
				break
			}
			// JSON in a string; anything else is read as none
			if s, ok := r.data["Datapoints"].(string); ok && s != "" {
				if a, ok := alyJSON([]byte(s)).([]any); ok {
					pts = append(pts, a...)
				}
			}
			token = jStr(r.data["NextToken"])
			if token == "" {
				break
			}
		}
		d := make([]*float64, days)
		for _, v := range pts {
			p := jObj(v)
			t := jFin(p["timestamp"])
			at := int(math.Floor((t - float64(start)) / 86400000))
			if !(t >= float64(start) && at < days) {
				continue
			}
			add := jFin(p["Average"]) * math.Max(0, math.Min(3600000, float64(now)-t)) / 8000
			if d[at] == nil {
				d[at] = new(float64)
			}
			*d[at] += add
		}
		l := make([]any, days)
		for i, v := range d {
			if v != nil {
				l[i] = jsRound(*v)
			}
		}
		mu.Lock()
		out[id] = l
		mu.Unlock()
	})
	if len(out) > 0 || fail == nil {
		return out, nil
	}
	return nil, fail
}

// alyDims: CloudMonitor's dimensions of one instance.
func alyDims(id string) string {
	b, _ := ociJSON([]map[string]string{{"instanceId": id}})
	return string(b)
}

// alySummary: { ok, region, captured_at, year, month, label, instances,
// count, more[, traffic_error] }.
func alySummary(x *alyX) map[string]any {
	b8 := x.now.Add(8 * time.Hour).UTC()
	list, more, fail := alyInstances(x)
	if fail != nil {
		return fail
	}
	pre := []string{}
	for _, i := range list {
		if i["charge"] == "prepaid" {
			pre = append(pre, i["id"].(string))
		}
	}
	var renew alyR
	var days map[string][]any
	var tfail map[string]any
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if len(pre) > 0 {
			renew = x.ecs("DescribeInstanceAutoRenewAttribute", map[string]string{"InstanceId": strings.Join(cloudFirst(pre, 100), ","), "PageSize": "100", "PageNumber": "1"})
		}
	}()
	go func() { defer wg.Done(); days, tfail = alyTraffic(x, list) }()
	wg.Wait()
	// an instance whose renewal was not read has none: unknown, not off
	for _, a := range alyObjs(alyIn(renew.data, "InstanceRenewAttributes", "InstanceRenewAttribute")) {
		for _, i := range list {
			if i["id"] == a["InstanceId"] {
				i["renew"] = a["AutoRenewEnabled"] == true || a["RenewalStatus"] == "AutoRenewal"
				break
			}
		}
	}
	for _, i := range list {
		d, ok := days[i["id"].(string)]
		if !ok {
			continue
		}
		i["daily"] = d
		var sum float64
		any := false
		for _, v := range d {
			if v != nil {
				any = true
				sum += v.(float64)
			}
		}
		i["out"] = nil
		if any {
			i["out"] = sum
		}
	}
	shown := make([]any, 0, min(40, len(list)))
	for _, i := range cloudFirstIns(list, 40) {
		shown = append(shown, i)
	}
	out := map[string]any{"ok": true, "region": x.region, "captured_at": x.now.Unix(), "year": b8.Year(), "month": int(b8.Month()), "label": "", "instances": shown, "count": len(list), "more": more}
	if tfail != nil {
		out["traffic_error"] = tfail["error"]
	}
	return out
}

func cloudFirstIns(l []alyIns, n int) []alyIns {
	if len(l) > n {
		return l[:n]
	}
	return l
}

// ── rules ──

// alyAccess: what a rule lets in, as Alibaba Cloud keeps it: a rule edited in
// place keeps its id, so a removal names this too.
var alyAccess = []string{"Direction", "IpProtocol", "PortRange", "SourcePortRange", "SourceCidrIp", "Ipv6SourceCidrIp", "SourceGroupId", "SourceGroupOwnerAccount", "SourceGroupOwnerId", "SourcePrefixListId", "DestCidrIp", "Ipv6DestCidrIp", "PortRangeListId", "Policy", "Priority", "NicType"}

func alyMark(p map[string]any) string {
	l := make([]string, len(alyAccess))
	for i, k := range alyAccess {
		if p[k] != nil {
			l[i] = jsStringOf(p[k])
		}
	}
	b, _ := ociJSON(l)
	return sha256Hex(string(b))[:18]
}

var alyProto = map[string]string{"tcp": "tcp", "udp": "udp", "icmp": "icmp", "icmpv6": "icmp6", "all": "all", "gre": "gre"}

// alyOrS: String(v || ”).
func alyOrS(v any) string {
	if !alTruthy(v) {
		return ""
	}
	return jsStringOf(v)
}

func alyShown(p map[string]any) map[string]any {
	ipp := alyOrS(p["IpProtocol"])
	proto, ok := alyProto[strings.ToLower(ipp)]
	if !ok {
		proto = "p" + strings.ToLower(cloudCut(ipp, 6))
	}
	var from, to any
	if m := alyPortsRe.FindStringSubmatch(alyOrS(p["PortRange"])); m != nil && (proto == "tcp" || proto == "udp") {
		if a, _ := strconv.ParseFloat(m[1], 64); a > 0 {
			from = a
		}
		if b, _ := strconv.ParseFloat(m[2], 64); b > 0 {
			to = b
		}
	}
	kind := "other"
	switch {
	case alTruthy(p["SourceCidrIp"]) || alTruthy(p["Ipv6SourceCidrIp"]):
		kind = "cidr"
	case alTruthy(p["SourceGroupId"]):
		kind = "group"
	case alTruthy(p["SourcePrefixListId"]):
		kind = "list"
	}
	r := map[string]any{
		"ref": "id:" + jText(p["SecurityGroupRuleId"], 60) + "~" + alyMark(p), "proto": proto, "from": from, "to": to,
		"src": jText(jsOr(p, "SourceCidrIp", "Ipv6SourceCidrIp", "SourceGroupId", "SourcePrefixListId"), 120), "kind": kind, "note": jText(p["Description"], 200),
	}
	if strings.ToLower(alyOrS(p["Policy"])) == "drop" {
		r["deny"] = true
	}
	if f := jFin(p["Priority"]); f != 0 {
		r["prio"] = f
	}
	if alTruthy(p["SourcePortRange"]) && p["SourcePortRange"] != "-1/-1" {
		r["sp"] = jText(p["SourcePortRange"], 20)
	}
	// limited in ways this card does not write (a destination within the
	// group, a port list): shown, not changed
	if alTruthy(p["DestCidrIp"]) || alTruthy(p["Ipv6DestCidrIp"]) || alTruthy(p["PortRangeListId"]) {
		r["lim"] = true
	}
	if alTruthy(p["PortRangeListId"]) {
		r["pl"] = jText(p["PortRangeListId"], 40)
	}
	return r
}

// alyRules: a security group's inbound rules as they are kept, and its name.
func alyRules(x *alyX, sg string) ([]map[string]any, string, map[string]any) {
	out, name, token := []map[string]any{}, "", ""
	for page := 0; page < 3; page++ {
		p := map[string]string{"SecurityGroupId": sg, "Direction": "ingress", "MaxResults": "1000"}
		if token != "" {
			p["NextToken"] = token
		}
		r := x.ecs("DescribeSecurityGroupAttribute", p)
		if r.fail != nil {
			return nil, "", r.fail
		}
		if name == "" {
			name = jText(r.data["SecurityGroupName"], 80)
		}
		for _, v := range alyIn(r.data, "Permissions", "Permission") {
			p := jObj(v)
			if p == nil {
				if alTruthy(v) {
					p = map[string]any{}
				} else {
					continue
				}
			}
			dir := "ingress"
			if alTruthy(p["Direction"]) {
				dir = jsStringOf(p["Direction"])
			}
			id, _ := p["SecurityGroupRuleId"].(string)
			if dir == "ingress" && alyRuleIDRe.MatchString(id) {
				out = append(out, p)
			}
		}
		token = jStr(r.data["NextToken"])
		if token == "" {
			break
		}
	}
	return out, name, nil
}

// alyFirewall: each instance's security groups and their inbound rules.
func alyFirewall(x *alyX) map[string]any {
	list, more, fail := alyInstances(x)
	if fail != nil {
		return fail
	}
	type set struct {
		id string
		of []string
		m  map[string]any
	}
	sets, by := []*set{}, map[string]*set{}
	machines := []any{}
	for _, i := range list {
		for _, id := range i["sets"].([]string) {
			s := by[id]
			if s == nil {
				s = &set{id: id, of: []string{}}
				by[id] = s
				sets = append(sets, s)
			}
			s.of = append(s.of, i["id"].(string))
		}
		machines = append(machines, map[string]any{"key": i["id"], "name": i["name"], "host": i["host"], "state": i["state"], "shape": i["type"], "ad": i["zone"], "ip4": i["ip4"], "ip6": i["ip6"], "priv": i["priv"], "sets": i["sets"]})
	}
	var mu sync.Mutex
	partial := ""
	cloudEach(alyAtOnce, len(sets), func(k int) {
		s := sets[k]
		s.m = map[string]any{"id": s.id, "kind": "sg", "of": s.of}
		raw, name, f := alyRules(x, s.id)
		if f != nil {
			s.m["error"] = f["error"]
			mu.Lock()
			if partial == "" {
				partial = f["error"].(string)
			}
			mu.Unlock()
			return
		}
		rules := make([]any, len(raw))
		for i, p := range raw {
			rules[i] = alyShown(p)
		}
		s.m["name"], s.m["rules"] = name, rules
	})
	l := make([]any, len(sets))
	for i, s := range sets {
		l[i] = s.m
	}
	return map[string]any{"ok": true, "region": x.region, "captured_at": x.now.Unix(), "machines": machines, "sets": l, "partial": partial, "count": len(list), "more": more}
}

// alyRule: a rule from the card, as AuthorizeSecurityGroup takes it; nil
// when it is not one this card makes.
func alyRule(raw json.RawMessage) map[string]any {
	x, ok := cloudRuleOf(raw)
	if !ok {
		return nil
	}
	proto, _ := x.Proto.(string)
	P, ok := map[string]string{"tcp": "TCP", "udp": "UDP", "icmp": "ICMP", "icmp6": "ICMPv6", "all": "ALL"}[proto]
	if !ok {
		return nil
	}
	src := ""
	if s, ok := x.Src.(string); ok {
		src = strings.TrimSpace(s)
	}
	v4 := alyCidr4Re.MatchString(src)
	v6 := !v4 && alyCidr6Re.MatchString(src)
	if !v4 && !v6 {
		return nil
	}
	rng := "-1/-1"
	ranged := proto == "tcp" || proto == "udp"
	switch {
	case ranged && x.From == nil && x.To == nil:
		// no ports named is every port, which a security group writes 1/65535
		rng = "1/65535"
	case ranged:
		from, fok := jsPlus(x.From)
		to, tok := jsPlus(x.To)
		if !fok || !tok || !(from >= 1 && to >= from && to <= 65535) || from != math.Trunc(from) || to != math.Trunc(to) {
			return nil
		}
		rng = jsNum(from) + "/" + jsNum(to)
	}
	// a copied rule keeps its priority; a new one takes the highest, 1
	prio := 1.0
	if x.Prio != nil {
		var pok bool
		if prio, pok = jsPlus(x.Prio); !pok {
			return nil
		}
	}
	if !(prio >= 1 && prio <= 100) || prio != math.Trunc(prio) {
		return nil
	}
	r := map[string]any{"IpProtocol": P, "PortRange": rng, "Policy": "accept", "Priority": jsNum(prio)}
	if v4 {
		r["SourceCidrIp"] = src
	} else {
		r["Ipv6SourceCidrIp"] = src
	}
	if s, ok := x.Note.(string); ok {
		if note := cloudCut(s, 200); note != "" {
			r["Description"] = note
		}
	}
	return r
}

// alySame: an existing rule that lets in what one being added would, and no
// less: no source port, destination or port list of its own, and a priority
// as strong.
func alySame(a, b map[string]any) bool {
	pol := func(m map[string]any) string {
		if !alTruthy(m["Policy"]) {
			return "accept"
		}
		return strings.ToLower(jsStringOf(m["Policy"]))
	}
	src := func(m map[string]any) any {
		if v := jsOr(m, "SourceCidrIp", "Ipv6SourceCidrIp"); v != nil {
			return v
		}
		return ""
	}
	prio := func(m map[string]any) float64 {
		if f := jFin(m["Priority"]); f != 0 {
			return f
		}
		return 1
	}
	return strings.ToLower(jsS(a, "IpProtocol")) == strings.ToLower(jsS(b, "IpProtocol")) && jsS(a, "PortRange") == jsS(b, "PortRange") &&
		jsSame(src(a), src(b), true) && pol(a) == pol(b) &&
		(!alTruthy(a["SourcePortRange"]) || a["SourcePortRange"] == "-1/-1") && !alTruthy(a["DestCidrIp"]) && !alTruthy(a["Ipv6DestCidrIp"]) && !alTruthy(a["PortRangeListId"]) &&
		prio(a) <= prio(b)
}

type alyHeld struct {
	i  int
	id string
	p  map[string]any
}

type alyFresh struct {
	i int
	w map[string]any
}

// alyChange: rules added to one security group and others taken from it:
// { ok, added, existed, removed, gone, did } or a refusal (with did, as far
// as it went, once something was written). A rule to be taken is named by
// what it let in when it was read: one changed in place since is not taken,
// and nothing is written (changed).
func alyChange(x *alyX, set string, add []json.RawMessage, remove []string) map[string]any {
	if !alySGRe.MatchString(set) || len(add)+len(remove) < 1 || len(add) > 50 || len(remove) > 50 {
		return cloudFail("bad-request")
	}
	want := make([]map[string]any, len(add))
	for i, a := range add {
		if want[i] = alyRule(a); want[i] == nil {
			return cloudFail("bad-rule")
		}
	}
	named := make([][]string, len(remove))
	for i, r := range remove {
		if named[i] = alyRemoveRe.FindStringSubmatch(r); named[i] == nil {
			return cloudFail("bad-request")
		}
	}
	cur, _, fail := alyRules(x, set)
	if fail != nil {
		return fail
	}
	addDid, rmDid := make([]string, len(want)), make([]string, len(named))
	here := []alyHeld{}
	for i, n := range named {
		var p map[string]any
		for _, c := range cur {
			if c["SecurityGroupRuleId"] == n[1] {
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
		if alyMark(p) != n[2] {
			return cloudFail("changed")
		}
		here = append(here, alyHeld{i, n[1], p})
	}
	// a rule taken away and the same let back in, in one request, is not a
	// change this makes: the one added would be found there already, then
	// taken away with the other
	for _, w := range want {
		for _, h := range here {
			if alySame(h.p, w) {
				return cloudFail("bad-request")
			}
		}
	}
	fresh := []alyFresh{}
	for i, w := range want {
		there := false
		for _, p := range cur {
			there = there || alySame(p, w)
		}
		for _, f := range fresh {
			there = there || alySame(f.w, w)
		}
		if there {
			addDid[i] = "existed"
		} else {
			fresh = append(fresh, alyFresh{i, w})
		}
	}
	// what is added first: a source moved to a new address keeps its way in
	// until the old one goes
	if len(fresh) > 0 {
		params := map[string]string{"SecurityGroupId": set}
		for n, f := range fresh {
			for k, v := range f.w {
				params["Permissions."+strconv.Itoa(n+1)+"."+k] = v.(string)
			}
		}
		if a := x.ecs("AuthorizeSecurityGroup", params); a.fail != nil {
			return cloudFailed(a.fail, addDid, rmDid)
		}
		for _, f := range fresh {
			addDid[f.i] = "added"
		}
	}
	if len(here) > 0 {
		params := map[string]string{"SecurityGroupId": set}
		for n, h := range here {
			params["SecurityGroupRuleId."+strconv.Itoa(n+1)] = h.id
		}
		if d := x.ecs("RevokeSecurityGroup", params); d.fail != nil {
			return cloudFailed(d.fail, addDid, rmDid)
		}
		for _, h := range here {
			rmDid[h.i] = "removed"
		}
	}
	return cloudTally(addDid, rmDid, nil)
}

// ── one instance ──

// alyNumOf: a reading, a number or a string of one (never 0 in place of
// none).
func alyNumOf(v any) (float64, bool) {
	if s, ok := v.(string); ok {
		t := strings.TrimSpace(s)
		if t == "" {
			return 0, false
		}
		f, err := strconv.ParseFloat(t, 64)
		return f, err == nil && !math.IsInf(f, 0) && !math.IsNaN(f)
	}
	return jNum(v)
}

// alyPoints: CloudMonitor's readings, which come as JSON in a string ("" or
// "[]" for none).
func alyPoints(d any) []map[string]any {
	a := d
	if s, ok := d.(string); ok {
		a = []any{}
		if strings.TrimSpace(s) != "" {
			a = alyJSON([]byte(s))
		}
	}
	return alyObjs(jArr(a))
}

// alyHours: one measure's readings over the 24 hours from from (seconds; the
// last hour is the one now), each counted in the hour its period starts in.
// how: mean, the average of the hour's Average; max, the highest Maximum (or
// Average, where a reading has none); both in percent, to a tenth. sum: each
// Average, a rate a second, times the part of its period gone by and times
// scale: the bytes of the hour. An hour with no reading is null.
func alyHours(points []map[string]any, from, now int64, period float64, how string, scale float64) []any {
	var v [24]*float64
	var n [24]int
	for _, p := range points {
		t, tok := alyNumOf(p["timestamp"])
		pick := p["Average"]
		if _, ok := alyNumOf(p["Maximum"]); how == "max" && ok {
			pick = p["Maximum"]
		}
		x, xok := alyNumOf(pick)
		if !tok || !xok || t > float64(now) {
			continue
		}
		at := math.Floor((t/1000 - float64(from)) / 3600)
		if !(at >= 0 && at < 24) {
			continue
		}
		i := int(at)
		switch how {
		case "sum":
			if v[i] == nil {
				v[i] = new(float64)
			}
			*v[i] += math.Max(0, x) * math.Max(0, math.Min(period, (float64(now)-t)/1000)) * scale
		case "max":
			if v[i] == nil {
				v[i] = &x
			} else {
				*v[i] = math.Max(*v[i], x)
			}
		default:
			if v[i] == nil {
				v[i] = new(float64)
			}
			*v[i] += x
			n[i]++
		}
	}
	out := make([]any, 24)
	for i, x := range v {
		switch {
		case x == nil:
		case how == "sum":
			out[i] = jsRound(*x)
		case how == "mean":
			out[i] = jsRound(math.Min(100, math.Max(0, *x/float64(n[i])))*10) / 10
		default:
			out[i] = jsRound(math.Min(100, math.Max(0, *x))*10) / 10
		}
	}
	return out
}

// alyDayFrom: the hour 23 hours before this one began (seconds): the first
// of the day's 24.
func alyDayFrom(nowMS int64) int64 { return nowMS/3600000*3600 - 23*3600 }

// alyMeasure: what CloudMonitor keeps of an instance (acs_ecs_dashboard), an
// hour at a time. sparse: a measure with no reading at all (no agent in it;
// no public address all day) is left out, not shown as an empty day.
type alyMeasure struct {
	name, classic string
	keys          []alyKeyHow
	sparse        bool
}

type alyKeyHow struct {
	key, how string
	scale    float64
}

var alyMeasures = []alyMeasure{
	{name: "CPUUtilization", keys: []alyKeyHow{{"cpu", "mean", 1}, {"cpu_max", "max", 1}}},
	{name: "memory_usedutilization", keys: []alyKeyHow{{"mem", "mean", 1}}, sparse: true},
	{name: "VPC_PublicIP_InternetInRate", classic: "InternetInRate", keys: []alyKeyHow{{"net_in", "sum", 1.0 / 8}}, sparse: true},
	{name: "VPC_PublicIP_InternetOutRate", classic: "InternetOutRate", keys: []alyKeyHow{{"net_out", "sum", 1.0 / 8}}, sparse: true},
	{name: "DiskReadBPS", keys: []alyKeyHow{{"disk_r", "sum", 1}}},
	{name: "DiskWriteBPS", keys: []alyKeyHow{{"disk_w", "sum", 1}}},
}

var alySeries = []string{"cpu", "cpu_max", "mem", "net_in", "net_out", "disk_r", "disk_w"}

// alySeriesOf: the readings got, as an answer's series.
func alySeriesOf(got map[string][]any, keys []string, from int64) map[string]any {
	s := map[string]any{}
	for _, k := range keys {
		if got[k] != nil {
			s["from"], s["step"] = from, 3600
			break
		}
	}
	for _, k := range keys {
		if got[k] != nil {
			s[k] = got[k]
		}
	}
	return s
}

// alyLastDay: the instance's last 24 hours, and the first refusal's kind.
func alyLastDay(x *alyX, id string, vpc bool, from int64) (map[string]any, string) {
	now := x.ms()
	got := map[string][]any{}
	fail := ""
	var mu sync.Mutex
	cloudEach(len(alyMeasures), len(alyMeasures), func(k int) {
		m := alyMeasures[k]
		name := m.name
		if !vpc && m.classic != "" {
			name = m.classic
		}
		// asked once, not again when throttled: six of these after the
		// instance's three reads stay within twelve requests, unless the
		// region's own host does not answer
		r := x.metrics(map[string]string{
			"Namespace": "acs_ecs_dashboard", "MetricName": name, "Period": "3600",
			// the interval is open at its start: from a second before the
			// first hour, so that hour is in
			"StartTime": strconv.FormatInt(from*1000-1000, 10), "EndTime": strconv.FormatInt(now, 10), "Dimensions": alyDims(id), "Length": "1000",
		})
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
		if m.sparse && len(pts) == 0 {
			return
		}
		period := 3600.0
		if p, ok := alyNumOf(r.data["Period"]); ok && (p == 60 || p == 300 || p == 900 || p == 3600) {
			period = p
		}
		for _, kh := range m.keys {
			got[kh.key] = alyHours(pts, from, now, period, kh.how, kh.scale)
		}
	})
	return alySeriesOf(got, alySeries, from), fail
}

// alyActions: what an instance's state lets be asked of it; nothing while it
// is changing, nor while it is locked.
func alyActions(state string, locked bool, running, stopped string) []string {
	switch {
	case locked:
		return []string{}
	case state == running:
		return []string{"stop", "reboot", "poweroff", "reset"}
	case state == stopped:
		return []string{"start"}
	}
	return []string{}
}

type alyDisk struct {
	name string
	gb   float64
	kind string
	boot bool
}

func alyDisks(l []alyDisk) []any {
	sort.SliceStable(l, func(i, j int) bool { return l[i].boot && !l[j].boot })
	out := []any{}
	for _, d := range l {
		if len(out) < 32 {
			out = append(out, map[string]any{"name": d.name, "gb": d.gb, "kind": d.kind, "boot": d.boot})
		}
	}
	return out
}

// alyDetail: one instance, opened on its card: { ok, captured_at, ref, name,
// state, actions, info, series[, series_error] } or a refusal (gone when the
// region has no instance of that ID).
func alyDetail(x *alyX, ref string) map[string]any {
	if !alyInsRe.MatchString(ref) {
		return cloudFail("bad-request")
	}
	ids, _ := ociJSON([]string{ref})
	r := x.ecs("DescribeInstances", map[string]string{"InstanceIds": string(ids)})
	if r.fail != nil {
		return r.fail
	}
	var o map[string]any
	for _, i := range alyObjs(alyIn(r.data, "Instances", "Instance")) {
		if i["InstanceId"] == ref {
			o = i
			break
		}
	}
	if o == nil {
		return cloudFail("gone")
	}
	vpc := o["InstanceNetworkType"] != "classic"
	img, _ := o["ImageId"].(string)
	if !alyImageRe.MatchString(img) {
		img = ""
	}
	from := alyDayFrom(x.ms())
	var dk, im alyR
	var series map[string]any
	var serr string
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		dk = x.ecs("DescribeDisks", map[string]string{"InstanceId": ref, "MaxResults": "100"})
	}()
	go func() {
		defer wg.Done()
		// every state of image: one since deprecated still says what it was
		// built for
		if img != "" {
			im = x.ecs("DescribeImages", map[string]string{"ImageId": img, "Status": "ALL"})
		}
	}()
	go func() { defer wg.Done(); series, serr = alyLastDay(x, ref, vpc, from) }()
	wg.Wait()
	name := alyOr(jText(o["InstanceName"], 80), ref)
	info := map[string]any{}
	if os := alyOr(jText(o["OSNameEn"], 80), jText(o["OSName"], 80)); os != "" {
		info["os"] = os
	}
	for _, i := range alyObjs(alyIn(im.data, "Images", "Image")) {
		if i["ImageId"] == img {
			if a := jText(i["Architecture"], 20); a != "" {
				info["arch"] = a
			}
			break
		}
	}
	if host := jText(o["HostName"], 80); host != "" && host != name {
		info["host"] = host
	}
	net := "classic"
	if vpc {
		va := jObj(o["VpcAttributes"])
		parts := []string{}
		for _, s := range []string{jText(va["VpcId"], 60), jText(va["VSwitchId"], 60)} {
			if s != "" {
				parts = append(parts, s)
			}
		}
		net = strings.Join(parts, " / ")
	}
	if net != "" {
		info["net"] = net
	}
	if dk.data != nil {
		list := alyObjs(alyIn(dk.data, "Disks", "Disk"))
		disks := []alyDisk{}
		backups := false
		for _, d := range list {
			kind := []string{}
			for _, s := range []string{jText(d["Category"], 40), jText(d["PerformanceLevel"], 8)} {
				if s != "" {
					kind = append(kind, s)
				}
			}
			disks = append(disks, alyDisk{alyOr(jText(d["DiskName"], 80), jText(d["DiskId"], 60)), jFin(d["Size"]), strings.Join(kind, " "), d["Type"] == "system"})
			// automatic backups: an automatic snapshot policy on any of its disks
			backups = backups || d["EnableAutomatedSnapshotPolicy"] == true || jText(d["AutoSnapshotPolicyId"], 60) != ""
		}
		info["disks"], info["backups"] = alyDisks(disks), backups
	}
	tags := []string{}
	for _, t := range alyObjs(alyIn(o, "Tags", "Tag")) {
		if k := jText(t["TagKey"], 128); k != "" && len(tags) < 40 {
			if v := jText(t["TagValue"], 128); v != "" {
				k += "=" + v
			}
			tags = append(tags, k)
		}
	}
	if len(tags) > 0 {
		info["tags"] = tags
	}
	// release protection, which ECS keeps for pay-as-you-go instances
	if b, ok := o["DeletionProtection"].(bool); ok {
		info["protect"] = b
	}
	state := jText(o["Status"], 20)
	locked := len(alyIn(o, "OperationLocks", "LockReason")) > 0
	out := map[string]any{"ok": true, "captured_at": x.now.Unix(), "ref": ref, "name": name, "state": state, "actions": alyActions(state, locked, "Running", "Stopped"), "info": info, "series": series}
	if serr != "" {
		out["series_error"] = serr
	}
	return out
}

// alyPowerCall: each action as ECS takes it: a stop or a restart shuts the
// system down in order, or at once with ForceStop; a stop keeps the stopped
// mode the account has set.
var alyPowerCall = map[string][2]string{
	"start":    {"StartInstance", ""},
	"stop":     {"StopInstance", "false"},
	"poweroff": {"StopInstance", "true"},
	"reboot":   {"RebootInstance", "false"},
	"reset":    {"RebootInstance", "true"},
}

// alyPower: an instance started, stopped or restarted: { ok: true, state }
// once ECS has taken it (it carries it out after answering, and answers
// with no state: ""), or a refusal: conflict, what ECS said of the instance
// itself: its state does not allow that now; gone, no such instance; a 403
// that is not about the key's rights is not said to be one.
func alyPower(x *alyX, ref, action string) map[string]any {
	how, ok := alyPowerCall[action]
	if !alyInsRe.MatchString(ref) || !ok {
		return cloudFail("bad-request")
	}
	p := map[string]string{"InstanceId": ref}
	if how[1] != "" {
		p["ForceStop"] = how[1]
	}
	r := x.ecs(how[0], p)
	if r.fail != nil {
		e := r.fail["error"].(string)
		switch {
		case alyStateRe.MatchString(r.code):
			e = "conflict"
		case r.code == "InvalidInstanceId.NotFound":
			e = "gone"
		case e == "no-access" && r.code != "" && !alyNoAccRe.MatchString(r.code):
			e = "refused"
		}
		return cloudFail(e)
	}
	return map[string]any{"ok": true, "state": ""}
}
