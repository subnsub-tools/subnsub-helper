package main

/* ── Cloudflare, read with the account owner's own API token ──

   A port of the site's functions/_lib/cfusage.js, cftraffic.js and
   cfexpiry.js (2026-10-11 to 2026-12-14), answering in their shapes. One
   card uses it, in three parts:

     summary    what an account has used this billing period of Workers Paid
                and what that comes to by its end (cfUsage).
     traffic    the last thirty days of each zone the token reads
                (cfTraffic).
     domains    when each of those zones runs out, its registration and its
                edge certificate (cfExpiry).

   The token goes to api.cloudflare.com alone, never across a redirect. It
   needs read-only permissions: Account Analytics and Billing for the
   first; Zone and Analytics (of zones) for the second; SSL and Certificates
   for the certificates of the third.

   Unlike the other providers', Cloudflare's own words are passed on where it
   refused for a reason of its own (detail): its first error's message, cut
   short, with nothing in it that could pass for markup and without the
   token, should it quote it.

   What summary counts: the Workers Paid base, Workers and Pages Functions
   requests, Workers CPU time, Workers KV, D1, Durable Objects (requests,
   duration, SQLite and key-value storage) and R2 Standard, at Cloudflare's
   published Workers Paid rates (checked 2026-10-11). Not counted: Queues,
   Workers Logs, Containers, Workers AI, Browser Rendering, Images, Stream,
   Vectorize, Hyperdrive, and anything outside Workers Paid.

   Usage so far is the figure; money is a projection, that usage run on to
   the end of the billing period at the same pace. Storage is billed by the
   GB-month, each day's peak summed over the period and divided by thirty:
   days so far as recorded (a day with nothing stored adds nothing), the
   newest day's level carried on to the period's end. Durable Objects and R2
   round up to their billing unit, as their pricing pages say; incoming
   WebSocket messages count one request in twenty; GB-s is wall time while
   active at 128 MB = 0.128 GB, as Cloudflare's own examples count it.

   A registration's end is public: it is asked of RDAP, the registries' own
   lookup. IANA's table says which registry answers for a top-level domain,
   and that registry is asked directly, over HTTPS, without following a
   redirect and reading no more than a capped answer. No token goes there,
   only the domain name. */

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
	cfAPI  = "https://api.cloudflare.com/client/v4"
	cfBase = 5.0
	// cfZonesMax: the zones of a token that are read; cfChunk: so many to a
	// query.
	cfZonesMax = 50
	cfChunk    = 10
	cfDays     = 30
)

var (
	// 40 characters of this alphabet; a little room either way for whatever
	// is issued next
	cfTokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{20,200}$`)
	cfIDRe    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	cfDateRe  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	cfWakeRe  = regexp.MustCompile(`websocket|hibernation`)
	cfAuthRe  = regexp.MustCompile(`(?i)not authori[sz]ed|authori[sz]ation denied|permission`)
	// how Cloudflare's GraphQL says a field is not one it has
	cfFieldRe = regexp.MustCompile(`(?i)field|cannot query|unknown|not defined|validat`)
	cfHostRe  = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$`)
	cfBaseRe  = regexp.MustCompile(`(?i)^https://[a-z0-9.-]+(?::\d+)?/`)
	// cfClock: the time, while the domains are read. The tests set it.
	cfClock = time.Now
)

func init() {
	cloudProviders["cf"] = &cloudProvider{
		Name:   "Cloudflare",
		Max:    1,
		Check:  func(f map[string]string) (map[string]string, string, string) { return cloudOnlyKey(f, cfTokenRe, "cf") },
		Public: []string{"tail"},
		Read: func(ctx context.Context, k cloudKey, q cloudQuery) any {
			if q.Svc != "" || q.Region != "" || q.Ref != "" || q.Org != nil || (q.Of != "" && !cfIDRe.MatchString(q.Of)) {
				return cloudFail("bad-request")
			}
			x := &cfX{ctx: ctx, token: k.F["token"], now: restNow()}
			switch q.Op {
			case "summary":
				return cloudScrub(cfUsage(x, q.Of), x.token)
			case "traffic":
				return cloudScrub(cfTraffic(x, q.Of), x.token)
			case "domains":
				return cloudScrub(cfExpiry(x, q.Of), x.token)
			}
			return cloudFail("bad-request")
		},
	}
}

type cfX struct {
	ctx   context.Context
	token string
	now   time.Time
}

// cfR: one answer: its status (0 where Cloudflare did not answer) and its
// body, empty where that is JSON but no object, nil where it is not JSON.
type cfR struct {
	status int
	data   map[string]any
}

func (x *cfX) call(path string, body any) cfR {
	method := "GET"
	if body != nil {
		method = "POST"
	}
	r := restDoIn(x.ctx, restLongMS, restBodyMax, method, cfAPI+path, restBearer(x.token), body, "", false)
	m, _ := r.j.(map[string]any)
	if m == nil && jsTrue(r.j) {
		m = map[string]any{}
	}
	return cfR{status: r.status, data: m}
}

// good: the answer of a REST call that succeeded.
func (r cfR) good() bool { ok, _ := r.data["success"].(bool); return r.status != 0 && ok }

func cfFirstError(data map[string]any) map[string]any {
	if l := jArr(data["errors"]); len(l) > 0 {
		return jObj(l[0])
	}
	return nil
}

func cfNo(code, perm, detail string) map[string]any {
	o := cloudFail(code)
	if perm != "" {
		o["perm"] = perm
	}
	o["detail"] = detail
	return o
}

// cfRefused: a refusal, said as what the reader can do about it: a token
// Cloudflare does not accept, or one missing a permission (perm). As
// Cloudflare answers them (probed 2026-10-11): a token it does not know is
// 401 on the subscription endpoint and 403 with code 9109 on the account
// list; a known token without Billing: Read is 403 with code 10000 on the
// subscription endpoint; one without Account Analytics: Read is a GraphQL
// error whose extension code is "authz" (cfGqlRefused).
func cfRefused(r cfR, perm string) map[string]any {
	if r.status == 0 {
		return cloudFail("cloudflare-unreachable")
	}
	e := cfFirstError(r.data)
	code, _ := jNum(e["code"])
	words := jsText(e["message"], 120)
	switch {
	case r.status == 401 || code == 9109 || code == 1000:
		return cfNo("bad-token", "", words)
	case r.status == 403 || code == 10000:
		if perm == "" {
			return cfNo("bad-token", "", words)
		}
		return cfNo("missing-permission", perm, words)
	}
	return cfNo("cloudflare-refused", "", words)
}

// cfGqlRefused: a GraphQL answer's errors as a refusal; perm: what is
// missing where they say the token may not.
func cfGqlRefused(errors []any, perm string) map[string]any {
	words := ""
	if len(errors) > 0 {
		words = jsText(jObj(errors[0])["message"], 120)
	}
	for _, e := range errors {
		if jStr(jObj(jObj(e)["extensions"])["code"]) == "authz" || cfAuthRe.MatchString(jStr(jObj(e)["message"])) {
			return cfNo("missing-permission", perm, words)
		}
	}
	return cfNo("cloudflare-refused", "", words)
}

// ── the bill ──

// cfN: a number, or 0.
func cfN(v any) float64 { f, _ := jNum(v); return f }

// cfSum: field f of each row's sum, added up.
func cfSum(rows []any, f string) float64 {
	s := 0.0
	for _, r := range rows {
		s += cfN(jObj(jObj(r)["sum"])[f])
	}
	return s
}

func cfDim(r any, f string) string { return jStr(jObj(jObj(r)["dimensions"])[f]) }

// cfOf: the rows whose dimension dim is among names.
func cfOf(rows []any, dim string, names ...string) []any {
	out := []any{}
	for _, r := range rows {
		if cloudHas(names, cfDim(r, dim)) {
			out = append(out, r)
		}
	}
	return out
}

// cfStandard: R2's rows of its Standard class (no class named: Standard).
func cfStandard(rows []any) []any {
	out := []any{}
	for _, r := range rows {
		if c := cfDim(r, "storageClass"); c == "" || c == "Standard" {
			out = append(out, r)
		}
	}
	return out
}

// cfMonthly: storage for the period, in byte-months, the way Cloudflare
// bills it: each day's peak (every database, bucket or namespace that day,
// added up), summed over the days recorded (a day before something existed
// adds nothing) plus the newest day's level for each day after it until the
// period ends (end), over thirty.
func cfMonthly(rows []any, end float64, fields ...string) float64 {
	by := map[string]float64{}
	days := []string{}
	for _, r := range rows {
		d := cfDim(r, "date")
		if !cfDateRe.MatchString(d) {
			continue
		}
		if _, has := by[d]; !has {
			days = append(days, d)
		}
		v := 0.0
		for _, f := range fields {
			v += cfN(jObj(jObj(r)["max"])[f])
		}
		by[d] += v
	}
	if len(days) == 0 {
		return 0
	}
	sum, level, newest := 0.0, 0.0, ""
	for _, d := range days {
		sum += by[d]
		if d > newest {
			newest, level = d, by[d]
		}
	}
	rest := 0.0
	if ms, ok := cloudParseMS(newest); ok {
		rest = math.Max(0, (end-(ms/1000+86400))/86400)
	}
	return (sum + level*rest) / 30
}

var (
	cfR2A = []string{"ListBuckets", "PutBucket", "ListObjects", "PutObject", "CopyObject",
		"CompleteMultipartUpload", "CreateMultipartUpload", "LifecycleStorageTierTransition",
		"ListMultipartUploads", "UploadPart", "UploadPartCopy", "ListParts", "PutBucketEncryption",
		"PutBucketCors", "PutBucketLifecycleConfiguration"}
	cfR2B = []string{"HeadBucket", "HeadObject", "GetObject", "UsageSummary", "GetBucketEncryption",
		"GetBucketLocation", "GetBucketCors", "GetBucketLifecycleConfiguration"}
)

// cfRow: what it counts (from the GraphQL answer; storage also needs the
// period's end), the monthly allowance in Workers Paid, dollars per unit
// past it, the unit the price is rounded up to (0: not rounded), whether the
// figure is in bytes, and whether it is a flow counted up through the period
// so far (run on to its end for the money) or storage, already a whole
// period's byte-months.
type cfRow struct {
	key   string
	read  func(x map[string]any, end float64) float64
	free  float64
	price float64
	step  float64
	bytes bool
	flow  bool
}

func cfSums(list, field string) func(map[string]any, float64) float64 {
	return func(x map[string]any, _ float64) float64 { return cfSum(jArr(x[list]), field) }
}
func cfKV(op string) func(map[string]any, float64) float64 {
	return func(x map[string]any, _ float64) float64 {
		return cfSum(cfOf(jArr(x["kv"]), "actionType", op), "requests")
	}
}
func cfStored(list string, fields ...string) func(map[string]any, float64) float64 {
	return func(x map[string]any, end float64) float64 { return cfMonthly(jArr(x[list]), end, fields...) }
}

var cfRows = []cfRow{
	{"requests", func(x map[string]any, _ float64) float64 {
		return cfSum(jArr(x["w"]), "requests") + cfSum(jArr(x["pf"]), "requests")
	}, 1e7, 0.30e-6, 0, false, true},
	{"cpu_ms", func(x map[string]any, _ float64) float64 { return cfSum(jArr(x["w"]), "cpuTimeUs") / 1000 }, 3e7, 0.02e-6, 0, false, true},
	{"kv_reads", cfKV("read"), 1e7, 0.50e-6, 0, false, true},
	{"kv_writes", cfKV("write"), 1e6, 5e-6, 0, false, true},
	{"kv_deletes", cfKV("delete"), 1e6, 5e-6, 0, false, true},
	{"kv_lists", cfKV("list"), 1e6, 5e-6, 0, false, true},
	{"kv_storage", cfStored("kvs", "byteCount"), 1e9, 0.50e-9, 0, true, false},
	{"d1_reads", cfSums("d1", "rowsRead"), 25e9, 0.001e-6, 0, false, true},
	{"d1_writes", cfSums("d1", "rowsWritten"), 5e7, 1e-6, 0, false, true},
	{"d1_storage", cfStored("d1s", "databaseSizeBytes"), 5e9, 0.75e-9, 0, true, false},
	// Incoming WebSocket messages count one in twenty: those a hibernating
	// object wakes for are invocations of their own type, the rest are
	// counted on the object (inboundWebsocketMsgCount).
	{"do_requests", func(x map[string]any, _ float64) float64 {
		s := 0.0
		for _, r := range jArr(x["dor"]) {
			v := cfN(jObj(jObj(r)["sum"])["requests"])
			if cfWakeRe.MatchString(cfDim(r, "type")) {
				v /= 20
			}
			s += v
		}
		return jsRound(s + cfSum(jArr(x["dop"]), "inboundWebsocketMsgCount")/20)
	}, 1e6, 0.15e-6, 1e6, false, true},
	{"do_duration", func(x map[string]any, _ float64) float64 {
		return jsRound(cfSum(jArr(x["dop"]), "activeTime") / 1e6 * 0.128)
	}, 4e5, 12.5e-6, 1e6, false, true},
	{"do_reads", cfSums("dop", "rowsRead"), 25e9, 0.001e-6, 0, false, true},
	{"do_writes", cfSums("dop", "rowsWritten"), 5e7, 1e-6, 0, false, true},
	{"do_storage", cfStored("dosql", "storedBytes"), 5e9, 0.20e-9, 0, true, false},
	{"do_kv_reads", cfSums("dop", "storageReadUnits"), 1e6, 0.20e-6, 0, false, true},
	{"do_kv_writes", cfSums("dop", "storageWriteUnits"), 1e6, 1e-6, 0, false, true},
	{"do_deletes", cfSums("dop", "storageDeletes"), 1e6, 1e-6, 0, false, true},
	{"do_kv_storage", cfStored("dokv", "storedBytes"), 1e9, 0.20e-9, 0, true, false},
	{"r2_storage", func(x map[string]any, end float64) float64 {
		return cfMonthly(cfStandard(jArr(x["r2s"])), end, "payloadSize", "metadataSize")
	}, 10e9, 0.015e-9, 1e9, true, false},
	{"r2_class_a", func(x map[string]any, _ float64) float64 {
		return cfSum(cfOf(cfStandard(jArr(x["r2o"])), "actionType", cfR2A...), "requests")
	}, 1e6, 4.5e-6, 1e6, false, true},
	{"r2_class_b", func(x map[string]any, _ float64) float64 {
		return cfSum(cfOf(cfStandard(jArr(x["r2o"])), "actionType", cfR2B...), "requests")
	}, 1e7, 0.36e-6, 1e6, false, true},
}

// cfQuery: counts from the period's own first second ($st to $et); storage
// by the day ($s to $e), each day's peak being what it is billed on.
const cfQuery = `query($a:String!,$s:Date!,$e:Date!,$st:Time!,$et:Time!){viewer{accounts(filter:{accountTag:$a}){
w:workersInvocationsAdaptive(limit:10000,filter:{datetime_geq:$st,datetime_leq:$et}){sum{requests cpuTimeUs}}
pf:pagesFunctionsInvocationsAdaptiveGroups(limit:10000,filter:{datetime_geq:$st,datetime_leq:$et}){sum{requests}}
kv:kvOperationsAdaptiveGroups(limit:10000,filter:{datetime_geq:$st,datetime_leq:$et}){sum{requests} dimensions{actionType}}
kvs:kvStorageAdaptiveGroups(limit:10000,filter:{date_geq:$s,date_leq:$e}){max{byteCount} dimensions{date namespaceId}}
d1:d1AnalyticsAdaptiveGroups(limit:10000,filter:{datetime_geq:$st,datetime_leq:$et}){sum{rowsRead rowsWritten}}
d1s:d1StorageAdaptiveGroups(limit:10000,filter:{date_geq:$s,date_leq:$e}){max{databaseSizeBytes} dimensions{date databaseId}}
dor:durableObjectsInvocationsAdaptiveGroups(limit:10000,filter:{datetime_geq:$st,datetime_leq:$et}){sum{requests} dimensions{type}}
dop:durableObjectsPeriodicGroups(limit:10000,filter:{datetime_geq:$st,datetime_leq:$et}){sum{activeTime inboundWebsocketMsgCount rowsRead rowsWritten storageReadUnits storageWriteUnits storageDeletes}}
dosql:durableObjectsSqlStorageGroups(limit:10000,filter:{date_geq:$s,date_leq:$e}){max{storedBytes} dimensions{date namespaceId}}
dokv:durableObjectsStorageGroups(limit:10000,filter:{date_geq:$s,date_leq:$e}){max{storedBytes} dimensions{date}}
r2o:r2OperationsAdaptiveGroups(limit:10000,filter:{datetime_geq:$st,datetime_leq:$et}){sum{requests} dimensions{actionType storageClass}}
r2s:r2StorageAdaptiveGroups(limit:10000,filter:{date_geq:$s,date_leq:$e}){max{payloadSize metadataSize} dimensions{date bucketName storageClass}}
}}}`

// cfUsage: the usage and bill of one account. account may be empty: the
// token's own accounts are listed, one is used, several are offered to pick
// from.
func cfUsage(x *cfX, account string) map[string]any {
	name := ""
	if account == "" {
		r := x.call("/accounts?per_page=50", nil)
		if !r.good() {
			return cfRefused(r, "")
		}
		list := []map[string]any{}
		for _, a := range jArr(r.data["result"]) {
			if id := jStr(jObj(a)["id"]); cfIDRe.MatchString(id) {
				list = append(list, map[string]any{"id": id, "name": cloudSlice16(jStr(jObj(a)["name"]), 80)})
			}
		}
		if len(list) == 0 {
			return cloudFail("no-account")
		}
		if len(list) > 1 {
			o := cloudFail("pick-account")
			if len(list) > 20 {
				list = list[:20]
			}
			o["accounts"] = list
			return o
		}
		account, name = list[0]["id"].(string), list[0]["name"].(string)
	}

	// The period the bill covers is Workers Paid's own.
	subs := x.call("/accounts/"+account+"/subscriptions", nil)
	if !subs.good() {
		return cfRefused(subs, "billing")
	}
	var paid map[string]any
	for _, s := range jArr(subs.data["result"]) {
		if jStr(jObj(jObj(s)["rate_plan"])["id"]) == "workers_paid" {
			paid = jObj(s)
			break
		}
	}
	m0, ok0 := cloudParseMS(paid["current_period_start"])
	m1, ok1 := cloudParseMS(paid["current_period_end"])
	if !ok0 || !ok1 || m1 <= m0 {
		return cloudFail("no-workers-paid")
	}
	t0, t1 := m0/1000, m1/1000
	nowSec := math.Floor(float64(x.now.UnixMilli()) / 1000)
	iso := func(ms float64) string { return cloudISO(time.UnixMilli(int64(ms))) }
	q := x.call("/graphql", map[string]any{
		"query":     cfQuery,
		"variables": map[string]any{"a": account, "s": iso(m0)[:10], "e": iso(nowSec * 1000)[:10], "st": iso(m0), "et": iso(nowSec * 1000)},
	})
	if q.status == 0 || q.data == nil {
		return cfRefused(q, "analytics")
	}
	if errors := jArr(q.data["errors"]); len(errors) > 0 {
		return cfGqlRefused(errors, "analytics")
	}
	var u map[string]any
	if l := jArr(jObj(jObj(q.data["data"])["viewer"])["accounts"]); len(l) > 0 {
		u = jObj(l[0])
	}
	if u == nil {
		return cfNo("cloudflare-refused", "", "no analytics for this account")
	}

	// Usage so far, run on to the period's end, never from less than a day,
	// or one busy first hour would be multiplied by seven hundred. Storage
	// comes back as the whole period's byte-months already (cfMonthly).
	run := (t1 - t0) / math.Max(nowSec-t0, 86400)
	bill := cfBase
	type line struct {
		share float64
		o     map[string]any
	}
	lines := []line{}
	for _, r := range cfRows {
		used := r.read(u, t1)
		all := used
		if r.flow {
			all = used * run
		}
		past := math.Max(all-r.free, 0)
		if r.step > 0 {
			past = math.Ceil(past/r.step) * r.step
		}
		cost := past * r.price
		bill += cost
		if !(used > 0) {
			continue
		}
		unit, shown := "count", jsRound(used)
		if r.bytes {
			unit, shown = "bytes", math.Floor(used)
		}
		share := cloudR2(used / r.free * 100)
		lines = append(lines, line{share, map[string]any{"key": r.key, "unit": unit, "flow": r.flow, "free": r.free, "used": shown, "share": share, "cost": cloudR2(cost)}})
	}
	sort.SliceStable(lines, func(a, b int) bool { return lines[a].share > lines[b].share })
	rows := make([]any, len(lines))
	for i, l := range lines {
		rows[i] = l.o
	}
	return map[string]any{
		"ok":          true,
		"account":     map[string]any{"id": account, "name": name},
		"plan":        "Workers Paid",
		"period":      map[string]any{"start": jsRound(t0), "end": jsRound(t1)},
		"captured_at": nowSec,
		"base":        cfBase,
		"bill":        cloudR2(bill),
		"rows":        rows,
	}
}

// ── traffic ──

// cfZone: name: as shown (cut to eighty); host: the whole name, when it is a
// host name, for looking the zone up elsewhere.
type cfZone struct{ id, name, host string }

// cfZoneList: the zones the token reads (REST, Zone: Read), the first fifty,
// and how many there are in all.
func cfZoneList(x *cfX, account string) ([]cfZone, float64, map[string]any) {
	path := "/zones?per_page=" + strconv.Itoa(cfZonesMax)
	if account != "" {
		path += "&account.id=" + account
	}
	r := x.call(path, nil)
	if !r.good() {
		return nil, 0, cfRefused(r, "zone")
	}
	list := []cfZone{}
	for _, v := range jArr(r.data["result"]) {
		z := jObj(v)
		if id := jStr(z["id"]); cfIDRe.MatchString(id) && len(list) < cfZonesMax {
			n := jStr(z["name"])
			host := ""
			if len(n) <= 253 && cfHostRe.MatchString(n) {
				host = strings.ToLower(n)
			}
			list = append(list, cfZone{id, jsText(n, 80), host})
		}
	}
	if len(list) == 0 {
		return nil, 0, cloudFail("no-zones")
	}
	return list, math.Max(float64(len(list)), cfN(jObj(r.data["result_info"])["total_count"])), nil
}

var (
	cfFields = []string{"requests", "bytes", "cachedRequests", "cachedBytes", "threats", "pageViews"}
	cfLean   = []string{"requests", "bytes"}
)

// cfTrafficQuery: the ids and the dates are written into the query itself:
// each id is 32 hex digits and each date ten characters of a date, checked
// before this.
func cfTrafficQuery(ids []string, from, to string, fields []string) map[string]any {
	return map[string]any{"query": `{viewer{zones(filter:{zoneTag_in:["` + strings.Join(ids, `","`) + `"]}){zoneTag ` +
		`httpRequests1dGroups(limit:1000,filter:{date_geq:"` + from + `",date_leq:"` + to + `"},orderBy:[date_ASC]){` +
		`dimensions{date} sum{` + strings.Join(fields, " ") + `}}}}}`}
}

// cfZonesOf: the zones of a GraphQL answer; ok false where it has no list.
func cfZonesOf(r cfR) ([]any, bool) {
	l, ok := jObj(jObj(r.data["data"])["viewer"])["zones"].([]any)
	return l, ok
}

// cfTrafficChunk: one query's zones. The field names are the ones
// Cloudflare documents for this family of datasets. They could not be tried
// against a real account when this was written (2026-11-26), so a query
// refused in words that read like a field it does not know is asked once
// more for requests and bytes alone, and the answer says so (lean).
func cfTrafficChunk(x *cfX, ids []string, from, to string) ([]any, bool, map[string]any) {
	const perm = "zone-analytics"
	q := x.call("/graphql", cfTrafficQuery(ids, from, to, cfFields))
	lean := false
	// Only a refusal that reads like one of the fields is asked again; a
	// missing permission, a rate limit or anything else is the answer.
	if first := jArr(q.data["errors"]); len(first) > 0 && cfGqlRefused(first, perm)["error"] != "missing-permission" && cfSaysField(first) {
		again := x.call("/graphql", cfTrafficQuery(ids, from, to, cfLean))
		second := jArr(again.data["errors"])
		_, has := cfZonesOf(again)
		switch {
		case again.status != 0 && len(second) == 0 && has:
			q, lean = again, true
		// The second answer names a permission or the token: that is the
		// refusal to show, not the field.
		case again.status == 401 || again.status == 403 || (len(second) > 0 && cfGqlRefused(second, perm)["error"] == "missing-permission"):
			q = again
		}
	}
	if q.status == 0 || q.data == nil {
		return nil, false, cfRefused(q, perm)
	}
	if errors := jArr(q.data["errors"]); len(errors) > 0 {
		return nil, false, cfGqlRefused(errors, perm)
	}
	zones, has := cfZonesOf(q)
	if !has {
		if q.status == 401 || q.status == 403 {
			return nil, false, cfRefused(q, perm)
		}
		return nil, false, cfNo("cloudflare-refused", "", "no analytics for these zones")
	}
	return zones, lean, nil
}

func cfSaysField(errors []any) bool {
	for _, e := range errors {
		if cfFieldRe.MatchString(jStr(jObj(e)["message"])) {
			return true
		}
	}
	return false
}

// cfTraffic: each zone's day-by-day totals for the last thirty days (the
// GraphQL Analytics API's httpRequests1dGroups), ten zones to a query.
// account may be empty: every zone the token reads is counted. These figures
// are analytics, not what Cloudflare bills on.
func cfTraffic(x *cfX, account string) map[string]any {
	list, count, fail := cfZoneList(x, account)
	if fail != nil {
		return fail
	}
	at := map[string]int{}
	dates := make([]string, cfDays)
	for i := range dates {
		dates[i] = x.now.UTC().Add(-time.Duration(cfDays-1-i) * 24 * time.Hour).Format("2006-01-02")
		at[dates[i]] = i
	}
	from, to := dates[0], dates[cfDays-1]
	chunks := [][]string{}
	for i := 0; i < len(list); i += cfChunk {
		ids := []string{}
		for _, z := range list[i:min(i+cfChunk, len(list))] {
			ids = append(ids, z.id)
		}
		chunks = append(chunks, ids)
	}
	got := make([][]any, len(chunks))
	leans := make([]bool, len(chunks))
	fails := make([]map[string]any, len(chunks))
	cloudEach(len(chunks), len(chunks), func(i int) { got[i], leans[i], fails[i] = cfTrafficChunk(x, chunks[i], from, to) })
	// One query refused is the reading refused: a total that leaves zones
	// out without saying so would be a wrong total. A missing permission is
	// the refusal worth showing.
	var first map[string]any
	for _, f := range fails {
		if f != nil && (first == nil || (f["error"] == "missing-permission" && first["error"] != "missing-permission")) {
			first = f
		}
	}
	if first != nil {
		return first
	}

	rows := map[string]map[string]float64{}
	for _, z := range list {
		rows[z.id] = map[string]float64{}
	}
	total := map[string]float64{}
	daily := make([]float64, cfDays)
	// A zone the answer names was read, with traffic or without; one it
	// leaves out was not, and is not shown as a zone with none.
	seen := map[string]bool{}
	for _, zones := range got {
		for _, v := range zones {
			z := jObj(v)
			id := jStr(z["zoneTag"])
			row := rows[id]
			if row == nil {
				continue
			}
			seen[id] = true
			for _, r := range jArr(z["httpRequests1dGroups"]) {
				// a day outside the thirty asked for is in no figure
				i, in := at[cfDim(r, "date")]
				if !in {
					continue
				}
				s := jObj(jObj(r)["sum"])
				for _, f := range cfFields {
					n := jPos(s[f])
					row[f] += n
					total[f] += n
				}
				daily[i] += jPos(s["requests"])
			}
		}
	}
	if len(seen) == 0 {
		return cfNo("cloudflare-refused", "", "no analytics for these zones")
	}
	read := []cfZone{}
	for _, z := range list {
		if seen[z.id] {
			read = append(read, z)
		}
	}
	sort.SliceStable(read, func(a, b int) bool {
		p, q := rows[read[a].id], rows[read[b].id]
		if p["requests"] != q["requests"] {
			return p["requests"] > q["requests"]
		}
		if p["bytes"] != q["bytes"] {
			return p["bytes"] > q["bytes"]
		}
		return read[a].name < read[b].name
	})
	figures := func(m map[string]float64) map[string]any {
		o := map[string]any{}
		for _, f := range cfFields {
			o[f] = m[f]
		}
		return o
	}
	zones := make([]any, len(read))
	for i, z := range read {
		o := figures(rows[z.id])
		o["name"] = z.name
		zones[i] = o
	}
	lean := false
	for _, l := range leans {
		lean = lean || l
	}
	return map[string]any{
		"ok": true, "account": account, "captured_at": x.now.Unix(),
		"days": cfDays, "from": from, "to": to, "lean": lean,
		"total": figures(total), "daily": daily, "zones": zones,
		// count: the zones the token reads; read: those the figures cover
		"count": count, "read": len(zones),
	}
}

// ── domains ──

const (
	cfAtOnce   = 6
	cfRDAPWait = 6 * time.Second
	// the whole reading stops asking after this long and answers with what
	// it has, the rest marked failed
	cfDeadline = 25 * time.Second
	cfRDAPMax  = 256 << 10
	cfBootMax  = 2 << 20
	cfPacks    = 4
	cfBoot     = "https://data.iana.org/rdap/dns.json"
)

// cfPublic: JSON from somewhere that is not the provider's, read no further
// than most bytes, never across a redirect and without the token.
func cfPublic(ctx context.Context, url string, most int64) restRes {
	return restDoIn(ctx, cfRDAPWait, most, "GET", url, map[string]string{"accept": "application/rdap+json, application/json"}, nil, "", false)
}

// cfSecs: a time as seconds, nil where it is none.
func cfSecs(v any) any {
	if ms, ok := cloudParseMS(v); ok {
		return math.Floor(ms / 1000)
	}
	return nil
}

// cfRegistries: IANA's table: top-level domain to the registry's RDAP base,
// HTTPS ones only.
func cfRegistries(ctx context.Context) map[string]string {
	out := map[string]string{}
	r := cfPublic(ctx, cfBoot, cfBootMax)
	if r.status != 200 {
		return out
	}
	for _, v := range jArr(jObj(r.j)["services"]) {
		s := jArr(v)
		if len(s) < 2 {
			continue
		}
		base := ""
		for _, u := range jArr(s[1]) {
			if cfBaseRe.MatchString(jStr(u)) {
				base = strings.TrimSuffix(jStr(u), "/") + "/"
				break
			}
		}
		if base == "" {
			continue
		}
		for _, t := range jArr(s[0]) {
			if tld := jStr(t); tld != "" {
				out[strings.ToLower(tld)] = base
			}
		}
	}
	return out
}

// cfRegistration: reg "ok": the registry answered (expires nil when it names
// no end, as some do, or does not know the name); "failed": it could not be
// asked, or did not answer as RDAP does.
func cfRegistration(ctx context.Context, bases map[string]string, host string) (reg string, expires any, registrar string) {
	if !strings.Contains(host, ".") {
		return "ok", nil, ""
	}
	base := bases[host[strings.LastIndexByte(host, '.')+1:]]
	if base == "" {
		if len(bases) == 0 {
			return "failed", nil, ""
		}
		return "ok", nil, ""
	}
	r := cfPublic(ctx, base+"domain/"+jsEncOf(host), cfRDAPMax)
	if r.status == 404 {
		return "ok", nil, ""
	}
	j, isObj := r.j.(map[string]any)
	if r.status != 200 || !isObj {
		return "failed", nil, ""
	}
	for _, kind := range []string{"expiration", "registrar expiration"} {
		var end map[string]any
		for _, e := range jArr(j["events"]) {
			if jStr(jObj(e)["eventAction"]) == kind {
				end = jObj(e)
				break
			}
		}
		if end != nil {
			expires = cfSecs(end["eventDate"])
			break
		}
	}
	for _, v := range jArr(j["entities"]) {
		e, is := jObj(v), false
		for _, role := range jArr(e["roles"]) {
			is = is || jStr(role) == "registrar"
		}
		if !is {
			continue
		}
		if card := jArr(e["vcardArray"]); len(card) > 1 {
			for _, f := range jArr(card[1]) {
				if l := jArr(f); len(l) > 0 && jStr(l[0]) == "fn" {
					if len(l) > 3 {
						registrar = jsText(l[3], 60)
					}
					break
				}
			}
		}
		break
	}
	return "ok", expires, registrar
}

// cfCertificate: of a zone's active packs, the certificate that ends
// soonest. crt "denied": the token may not read this zone's certificates;
// "failed": Cloudflare could not be asked just now.
func cfCertificate(x *cfX, zone string) (crt string, cert any, ca string) {
	for page := 1; page <= cfPacks; page++ {
		r := x.call("/zones/"+zone+"/ssl/certificate_packs?per_page=50&page="+strconv.Itoa(page), nil)
		if !r.good() {
			if cfRefused(r, "ssl")["error"] == "missing-permission" {
				return "denied", nil, ""
			}
			return "failed", nil, ""
		}
		for _, v := range jArr(r.data["result"]) {
			p := jObj(v)
			if jStr(p["status"]) != "active" {
				continue
			}
			for _, c := range jArr(p["certificates"]) {
				t, ok := cfSecs(jObj(c)["expires_on"]).(float64)
				if ok && (cert == nil || t < cert.(float64)) {
					cert = t
					by := p["certificate_authority"]
					if !jsTrue(by) {
						by = jObj(c)["issuer"]
					}
					ca = jsText(by, 40)
				}
			}
		}
		if !(cfN(jObj(r.data["result_info"])["total_pages"]) > float64(page)) {
			break
		}
	}
	return "ok", cert, ca
}

// cfExpiry: each zone the token reads, with how each of its two readings
// went (reg, crt: ok, failed, and for certificates denied), so a lookup that
// failed is not taken for a domain with no end.
func cfExpiry(x *cfX, account string) map[string]any {
	list, count, fail := cfZoneList(x, account)
	if fail != nil {
		return fail
	}
	bases := cfRegistries(x.ctx)
	stop := cfClock().Add(cfDeadline)
	type item struct {
		name, reg, registrar, crt, ca string
		expires, cert                 any
	}
	items := make([]item, len(list))
	cloudEach(cfAtOnce, len(list), func(i int) {
		z := list[i]
		it := item{name: z.name, reg: "failed", crt: "failed"}
		if !cfClock().After(stop) {
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				it.reg, it.expires, it.registrar = cfRegistration(x.ctx, bases, z.host)
			}()
			it.crt, it.cert, it.ca = cfCertificate(x, z.id)
			wg.Wait()
		}
		items[i] = it
	})
	soon := func(it item) float64 {
		s := math.Inf(1)
		for _, v := range []any{it.expires, it.cert} {
			if f, ok := v.(float64); ok {
				s = math.Min(s, f)
			}
		}
		return s
	}
	sort.SliceStable(items, func(a, b int) bool {
		if p, q := soon(items[a]), soon(items[b]); p != q {
			return p < q
		}
		return items[a].name < items[b].name
	})
	denied := 0
	out := make([]any, len(items))
	for i, it := range items {
		if it.crt == "denied" {
			denied++
		}
		out[i] = map[string]any{"name": it.name, "reg": it.reg, "expires": it.expires, "registrar": it.registrar, "crt": it.crt, "cert": it.cert, "ca": it.ca}
	}
	// certificates: read for every zone that allowed it, for some, or for none
	certs := "some"
	if denied == 0 {
		certs = "read"
	} else if denied == len(items) {
		certs = "denied"
	}
	return map[string]any{
		"ok": true, "account": account, "captured_at": x.now.Unix(),
		"items": out, "certs": certs, "count": count, "read": len(list),
	}
}
