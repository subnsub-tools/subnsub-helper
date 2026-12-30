package main

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var (
	useCF  = strings.Repeat("Token", 8)
	useANT = "sk-ant-admin01-" + strings.Repeat("k", 60)
	useOAI = "sk-admin-" + strings.Repeat("q", 60)
	useORT = "sk-or-v1-" + strings.Repeat("e", 64)
	useGH  = "github_pat_" + strings.Repeat("Z", 40)
	useID  = strings.Repeat("a1", 16)
)

// useRead asks provider p as a reading does, with a key Check took.
func useRead(t *testing.T, p string, f map[string]string, q cloudQuery) map[string]any {
	t.Helper()
	clean, _, why := cloudProviders[p].Check(f)
	if why != "" {
		t.Fatalf("%s: %s", p, why)
	}
	q.P = p
	out, _ := cloudPlainZero(cloudProviders[p].Read(context.Background(), cloudKey{P: p, ID: "k", F: clean}, q)).(map[string]any)
	b, err := ociJSON(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), clean["token"]) {
		t.Errorf("%s %s: the key is in the answer", p, q.Op)
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		t.Fatal(string(b))
	}
	return m
}

// Cloudflare and GitHub have one key kept, AI spend one for each of its three:
// another takes its place under the same ID, and shows by its mark.
func TestUsageKeysReplaceTheOneKept(t *testing.T) {
	passkeyHome(t)
	add := func(p string, f map[string]string) map[string]any {
		b, _ := json.Marshal(map[string]any{"op": "add", "p": p, "f": f})
		m, _ := runCloudKey(string(b)).(map[string]any)
		return m
	}
	other := strings.Repeat("Other", 8)
	a := add("cf", map[string]string{"token": " " + useCF + "\n"})
	b := add("cf", map[string]string{"token": other})
	if a["ok"] != true || b["ok"] != true || a["id"] != b["id"] {
		t.Fatalf("a second token: %v then %v", a, b)
	}
	la, lb := a["keys"].([]map[string]any), b["keys"].([]map[string]any)
	if len(lb) != 1 || la[0]["mark"] == lb[0]["mark"] || lb[0]["f"].(map[string]string)["tail"] != "ther" {
		t.Errorf("kept: %v then %v", la, lb)
	}
	add("ai", map[string]string{"p": "anthropic", "token": useANT})
	add("gh", map[string]string{"token": useGH})
	v := add("ai", map[string]string{"p": "openai", "token": useOAI})
	if l := v["keys"].([]map[string]any); len(l) != 4 || v["openrouter"] != true {
		t.Errorf("kept: %v", l)
	}
	v = add("ai", map[string]string{"p": "openrouter", "token": useORT})
	if l := v["keys"].([]map[string]any); v["ok"] != true || len(l) != 5 {
		t.Errorf("kept: %v", v)
	}
	if s := cloudKeyLine(t, v); strings.Contains(s, useANT) || strings.Contains(s, useORT) || strings.Contains(s, useOAI) || strings.Contains(s, useGH) || strings.Contains(s, other) {
		t.Errorf("a key is told: %s", s)
	}
	for _, f := range []map[string]string{{"p": "openai", "token": useANT}, {"p": "anthropic", "token": useOAI}, {"token": useANT}, {"p": "other", "token": useANT}, {"p": "openrouter", "token": useOAI}, {"p": "openai", "token": useORT}} {
		if r := add("ai", f); r["error"] != "bad-token-shape" {
			t.Errorf("%v taken: %v", f["p"], r)
		}
	}
	if r := add("gh", map[string]string{"token": useCF}); r["error"] != "bad-token-shape" {
		t.Errorf("gh: %v", r)
	}
}

// A key a browser had from before takes no other's place: the same key again
// is kept as it is, another (though it ends alike) is told there is no room.
// A key is forgotten, and read with, only as the one the page knows.
func TestUsageKeysAreNamedByTheirMark(t *testing.T) {
	passkeyHome(t)
	run := func(v map[string]any) map[string]any {
		m, _ := runCloudKey(cloudKeyLine(t, v)).(map[string]any)
		return m
	}
	one, two := "first-token-"+strings.Repeat("a", 24)+"same", "other-token-"+strings.Repeat("b", 24)+"same"
	put := func(token string, keep bool) map[string]any {
		return run(map[string]any{"op": "add", "p": "cf", "f": map[string]string{"token": token}, "keep": keep})
	}
	held := func() string {
		k, _ := cloudKeyFor("cf", cloudKeyID("cf", "cf"))
		return k.F["token"]
	}
	a := put(one, true)
	if a["ok"] != true || a["marks"] != true || held() != one {
		t.Fatalf("%v", a)
	}
	if r := put(one, true); r["ok"] != true || r["id"] != a["id"] {
		t.Errorf("the same again: %v", r)
	}
	if r := put(two, true); r["error"] != "full" || held() != one {
		t.Errorf("another, by itself: %v", r)
	}
	mark := a["keys"].([]map[string]any)[0]["mark"].(string)
	if r := put(two, false); r["ok"] != true || held() != two {
		t.Errorf("another, put in by the owner: %v", r)
	}
	if r := run(map[string]any{"op": "rm", "p": "cf", "id": a["id"], "mark": mark}); r["error"] != "no-key" || held() != two {
		t.Errorf("the first forgotten once replaced: %v", r)
	}
	asked := 0
	withREST(t, func(s restSeen) (int, string, map[string]string) { asked++; return 401, `{}`, nil })
	read := func(mark string) map[string]any {
		m, _ := cloudAnswer(context.Background(), cloudQuery{P: "cf", Op: "summary", Acct: a["id"].(string), Mark: mark}, time.Now()).(map[string]any)
		return m
	}
	if r := read(mark); r["error"] != "no-key" || asked != 0 {
		t.Errorf("read as the first: %v, %d asked", r, asked)
	}
	now := cloudKeysView()["keys"].([]map[string]any)[0]["mark"].(string)
	if r := read(now); r["error"] != "bad-token" || asked == 0 {
		t.Errorf("read as what is kept: %v", r)
	}
	if r := run(map[string]any{"op": "rm", "p": "cf", "id": a["id"], "mark": now}); r["ok"] != true || held() != "" {
		t.Errorf("forgotten: %v", r)
	}
}

// A provider that is only read takes no change and no power action, whatever
// key it names.
func TestUsageProvidersAreOnlyRead(t *testing.T) {
	for _, p := range []string{"cf", "ai", "gh"} {
		for _, q := range []string{
			`{"id":"c1","p":"` + p + `","op":"power","acct":"k","ref":"r","action":"stop"}`,
			`{"id":"c1","p":"` + p + `","op":"change","changes":[{"acct":"k","set":"s","kind":"x","remove":["a"]}]}`,
		} {
			if r, _ := runCloudChange(context.Background(), "c1", `{"q":`+q+`}`, time.Now()).(map[string]any); r["error"] != "bad-request" {
				t.Errorf("%s %s: %v", p, q, r)
			}
		}
		if r, _ := cloudProviders[p].Read(context.Background(), cloudKey{P: p, F: map[string]string{"token": "x"}}, cloudQuery{P: p, Op: "firewall"}).(map[string]any); r["error"] != "bad-request" {
			t.Errorf("%s firewall: %v", p, r)
		}
	}
	for _, of := range []string{"not-an-id", useID + "/x", "../" + useID} {
		if r, _ := cloudProviders["cf"].Read(context.Background(), cloudKey{P: "cf", F: map[string]string{"token": useCF}}, cloudQuery{P: "cf", Op: "summary", Of: of}).(map[string]any); r["error"] != "bad-request" {
			t.Errorf("cf of %q: %v", of, r)
		}
		if r, _ := cloudProviders["gh"].Read(context.Background(), cloudKey{P: "gh", F: map[string]string{"token": useGH}}, cloudQuery{P: "gh", Op: "summary", Of: of + "?"}).(map[string]any); r["error"] != "bad-request" {
			t.Errorf("gh of %q: %v", of, r)
		}
	}
}

func useCFDays(from, to string, f func(day string) string) string {
	a, _ := time.Parse("2006-01-02", from)
	b, _ := time.Parse("2006-01-02", to)
	l := []string{}
	for d := a; !d.After(b); d = d.AddDate(0, 0, 1) {
		l = append(l, f(d.Format("2006-01-02")))
	}
	return "[" + strings.Join(l, ",") + "]"
}

// The bill: $5 base; Durable Objects' requests 1,200,000 + 3,000/20 +
// 20,000/20 = 1,201,150 in 17.5 days of 30, run on to 2,059,114, what is
// past the million they include rounded up to two, $0.30; R2 storage, 41.5
// GB on each of the days so far and carried on for the rest, 31.5 past ten,
// rounded up to 32, $0.48. Nothing else is past its allowance.
func TestCloudflareBillIsProjected(t *testing.T) {
	status, subs, gql := 200, `{"success":true,"result":[{"rate_plan":{"id":"r2_paid"}},{"rate_plan":{"id":"workers_paid"},"current_period_start":"2026-11-01T00:00:00Z","current_period_end":"2026-12-01T00:00:00Z"}]}`, ""
	use := `{"data":{"viewer":{"accounts":[{
		"w":[{"sum":{"requests":2000000,"cpuTimeUs":3000000000}}],"pf":[{"sum":{"requests":500000}}],
		"dor":[{"sum":{"requests":1200000},"dimensions":{"type":"http"}},{"sum":{"requests":3000},"dimensions":{"type":"hibernation"}}],
		"dop":[{"sum":{"activeTime":30000000000,"inboundWebsocketMsgCount":20000}}],
		"r2s":` + useCFDays("2026-11-01", "2026-11-17", func(d string) string {
		return `{"max":{"payloadSize":40.5e9,"metadataSize":0},"dimensions":{"date":"` + d + `"}},{"max":{"payloadSize":1e9,"metadataSize":null},"dimensions":{"date":"` + d + `","storageClass":"Standard"}},{"max":{"payloadSize":500e9},"dimensions":{"date":"` + d + `","storageClass":"InfrequentAccess"}}`
	}) + `}]}},"errors":null}`
	gql = use
	f := withREST(t, func(s restSeen) (int, string, map[string]string) {
		switch {
		case s.host != "api.cloudflare.com" || s.auth != "Bearer "+useCF:
			t.Errorf("asked %s%s as %q", s.host, s.path, s.auth)
		case strings.HasSuffix(s.path, "/accounts"):
			return 200, `{"success":true,"result":[{"id":"` + useID + `","name":"Ops"}]}`, nil
		case strings.HasSuffix(s.path, "/subscriptions"):
			return status, subs, nil
		}
		return 200, gql, nil
	})
	r := useRead(t, "cf", map[string]string{"token": useCF}, cloudQuery{Op: "summary"})
	if r["ok"] != true || r["bill"] != 5.78 || cloudKeyLine(t, r["account"]) != `{"id":"`+useID+`","name":"Ops"}` {
		t.Fatalf("%v", r)
	}
	by := map[string]map[string]any{}
	for _, v := range r["rows"].([]any) {
		by[v.(map[string]any)["key"].(string)] = v.(map[string]any)
	}
	if len(by) != 5 || by["requests"]["used"] != 2.5e6 || by["cpu_ms"]["used"] != 3e6 || by["do_requests"]["used"] != 1201150.0 || by["do_requests"]["cost"] != 0.30 || by["do_duration"]["used"] != 3840.0 || by["r2_storage"]["used"] != 41.5e9 || by["r2_storage"]["cost"] != 0.48 || by["r2_storage"]["share"] != 415.0 {
		t.Errorf("rows: %s", cloudKeyLine(t, r["rows"]))
	}
	seen := f.all()
	var q struct{ Variables map[string]string }
	json.Unmarshal([]byte(seen[len(seen)-1].body), &q)
	if cloudKeyLine(t, q.Variables) != `{"a":"`+useID+`","e":"2026-11-18","et":"2026-11-18T12:00:00Z","s":"2026-11-01","st":"2026-11-01T00:00:00Z"}` {
		t.Errorf("asked for %v", q.Variables)
	}
	// an account named is not looked for
	n := len(seen)
	if r = useRead(t, "cf", map[string]string{"token": useCF}, cloudQuery{Op: "summary", Of: useID}); r["ok"] != true || len(f.all()) != n+2 {
		t.Errorf("a named account: %v, %d calls", r["error"], len(f.all())-n)
	}
	// Cloudflare's own words, with the token taken out
	gql = `{"data":null,"errors":[{"message":"<b>busy</b> for ` + useCF + `"}]}`
	if r = useRead(t, "cf", map[string]string{"token": useCF}, cloudQuery{Op: "summary", Of: useID}); r["error"] != "cloudflare-refused" || r["detail"] != "b busy /b  for \u2026" {
		t.Errorf("%v", r)
	}
	gql = `{"data":null,"errors":[{"message":"x","extensions":{"code":"authz"}}]}`
	if r = useRead(t, "cf", map[string]string{"token": useCF}, cloudQuery{Op: "summary", Of: useID}); r["error"] != "missing-permission" || r["perm"] != "analytics" {
		t.Errorf("%v", r)
	}
	status, subs = 403, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`
	if r = useRead(t, "cf", map[string]string{"token": useCF}, cloudQuery{Op: "summary", Of: useID}); r["error"] != "missing-permission" || r["perm"] != "billing" {
		t.Errorf("%v", r)
	}
	status = 302
	if r = useRead(t, "cf", map[string]string{"token": useCF}, cloudQuery{Op: "summary", Of: useID}); r["error"] != "cloudflare-unreachable" {
		t.Errorf("a redirect: %v", r)
	}
}

// Thirty days of two zones; a field Cloudflare does not know is left out and
// said so; a zone the answer leaves out is not one with no traffic.
func TestCloudflareTrafficSaysWhatItCovers(t *testing.T) {
	z1, z2 := strings.Repeat("01", 16), strings.Repeat("02", 16)
	lean, drop := false, false
	f := withREST(t, func(s restSeen) (int, string, map[string]string) {
		if strings.HasSuffix(s.path, "/zones") {
			return 200, `{"success":true,"result":[{"id":"` + z1 + `","name":"One.example"},{"id":"` + z2 + `","name":"two.example"},{"id":"x","name":"no"}],"result_info":{"total_count":3}}`, nil
		}
		full := strings.Contains(s.body, "cachedRequests")
		if lean && full {
			return 200, `{"data":null,"errors":[{"message":"unknown field \"threats\""}]}`, nil
		}
		day := func(d, n string) string {
			return `{"dimensions":{"date":"` + d + `"},"sum":{"requests":` + n + `,"bytes":` + n + `0,"cachedRequests":1}}`
		}
		out := `{"zoneTag":"` + z1 + `","httpRequests1dGroups":[` + day("2026-11-17", "100") + `,` + day("2025-01-01", "7") + `]}`
		if !drop {
			out += `,{"zoneTag":"` + z2 + `","httpRequests1dGroups":[` + day("2026-11-18", "300") + `]}`
		}
		return 200, `{"data":{"viewer":{"zones":[` + out + `]}},"errors":null}`, nil
	})
	r := useRead(t, "cf", map[string]string{"token": useCF}, cloudQuery{Op: "traffic", Of: useID})
	d := r["daily"].([]any)
	if r["from"] != "2026-10-20" || r["to"] != "2026-11-18" || len(d) != 30 || d[28] != 100.0 || d[29] != 300.0 || r["count"] != 3.0 || r["read"] != 2.0 || r["lean"] != false || r["account"] != useID {
		t.Errorf("%v", r)
	}
	if z := r["zones"].([]any); z[0].(map[string]any)["name"] != "two.example" || r["total"].(map[string]any)["requests"] != 400.0 {
		t.Errorf("%v", r["zones"])
	}
	if s := f.all()[0]; s.query != "per_page=50&account.id="+useID {
		t.Errorf("zones asked with %s", s.query)
	}
	lean, drop = true, true
	r = useRead(t, "cf", map[string]string{"token": useCF}, cloudQuery{Op: "traffic"})
	if r["ok"] != true || r["lean"] != true || r["read"] != 1.0 || r["total"].(map[string]any)["requests"] != 100.0 {
		t.Errorf("lean: %v", r)
	}
}

// A domain's end is asked of the registry IANA names, without the token; a
// lookup that failed is not a domain with no end; past its time the reading
// answers with what it has.
func TestCloudflareDomainsAskTheRegistryWithoutTheToken(t *testing.T) {
	names := []string{"later.example", "soon.example", "gone.example", "busy.example", "x.plain"}
	f := withREST(t, func(s restSeen) (int, string, map[string]string) {
		if s.host != "api.cloudflare.com" && s.auth != "" {
			t.Errorf("%s was shown the token", s.host)
		}
		switch {
		case s.host == "data.iana.org":
			return 200, `{"services":[[["example"],["http://no.example/","https://rdap.registry.example/v1"]],[["plain"],["http://rdap.plain.example/"]]]}`, nil
		case s.host == "rdap.registry.example":
			switch s.path {
			case "/v1/domain/gone.example":
				return 404, `{}`, nil
			case "/v1/domain/busy.example":
				return 429, `{}`, nil
			case "/v1/domain/soon.example":
				return 200, `{"events":[{"eventAction":"expiration","eventDate":"2026-12-10T00:00:00Z"}],"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","<i>Reg"]]]}]}`, nil
			}
			return 200, `{"events":[{"eventAction":"expiration","eventDate":"2027-08-13T04:00:00Z"}]}`, nil
		case strings.HasSuffix(s.path, "/zones"):
			l := []string{}
			for i, n := range names {
				l = append(l, `{"id":"`+strings.Repeat("0", 31)+string(rune('1'+i))+`","name":"`+n+`"}`)
			}
			return 200, `{"success":true,"result":[` + strings.Join(l, ",") + `]}`, nil
		case strings.Contains(s.path, strings.Repeat("0", 31)+"2/"):
			return 403, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`, nil
		}
		return 200, `{"success":true,"result":[{"status":"active","certificate_authority":"google","certificates":[{"expires_on":"2027-02-01T00:00:00Z"},{"expires_on":"2027-01-01T00:00:00Z"}]},{"status":"pending","certificates":[{"expires_on":"2026-11-19T00:00:00Z"}]}]}`, nil
	})
	r := useRead(t, "cf", map[string]string{"token": useCF}, cloudQuery{Op: "domains"})
	got := []string{}
	for _, v := range r["items"].([]any) {
		m := v.(map[string]any)
		got = append(got, m["name"].(string)+" "+m["reg"].(string)+" "+cloudKeyLine(t, m["expires"])+" "+m["crt"].(string)+" "+cloudKeyLine(t, m["cert"])+m["ca"].(string)+m["registrar"].(string))
	}
	want := []string{"soon.example ok 1796860800 denied nulli Reg", "busy.example failed null ok 1798761600google", "gone.example ok null ok 1798761600google", "later.example ok 1818129600 ok 1798761600google", "x.plain ok null ok 1798761600google"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") || r["certs"] != "some" {
		t.Errorf("got\n%s\nwant\n%s\n%v", strings.Join(got, "\n"), strings.Join(want, "\n"), r["certs"])
	}
	for _, s := range f.all() {
		if s.host == "no.example" || s.host == "rdap.plain.example" {
			t.Errorf("a registry not on HTTPS was asked: %s", s.host)
		}
	}
	old := cfClock
	defer func() { cfClock = old }()
	var calls atomic.Int64
	cfClock = func() time.Time { return time.Unix(calls.Add(1)*20, 0) }
	r = useRead(t, "cf", map[string]string{"token": useCF}, cloudQuery{Op: "domains"})
	late := 0
	for _, v := range r["items"].([]any) {
		if m := v.(map[string]any); m["reg"] == "failed" && m["crt"] == "failed" {
			late++
		}
	}
	if r["ok"] != true || late != 4 {
		t.Errorf("past its time: %d not read, %v", late, r)
	}
}

// Each key goes to its own provider's host; Anthropic's cents and OpenAI's
// dollars come out alike; part of an answer is not told as the whole.
func TestAISpendAddsAMonthUp(t *testing.T) {
	mode := ""
	f := withREST(t, func(s restSeen) (int, string, map[string]string) {
		v, _ := url.ParseQuery(s.query)
		if s.host == "api.openai.com" {
			if s.auth != "Bearer "+useOAI {
				t.Errorf("OpenAI asked as %q", s.auth)
			}
			if v.Get("group_by") != "" || v.Get("group_by[]") != "" {
				return 400, `{}`, nil
			}
			return 200, `{"data":[{"start_time":1793577600,"results":[{"amount":{"value":1.005},"line_item":"gpt, input"},{"amount":{"value":"2.5"},"line_item":null}]},{"start_time":1793404800,"results":[{"amount":{"value":4},"line_item":"gpt, input"}]}],"has_more":false}`, nil
		}
		if s.host != "api.anthropic.com" || s.auth != "" {
			t.Errorf("asked %s as %q", s.host, s.auth)
		}
		switch {
		case mode == "refused":
			return 401, `{"error":{"message":"bad key ` + useANT + `"}}`, nil
		case mode == "endless":
			return 200, `{"data":[],"has_more":true,"next_page":"again"}`, nil
		case mode == "none":
			return 200, `{"data":[],"has_more":false}`, nil
		case v.Get("time_bucket_width") == "1d":
			if v.Get("starting_at") != "2026-11-01T00:00:00Z" || v.Get("ending_at") != "2026-11-19T00:00:00Z" {
				t.Errorf("asked for %s", s.query)
			}
			return 200, `{"data":[{"cost":{"amount":"1000.5"},"starting_at":"2026-11-02T00:00:00Z"},{"cost":{"amount":"99"},"starting_at":"2026-10-31T00:00:00Z"}],"data_refreshed_at":"2026-11-18T08:00:00Z","has_more":false}`, nil
		case v.Get("page") == "":
			return 200, `{"data":[{"cost":{"amount":"3000.0"},"group":{"model":"claude-opus-5-5"}},{"cost":{"amount":"0.4"},"group":{"model":"odd"}}],"has_more":true,"next_page":"p2"}`, nil
		}
		return 200, `{"data":[{"cost":{"amount":"450.75"},"group":{"model":"claude-haiku-5-5"}},{"cost":{"amount":"50"},"group":{"model":"claude-opus-5-5"}}],"has_more":false}`, nil
	})
	ant := map[string]string{"p": "anthropic", "token": useANT}
	r := useRead(t, "ai", ant, cloudQuery{Op: "summary"})
	if r["total"] != 35.01 || r["year"] != 2026.0 || r["month"] != 11.0 || r["through"] != 1794988800.0 || cloudKeyLine(t, r["rows"]) != `[{"amount":30.5,"name":"claude-opus-5-5"},{"amount":4.51,"name":"claude-haiku-5-5"}]` {
		t.Errorf("%v", r)
	}
	if d := r["daily"].([]any); len(d) != 30 || d[1] != 10.01 {
		t.Errorf("%v", d)
	}
	for m, e := range map[string]string{"refused": "bad-key", "endless": "incomplete", "none": "no-data"} {
		mode = m
		if r = useRead(t, "ai", ant, cloudQuery{Op: "summary"}); r["error"] != e || len(r) != 2 {
			t.Errorf("%s: %v", m, r)
		}
	}
	n := len(f.all())
	r = useRead(t, "ai", map[string]string{"p": "openai", "token": useOAI}, cloudQuery{Op: "summary"})
	if r["total"] != 7.51 || len(f.all())-n != 3 || cloudKeyLine(t, r["rows"]) != `[{"amount":5.01,"name":"gpt, input"},{"amount":2.5,"name":""}]` {
		t.Errorf("%v after %d calls", r, len(f.all())-n)
	}
	if d := r["daily"].([]any); d[1] != 3.51 {
		t.Errorf("%v", d)
	}
}

// One model of OpenAI's comes as several items: a row is the model, added up
// before it is rounded, and of is its items, those of less than a cent too;
// an item with no model beside it is a row under its own name; long names
// alike but for their end stay apart.
func TestAISpendTellsOpenAIByModel(t *testing.T) {
	long := "ft:gpt-4.1-2025-04-14:" + strings.Repeat("x", 50)
	withREST(t, func(s restSeen) (int, string, map[string]string) {
		return 200, `{"data":[{"start_time":1793577600,"results":[
			{"amount":{"value":2.28518},"line_item":"fast mode | gpt-6.3-astra, cache writes","model":"gpt-6.3-astra"},
			{"amount":{"value":0.590398},"line_item":"fast mode | gpt-6.3-astra, cached input","model":"gpt-6.3-astra"},
			{"amount":{"value":0.114225},"line_item":"gpt-transcribe","model":"gpt-transcribe"},
			{"amount":{"value":0.000384},"line_item":"fast mode | gpt-6.3-astra, input","model":"gpt-6.3-astra"},
			{"amount":{"value":0.03},"line_item":"` + long + `a, input","model":"` + long + `a"},
			{"amount":{"value":0.02},"line_item":"` + long + `a, output","model":"` + long + `a"},
			{"amount":{"value":0.01},"line_item":"` + long + `b","model":"` + long + `b"},
			{"amount":{"value":0.05},"line_item":"web search","model":null}]},
			{"start_time":1793664000,"results":[{"amount":{"value":0.378480},"line_item":"fast mode | gpt-6.3-astra, output","model":"gpt-6.3-astra"}]}],"has_more":false}`, nil
	})
	r := useRead(t, "ai", map[string]string{"p": "openai", "token": useOAI}, cloudQuery{Op: "summary"})
	want := `[{"amount":3.25,"name":"gpt-6.3-astra","of":[{"amount":2.2852,"name":"fast mode | gpt-6.3-astra, cache writes"},{"amount":0.5904,"name":"fast mode | gpt-6.3-astra, cached input"},{"amount":0.3785,"name":"fast mode | gpt-6.3-astra, output"},{"amount":0.0004,"name":"fast mode | gpt-6.3-astra, input"}]},{"amount":0.11,"name":"gpt-transcribe"},{"amount":0.05,"name":"` + long + `a","of":[{"amount":0.03,"name":"` + long + `a, input"},{"amount":0.02,"name":"` + long + `a, output"}]},{"amount":0.05,"name":"web search"},{"amount":0.01,"name":"` + long + `b"}]`
	if got := cloudKeyLine(t, r["rows"]); r["total"] != 3.48 || got != want {
		t.Errorf("%v: %s", r["total"], got)
	}
}

// OpenRouter's month is its days before today by model, and today from its
// keys; a day told in both is counted once. Without either there is no
// month; without the balance there is one, and no balance.
func TestAISpendReadsOpenRouter(t *testing.T) {
	no := map[string]int{}
	f := withREST(t, func(s restSeen) (int, string, map[string]string) {
		if s.host != "openrouter.ai" || s.auth != "Bearer "+useORT {
			t.Errorf("asked %s as %q", s.host, s.auth)
		}
		v, _ := url.ParseQuery(s.query)
		what := strings.TrimPrefix(s.path, "/api/v1/")
		if c := no[what]; c != 0 {
			return c, `{"error":{"message":"not with ` + useORT + `"}}`, nil
		}
		switch what {
		case "credits":
			return 200, `{"data":{"total_credits":10,"total_usage":4.181}}`, nil
		case "key":
			return 200, `{"data":{"label":"sk-or-v1-abc...xyz","free_model_daily_requests":{"used":0,"limit":1000,"remaining":1000}}}`, nil
		case "keys":
			if v.Get("include_disabled") != "true" {
				t.Errorf("asked for %s", s.query)
			}
			switch v.Get("offset") {
			case "0":
				return 200, `{"data":[{"name":"","label":"sk-or-v1-abc...xyz","usage_daily":0.25,"usage_monthly":0.4,"limit":null,"disabled":true},{"name":"out","usage_daily":0,"usage_weekly":0.12345,"usage_monthly":2,"usage":9,"limit":0,"limit_remaining":0,"limit_reset":"monthly","created_at":"2026-11-01T00:00:00Z","last_used_at":"2026-11-02T00:00:00Z","expires_at":null}]}`, nil
			case "2":
				return 200, `{"data":[{"usage_daily":0.05}]}`, nil
			}
			return 200, `{"data":[]}`, nil
		}
		return 200, `{"data":[
			{"date":"2026-10-31","model":"qwen/a","usage":7},
			{"date":"2026-11-02","model":"qwen/a","usage":1.5,"byok_usage_inference":3,"byok_requests":2,"requests":4,"prompt_tokens":100,"completion_tokens":20,"reasoning_tokens":5,"cached_tokens":60,"provider_name":"Alibaba"},
			{"date":"2026-11-02 00:00:00","model":"stepfun/b","usage":0.5},
			{"date":"2026-11-17","model":"qwen/a","usage":0.6},
			{"date":"2026-11-18","model":"qwen/a","usage":0.3,"requests":99,"provider_name":"Tomorrow"},
			{"date":"soon","model":"qwen/a","usage":50},
			{"date":"2026-11-03","model":"free/c","usage":0,"requests":7,"provider_name":"Alibaba"}]}`, nil
	})
	key := map[string]string{"p": "openrouter", "token": useORT}
	r := useRead(t, "ai", key, cloudQuery{Op: "summary"})
	if r["total"] != 2.9 || r["balance"] != 5.82 || r["provider"] != "openrouter" || r["month"] != 11.0 || cloudKeyLine(t, r["rows"]) != `[{"amount":2.1,"name":"qwen/a"},{"amount":0.5,"name":"stepfun/b"}]` {
		t.Errorf("%v", r)
	}
	if d := r["daily"].([]any); len(d) != 30 || d[1] != 2.0 || d[16] != 0.6 || d[17] != 0.3 || len(f.all()) != 6 {
		t.Errorf("%v after %d calls", d, len(f.all()))
	}
	// the rest of what it says: today's rows are in none of it, a model that cost nothing is, a limit of nothing is one, and
	// a key without a name goes by its masked form
	more := jObj(r["more"])
	for k, want := range map[string]string{
		"models": `[{"amount":2.1,"by":["Alibaba"],"hit":60,"in":100,"name":"qwen/a","out":20,"own":3,"ownReq":2,"req":4,"think":5},{"amount":0.5,"name":"stepfun/b"},{"amount":0,"by":["Alibaba"],"name":"free/c","req":7}]`,
		"hosts":  `[{"amount":1.5,"hit":60,"in":100,"name":"Alibaba","out":20,"own":3,"ownReq":2,"req":11,"think":5}]`,
		"keys":   `[{"all":9,"last":1793577600,"left":0,"limit":0,"made":1793491200,"month":2,"name":"out","off":false,"reset":"monthly","today":0,"week":0.1235},{"all":0,"month":0.4,"name":"sk-or-v1-abc...xyz","off":true,"today":0.25,"week":0},{"all":0,"month":0,"name":"","off":false,"today":0.05,"week":0}]`,
		"free":   `{"limit":1000,"used":0}`,
	} {
		if got := cloudKeyLine(t, more[k]); got != want {
			t.Errorf("%s: %s", k, got)
		}
	}
	sum := 0.0
	for _, m := range jArr(more["models"]) {
		v, _ := jNum(jObj(m)["req"])
		sum += v
	}
	if a, n := jObj(more["sum"]), jObj(more["n"]); sum == 0 || a["req"] != sum || n["models"] != float64(len(jArr(more["models"]))) || n["keys"] != float64(len(jArr(more["keys"]))) {
		t.Errorf("all together: %v, %v", a, n)
	}
	if q := jArr(more["req"]); len(q) != 30 || q[1] != 4.0 || q[2] != 7.0 || q[17] != 0.0 || more["paid"] != 10.0 || more["used"] != 4.18 || more["today"] != 0.3 {
		t.Errorf("%v", more)
	}
	for _, c := range []struct {
		what   string
		status int
		want   string
	}{{"activity", 403, "no-access"}, {"activity", 401, "bad-key"}, {"keys", 403, "no-access"}, {"keys", 500, "refused"}, {"activity", 429, "rate-limited"}} {
		no = map[string]int{c.what: c.status}
		if r = useRead(t, "ai", key, cloudQuery{Op: "summary"}); r["error"] != c.want || len(r) != 2 {
			t.Errorf("%s %d: %v", c.what, c.status, r)
		}
	}
	no = map[string]int{"credits": 403, "key": 403}
	r = useRead(t, "ai", key, cloudQuery{Op: "summary"})
	_, paid := jObj(r["more"])["paid"]
	_, free := jObj(r["more"])["free"]
	if _, told := r["balance"]; r["total"] != 2.9 || told || paid || free {
		t.Errorf("with no balance: %v", r)
	}
}

// The same on every processor, and as Math.round(v * 100) / 100 has it: half
// a cent goes up, where the product comes to one.
func TestCloudRoundsAsThePageDoes(t *testing.T) {
	for v, want := range map[float64]float64{1.005: 1, 5.005: 5.01, 3.505: 3.51, 0.285: 0.28, -1.005: -1, 2.5: 2.5, 10.005: 10.01} {
		if got := cloudR2(v); got != want {
			t.Errorf("%v: %v, want %v", v, got, want)
		}
	}
}

// Not known to be an organization, an account's report is asked for as one
// first, then as a person's; known, as what it is alone.
func TestGitHubAddsAMonthUp(t *testing.T) {
	left := "5"
	f := withREST(t, func(s restSeen) (int, string, map[string]string) {
		if s.host != "api.github.com" || s.auth != "Bearer "+useGH {
			t.Errorf("asked %s as %q", s.host, s.auth)
		}
		switch {
		case s.path == "/user":
			return 200, `{"login":"me"}`, nil
		case s.path == "/user/orgs":
			return 200, `[{"login":"org-a"},{"login":"-bad"},{"login":"OrgB"}]`, nil
		case strings.HasPrefix(s.path, "/organizations/"):
			return 403, `{}`, map[string]string{"x-ratelimit-remaining": left}
		}
		return 200, `{"usageItems":[
			{"date":"2026-11-02T00:00:00Z","sku":"Actions Linux","unitType":"Minutes","quantity":100,"grossAmount":0.8,"discountAmount":0.8,"netAmount":0,"repositoryName":"a/b"},
			{"date":"2026-11-02T00:00:00Z","sku":"Actions Linux","unitType":"Minutes","quantity":50.4,"grossAmount":0.4,"discountAmount":0,"netAmount":0.4,"repositoryName":"a/c"},
			{"date":"2026-10-31T00:00:00Z","sku":"Storage","unitType":"GigabyteHours","quantity":3,"grossAmount":2,"discountAmount":0.5,"netAmount":1.5},
			{"sku":7}]}`, nil
	})
	gh := map[string]string{"token": useGH}
	r := useRead(t, "gh", gh, cloudQuery{Op: "who"})
	if cloudKeyLine(t, r["list"]) != `[{"login":"me","org":false},{"login":"org-a","org":true},{"login":"OrgB","org":true}]` {
		t.Errorf("%v", r)
	}
	n := len(f.all())
	r = useRead(t, "gh", gh, cloudQuery{Op: "summary", Of: "octo"})
	if len(f.all())-n != 2 || r["org"] != false || r["owner"] != "octo" || r["gross"] != 3.2 || r["net"] != 1.9 || r["disc"] != 1.3 || r["minutes"] != 150.0 {
		t.Errorf("%v", r)
	}
	if cloudKeyLine(t, r["skus"]) != `[{"gross":2,"name":"Storage","net":1.5,"qty":3,"unit":"GigabyteHours"},{"gross":1.2,"name":"Actions Linux","net":0.4,"qty":150.4,"unit":"min"}]` ||
		cloudKeyLine(t, r["repos"]) != `[{"gross":0.8,"minutes":100,"name":"a/b","net":0},{"gross":0.4,"minutes":50,"name":"a/c","net":0.4}]` {
		t.Errorf("%s %s", cloudKeyLine(t, r["skus"]), cloudKeyLine(t, r["repos"]))
	}
	if d := r["days"].([]any); len(d) != 30 || d[1] != 1.2 {
		t.Errorf("%v", d)
	}
	yes, no := true, false
	n = len(f.all())
	if r = useRead(t, "gh", gh, cloudQuery{Op: "summary", Of: "octo", Org: &yes}); r["error"] != "no-access" || len(f.all())-n != 1 {
		t.Errorf("an organization: %v", r)
	}
	if r = useRead(t, "gh", gh, cloudQuery{Op: "summary", Of: "octo", Org: &no}); r["ok"] != true || len(f.all())-n != 2 {
		t.Errorf("a person: %v", r)
	}
	left = "0"
	if r = useRead(t, "gh", gh, cloudQuery{Op: "summary", Of: "octo"}); r["error"] != "rate-limited" {
		t.Errorf("%v", r)
	}
}
