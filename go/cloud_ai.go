package main

/* ── what a month has cost at Anthropic, at OpenAI and at OpenRouter ──

   A port of the site's functions/_lib/aicost.js (2026-11-26 to 2026-12-14),
   answering in its shapes: the Dashboard's AI spend card. Each is read with
   the organization's own admin key (OpenRouter: a management key), one kept
   for each (p), and a key goes to its own provider's host alone, never across a redirect. A
   provider's own error text is not passed on: a refusal may quote what it
   was sent.

   Anthropic: GET /v1/organizations/analytics/cost (beta
   analytics-usage-cost-2026-08-24), twice for the month so far: once by
   model, once day by day. amount is a decimal string in cents, after
   discounts and before credits; data lands within hours and
   data_refreshed_at says how far it goes. The invoice is the authority.

   OpenAI: GET /v1/organization/costs, the cost buckets a day each by line
   item; how it wants a list in the query is tried both ways, then without
   grouping (the total alone). It bills one model as several items (input,
   cached input, cache writes, output) and names the model beside each: a
   row is a model, and of is the items it is made of.

   OpenRouter (user 2026-12-23): GET /v1/activity, a row a day, model and
   endpoint for the last thirty whole UTC days, so all of this month but
   today; GET /v1/keys, whose usage_daily is what each key has used since
   midnight UTC: today; GET /v1/credits, what was paid in and what was used:
   the balance, at which it stops; GET /v1/key, this key's own answer, for the
   free models' requests of the day. What is paid to another provider with its
   own key (byok) is that provider's bill, and is not counted: it is told
   apart (own). All four are free to ask. Beside the month's figures goes
   more: every key, every model and every provider of one that was asked. */

import (
	"context"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
)

const (
	aiAnthropicAPI = "https://api.anthropic.com/v1/organizations/analytics/cost"
	aiOpenAIAPI    = "https://api.openai.com/v1/organization/costs"
	aiOpenRouter   = "https://openrouter.ai/api/v1/"
	// aiPages: the pages of one answer that are read; more than these is a
	// part, and is not reported as the whole.
	aiPages = 8
)

var aiKeyRe = map[string]*regexp.Regexp{
	"anthropic":  regexp.MustCompile(`^sk-ant-admin[A-Za-z0-9_-]{20,180}$`),
	"openai":     regexp.MustCompile(`^sk-admin-[A-Za-z0-9_-]{20,400}$`),
	"openrouter": regexp.MustCompile(`^sk-or-[A-Za-z0-9_-]{20,200}$`),
}

func init() {
	cloudProviders["ai"] = &cloudProvider{
		Name: "AI spend",
		Max:  3,
		Check: func(f map[string]string) (map[string]string, string, string) {
			re := aiKeyRe[f["p"]]
			if re == nil {
				return nil, "", "bad-token-shape"
			}
			clean, who, why := cloudOnlyKey(f, re, f["p"])
			if why == "" {
				clean["p"] = f["p"]
			}
			return clean, who, why
		},
		Public: []string{"p", "tail"},
		Read: func(ctx context.Context, k cloudKey, q cloudQuery) any {
			if q.Op != "summary" || q.Svc != "" || q.Region != "" || q.Ref != "" || q.Of != "" || q.Org != nil {
				return cloudFail("bad-request")
			}
			switch k.F["p"] {
			case "openai":
				return cloudTold(aiOpenAI(ctx, k.F["token"], restNow()))
			case "openrouter":
				return cloudTold(aiRouter(ctx, k.F["token"], restNow()))
			}
			return cloudTold(aiAnthropic(ctx, k.F["token"], restNow()))
		},
	}
}

// aiRows: every row of one question to Anthropic, and how far it says its
// data goes (nil: it does not say).
func aiRows(ctx context.Context, token, query string) (rows []any, refreshed any, fail map[string]any) {
	page := ""
	for i := 0; i < aiPages; i++ {
		u := aiAnthropicAPI + "?" + query
		if page != "" {
			u += "&page=" + jsEncOf(page)
		}
		r := restDoIn(ctx, restLongMS, restBodyMax, "GET", u, map[string]string{
			"x-api-key": token, "anthropic-version": "2026-10-21", "anthropic-beta": "analytics-usage-cost-2026-08-24", "accept": "application/json",
		}, nil, "", false)
		j := jObj(r.j)
		data, isList := j["data"].([]any)
		if r.status != 200 || !isList {
			code := map[int]string{0: "unreachable", 401: "bad-key", 403: "no-access", 404: "unavailable", 429: "rate-limited"}[r.status]
			if code == "" {
				code = "refused"
			}
			return nil, nil, cloudFail(code)
		}
		for _, v := range data {
			if jsObjLike(v) {
				rows = append(rows, v)
			}
		}
		if t := cfSecs(j["data_refreshed_at"]); t != nil {
			refreshed = t
		}
		if !jsTrue(j["has_more"]) {
			return rows, refreshed, nil
		}
		// more to come and no way to it: a part is not reported as the whole
		if page = jStr(j["next_page"]); page == "" {
			break
		}
	}
	return nil, nil, cloudFail("incomplete")
}

// aiMonth: now's calendar month (UTC): its start, its days, and the figures
// an answer names it by.
func aiMonth(now time.Time) (start time.Time, days int, year int, month int) {
	ms, n := cloudMonth(now)
	start = time.UnixMilli(ms).UTC()
	return start, n, start.Year(), int(start.Month())
}

// aiBy: amounts under names, in the order the names came.
type aiBy struct {
	names []string
	sum   map[string]float64
}

func (b *aiBy) add(name string, v float64) {
	if _, has := b.sum[name]; !has {
		b.names = append(b.names, name)
	}
	b.sum[name] += v
}

// aiList: the dearest first, at most forty, each in dollars to the cent; one
// that comes to nothing left out, unless it is all there is (lone).
func (b *aiBy) list(dollars func(float64) float64, lone bool) []any {
	type row struct {
		name string
		v    float64
	}
	rows := []row{}
	for _, n := range b.names {
		if v := dollars(b.sum[n]); v > 0 || (lone && len(b.names) == 1) {
			rows = append(rows, row{n, v})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].v > rows[j].v })
	out := []any{}
	for _, r := range rows[:min(40, len(rows))] {
		out = append(out, map[string]any{"name": r.name, "amount": r.v})
	}
	return out
}

func aiAnthropic(ctx context.Context, token string, now time.Time) map[string]any {
	start, days, year, month := aiMonth(now)
	u := now.UTC()
	end := time.Date(u.Year(), u.Month(), u.Day()+1, 0, 0, 0, 0, time.UTC)
	if next := start.AddDate(0, 1, 0); next.Before(end) {
		end = next
	}
	from := "starting_at=" + url.QueryEscape(cloudISO(start))
	var model, day struct {
		rows      []any
		refreshed any
		fail      map[string]any
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		day.rows, day.refreshed, day.fail = aiRows(ctx, token, from+"&ending_at="+url.QueryEscape(cloudISO(end))+"&time_bucket_width=1d&order_by=time&order=asc&limit=31")
	}()
	model.rows, model.refreshed, model.fail = aiRows(ctx, token, from+"&group_by%5B%5D=model&limit=200")
	wg.Wait()
	if model.fail != nil {
		return model.fail
	}
	if day.fail != nil {
		return day.fail
	}
	// nothing at all, and no word of how far the data goes: none has landed
	// yet for this month, which is not a month that cost nothing
	if len(model.rows) == 0 && len(day.rows) == 0 && model.refreshed == nil && day.refreshed == nil {
		return cloudFail("no-data")
	}
	amount := func(r any) float64 { return jsAmount(jObj(jObj(r)["cost"])["amount"]) }
	dollars := func(cents float64) float64 { return jsRound(cents) / 100 }
	by := aiBy{sum: map[string]float64{}}
	total := 0.0
	for _, r := range model.rows {
		total += amount(r)
		by.add(jsText(jObj(jObj(r)["group"])["model"], 60), amount(r))
	}
	daily := make([]float64, days)
	for _, r := range day.rows {
		if ms, ok := cloudParseMS(jObj(r)["starting_at"]); ok {
			if i := int(math.Floor((ms - float64(start.UnixMilli())) / 86400000)); i >= 0 && i < days {
				daily[i] += amount(r)
			}
		}
	}
	for i := range daily {
		daily[i] = dollars(daily[i])
	}
	through := day.refreshed
	if through == nil {
		through = model.refreshed
	}
	return map[string]any{
		"ok": true, "provider": "anthropic", "captured_at": now.Unix(), "year": year, "month": month,
		"total": dollars(total), "rows": by.list(dollars, true), "daily": daily,
		// how far complete data goes, as Anthropic says it
		"through": through,
	}
}

func aiOpenAI(ctx context.Context, token string, now time.Time) map[string]any {
	start, days, year, month := aiMonth(now)
	forms := []string{"&group_by=line_item", "&group_by[]=line_item", ""}
	by := aiBy{sum: map[string]float64{}}
	items := map[string]*aiBy{}
	daily := make([]float64, days)
	total, form, page, pages := 0.0, 0, "", 0
	for {
		u := aiOpenAIAPI + "?start_time=" + strconv.FormatInt(start.Unix(), 10) + "&bucket_width=1d&limit=31" + forms[form]
		if page != "" {
			u += "&page=" + jsEncOf(page)
		}
		r := restDoIn(ctx, restLongMS, restBodyMax, "GET", u, restBearer(token), nil, "", false)
		if r.status == 400 && page == "" && form < len(forms)-1 {
			form++
			continue
		}
		j := jObj(r.j)
		data, isList := j["data"].([]any)
		if r.status != 200 || !isList {
			code := map[int]string{0: "unreachable", 401: "bad-key", 403: "no-access", 429: "rate-limited"}[r.status]
			if code == "" {
				code = "refused"
			}
			return cloudFail(code)
		}
		for _, v := range data {
			b := jObj(v)
			at := -1
			if t, ok := jNum(b["start_time"]); ok {
				at = int(math.Floor((t*1000 - float64(start.UnixMilli())) / 86400000))
			}
			for _, x := range jArr(b["results"]) {
				c := jsAmount(jObj(jObj(x)["amount"])["value"])
				if !(c > 0) {
					continue
				}
				total += c
				// long enough for a fine-tuned model's name and the kind of
				// charge after it: two cut to the same words would be one
				item := jsText(jObj(x)["line_item"], 200)
				name := jsText(jObj(x)["model"], 200)
				if name == "" {
					name = item
				}
				by.add(name, c)
				if items[name] == nil {
					items[name] = &aiBy{sum: map[string]float64{}}
				}
				items[name].add(item, c)
				if at >= 0 && at < days {
					daily[at] += c
				}
			}
		}
		if !jsTrue(j["has_more"]) {
			break
		}
		pages++
		if page = jStr(j["next_page"]); page == "" || pages >= aiPages {
			return cloudFail("incomplete")
		}
	}
	for i := range daily {
		daily[i] = cloudR2(daily[i])
	}
	rows := by.list(cloudR2, false)
	for _, r := range rows {
		m := jObj(r)
		// one item under the row's own name says nothing more; one of less
		// than a cent is told too, so that they come to the row
		if l := items[jStr(m["name"])]; len(l.names) > 1 || l.names[0] != m["name"] {
			m["of"] = l.list(aiR4, false)
		}
	}
	return map[string]any{
		"ok": true, "provider": "openai", "captured_at": now.Unix(), "year": year, "month": month,
		"total": cloudR2(total), "daily": daily, "rows": rows,
	}
}

// aiRouterGet: one answer of OpenRouter's, its data.
func aiRouterGet(ctx context.Context, token, what string) (any, map[string]any) {
	r := restDoIn(ctx, restLongMS, restBodyMax, "GET", aiOpenRouter+what, restBearer(token), nil, "", false)
	data := jObj(r.j)["data"]
	if r.status == 200 && data != nil {
		return data, nil
	}
	code := map[int]string{0: "unreachable", 401: "bad-key", 402: "no-access", 403: "no-access", 429: "rate-limited"}[r.status]
	if code == "" {
		code = "refused"
	}
	return nil, cloudFail(code)
}

// aiRouterKeys: every key, those turned off among them. They come a page at
// a time, and how many to a page is not said: the last page is the empty one.
func aiRouterKeys(ctx context.Context, token string) ([]any, map[string]any) {
	all := []any{}
	for i := 0; i < aiPages; i++ {
		data, fail := aiRouterGet(ctx, token, "keys?include_disabled=true&offset="+strconv.Itoa(len(all)))
		if fail != nil {
			return nil, fail
		}
		list, ok := data.([]any)
		if !ok {
			return nil, cloudFail("refused")
		}
		if len(list) == 0 {
			return all, nil
		}
		all = append(all, list...)
	}
	return nil, cloudFail("incomplete")
}

// aiR4: dollars to a hundredth of a cent, which is what one model or one key
// comes to in a day.
func aiR4(v float64) float64 { return jsRound(v*10000) / 10000 }

// aiUse: what was asked of one model, or of one provider of models.
type aiUse struct {
	name                          string
	cost, own                     float64
	req, in, out, think, hit, byo float64
	at                            map[string]bool
}

func (u *aiUse) add(r map[string]any) {
	u.cost += jsAmount(r["usage"])
	u.own += jsAmount(r["byok_usage_inference"])
	u.req += jsAmount(r["requests"])
	u.byo += jsAmount(r["byok_requests"])
	u.in += jsAmount(r["prompt_tokens"])
	u.out += jsAmount(r["completion_tokens"])
	u.think += jsAmount(r["reasoning_tokens"])
	u.hit += jsAmount(r["cached_tokens"])
}

// aiUses: uses under names. told: the dearest first, then the most asked,
// at most a hundred, each with its figures that are not nothing.
type aiUses map[string]*aiUse

func (b aiUses) of(name string) *aiUse {
	if b[name] == nil {
		b[name] = &aiUse{name: name, at: map[string]bool{}}
	}
	return b[name]
}

func (b aiUses) told() []any {
	l := make([]*aiUse, 0, len(b))
	for _, u := range b {
		l = append(l, u)
	}
	sort.Slice(l, func(i, j int) bool {
		if l[i].cost != l[j].cost {
			return l[i].cost > l[j].cost
		}
		if l[i].req != l[j].req {
			return l[i].req > l[j].req
		}
		return l[i].name < l[j].name
	})
	out := []any{}
	for _, u := range l[:min(100, len(l))] {
		m := map[string]any{"name": u.name, "amount": aiR4(u.cost)}
		for k, v := range map[string]float64{"req": u.req, "in": u.in, "out": u.out, "think": u.think, "hit": u.hit, "own": aiR4(u.own), "ownReq": u.byo} {
			if v > 0 {
				m[k] = v
			}
		}
		if len(u.at) > 0 {
			by := make([]string, 0, len(u.at))
			for n := range u.at {
				by = append(by, n)
			}
			sort.Strings(by)
			m["by"] = by[:min(12, len(by))]
		}
		out = append(out, m)
	}
	return out
}

// sum: all of them together, those past the hundred told too.
func (b aiUses) sum() map[string]any {
	t := aiUse{}
	for _, u := range b {
		t.req, t.in, t.out, t.think, t.hit, t.own = t.req+u.req, t.in+u.in, t.out+u.out, t.think+u.think, t.hit+u.hit, t.own+u.own
	}
	return map[string]any{"req": t.req, "in": t.in, "out": t.out, "think": t.think, "hit": t.hit, "own": aiR4(t.own)}
}

// aiRouterKey: one key as the card tells it: its name (the masked key where
// it has none), what it has used, what it may use, and until when. Never the
// key: the answer has only its ends, and not even those are passed on where
// there is a name.
func aiRouterKey(v any) map[string]any {
	k := jObj(v)
	name := jsText(k["name"], 60)
	if name == "" {
		name = jsText(k["label"], 60)
	}
	m := map[string]any{
		"name": name, "off": jsTrue(k["disabled"]),
		"today": aiR4(jsAmount(k["usage_daily"])), "week": aiR4(jsAmount(k["usage_weekly"])),
		"month": aiR4(jsAmount(k["usage_monthly"])), "all": aiR4(jsAmount(k["usage"])),
	}
	if own := aiR4(jsAmount(k["byok_usage_monthly"])); own > 0 {
		m["own"] = own
	}
	// a limit of nothing is a limit; none at all is null
	if n, ok := jNum(k["limit"]); ok {
		m["limit"] = cloudR2(n)
		if left, ok := jNum(k["limit_remaining"]); ok {
			m["left"] = cloudR2(left)
		}
		if every := jsText(k["limit_reset"], 12); every != "" {
			m["reset"] = every
		}
	}
	for to, from := range map[string]string{"made": "created_at", "last": "last_used_at", "ends": "expires_at"} {
		if t := cfSecs(k[from]); t != nil {
			m[to] = t
		}
	}
	return m
}

func aiRouter(ctx context.Context, token string, now time.Time) map[string]any {
	start, days, year, month := aiMonth(now)
	var past, paid, own any
	var keys []any
	var pastFail, todayFail map[string]any
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		keys, todayFail = aiRouterKeys(ctx, token)
	}()
	go func() {
		defer wg.Done()
		paid, _ = aiRouterGet(ctx, token, "credits")
	}()
	go func() {
		defer wg.Done()
		own, _ = aiRouterGet(ctx, token, "key")
	}()
	past, pastFail = aiRouterGet(ctx, token, "activity")
	wg.Wait()
	// without either, the month would be told short
	if pastFail != nil {
		return pastFail
	}
	if todayFail != nil {
		return todayFail
	}
	rows, ok := past.([]any)
	if !ok {
		return cloudFail("refused")
	}
	by := aiBy{sum: map[string]float64{}}
	models, hosts := aiUses{}, aiUses{}
	daily, asked := make([]float64, days), make([]float64, days)
	at := now.UTC().Day() - 1
	today, told := 0.0, []any{}
	for _, k := range keys {
		today += jsAmount(jObj(k)["usage_daily"])
		told = append(told, aiRouterKey(k))
	}
	sort.SliceStable(told, func(i, j int) bool {
		return jObj(told[i])["month"].(float64) > jObj(told[j])["month"].(float64)
	})
	total := today
	daily[at] = today
	for _, v := range rows {
		r := jObj(v)
		// the day alone, whatever follows it
		d := jStr(r["date"])
		if len(d) > 10 {
			d = d[:10]
		}
		t, err := time.Parse("2006-01-02", d)
		if err != nil || t.Before(start) {
			continue
		}
		// today is counted from the keys: a row of it would be told twice
		i := int(t.Sub(start) / (24 * time.Hour))
		if i >= at {
			continue
		}
		// what cost nothing is still what was asked
		if model := jsText(r["model"], 60); model != "" {
			u, host := models.of(model), jsText(r["provider_name"], 40)
			u.add(r)
			if host != "" {
				u.at[host] = true
				hosts.of(host).add(r)
			}
		}
		asked[i] += jsAmount(r["requests"])
		c := jsAmount(r["usage"])
		if !(c > 0) {
			continue
		}
		total += c
		daily[i] += c
		by.add(jsText(r["model"], 60), c)
	}
	for i := range daily {
		daily[i] = cloudR2(daily[i])
	}
	out := map[string]any{
		"ok": true, "provider": "openrouter", "captured_at": now.Unix(), "year": year, "month": month,
		// the rows are the models of the days before today, which is not
		// told by model
		"total": cloudR2(total), "daily": daily, "rows": by.list(cloudR2, false),
	}
	// the rest of what it says, for the card's details (the owner, 2026-12-30:
	// all an API gives has to be viewable in the Dashboard)
	more := map[string]any{"models": models.told(), "hosts": hosts.told(), "req": asked, "keys": told[:min(100, len(told))], "today": aiR4(today),
		// every model together, and how many of each there are, told or not
		"sum": models.sum(), "n": map[string]any{"models": len(models), "hosts": len(hosts), "keys": len(told)}}
	if free := jObj(jObj(own)["free_model_daily_requests"]); free != nil {
		used, okUsed := jNum(free["used"])
		most, okMost := jNum(free["limit"])
		if okUsed && okMost {
			more["free"] = map[string]any{"used": used, "limit": most}
		}
	}
	out["more"] = more
	c := jObj(paid)
	in, okIn := jNum(c["total_credits"])
	used, okUsed := jNum(c["total_usage"])
	if okIn && okUsed {
		out["balance"] = cloudR2(in - used)
		more["paid"], more["used"] = cloudR2(in), cloudR2(used)
	}
	return out
}
