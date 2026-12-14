package main

/* ── what an organization's month has cost at Anthropic and at OpenAI ──

   A port of the site's functions/_lib/aicost.js (2026-11-26 to 2026-12-14),
   answering in its shapes: the Dashboard's AI spend card. Each is read with
   the organization's own admin key, one kept for each of the two (p), and a
   key goes to its own provider's host alone, never across a redirect. A
   provider's own error text is not passed on: a refusal may quote what it
   was sent.

   Anthropic: GET /v1/organizations/analytics/cost (beta
   analytics-usage-cost-2026-08-24), twice for the month so far: once by
   model, once day by day. amount is a decimal string in cents, after
   discounts and before credits; data lands within hours and
   data_refreshed_at says how far it goes. The invoice is the authority.

   OpenAI: GET /v1/organization/costs, the cost buckets a day each by line
   item; how it wants a list in the query is tried both ways, then without
   grouping (the total alone). */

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
	// aiPages: the pages of one answer that are read; more than these is a
	// part, and is not reported as the whole.
	aiPages = 8
)

var aiKeyRe = map[string]*regexp.Regexp{
	"anthropic": regexp.MustCompile(`^sk-ant-admin[A-Za-z0-9_-]{20,180}$`),
	"openai":    regexp.MustCompile(`^sk-admin-[A-Za-z0-9_-]{20,400}$`),
}

func init() {
	cloudProviders["ai"] = &cloudProvider{
		Name: "AI spend",
		Max:  2,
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
			if k.F["p"] == "openai" {
				return cloudTold(aiOpenAI(ctx, k.F["token"], restNow()))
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
				by.add(jsText(jObj(x)["line_item"], 60), c)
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
	return map[string]any{
		"ok": true, "provider": "openai", "captured_at": now.Unix(), "year": year, "month": month,
		"total": cloudR2(total), "daily": daily, "rows": by.list(cloudR2, false),
	}
}
