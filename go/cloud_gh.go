package main

/* ── what a GitHub account's month has used ──

   What the page (today-modules.js, until 2026-12-14) asked of GitHub itself
   and added up, done here: the Dashboard's GitHub card. With a personal
   access token (a fine-grained one needs Plan: Read for a person,
   Administration: Read for an organization):

     who        the accounts the token reads for: the person it is, and the
                organizations they belong to.
     summary    one account's billing usage report for the month so far (of:
                its name; org: an organization, a person, or not known, in
                which case the organization's report is tried first): what was
                used by product, by repository and by day, before and after
                GitHub's discounts.

   The token goes to api.github.com alone, never across a redirect, and
   GitHub's own error text is not passed on. */

import (
	"context"
	"math"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
)

const ghAPI = "https://api.github.com"

var (
	ghTokenRe = regexp.MustCompile(`^(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255})$`)
	ghNameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
	ghMinRe   = regexp.MustCompile(`(?i)^minutes?$`)
)

func init() {
	cloudProviders["gh"] = &cloudProvider{
		Name:   "GitHub",
		Max:    1,
		Check:  func(f map[string]string) (map[string]string, string, string) { return cloudOnlyKey(f, ghTokenRe, "gh") },
		Public: []string{"tail"},
		Read: func(ctx context.Context, k cloudKey, q cloudQuery) any {
			if q.Svc != "" || q.Region != "" || q.Ref != "" {
				return cloudFail("bad-request")
			}
			x := &ghX{ctx: ctx, token: k.F["token"], now: restNow()}
			switch {
			case q.Op == "who" && q.Of == "" && q.Org == nil:
				return cloudTold(ghWho(x))
			case q.Op == "summary" && ghNameRe.MatchString(q.Of):
				return cloudTold(ghSummary(x, q.Of, q.Org))
			}
			return cloudFail("bad-request")
		},
	}
}

type ghX struct {
	ctx   context.Context
	token string
	now   time.Time
}

// get: one call's body, or what went wrong, said as what the reader can do
// about it.
func (x *ghX) get(path string) (any, map[string]any) {
	r := restDoIn(x.ctx, restLongMS, restBodyMax, "GET", ghAPI+path, map[string]string{
		"authorization": "Bearer " + x.token, "accept": "application/vnd.github+json", "x-github-api-version": "2022-11-28", "user-agent": "dashboard",
	}, nil, "", false)
	switch {
	case r.status == 0:
		return nil, cloudFail("unreachable")
	case r.status >= 200 && r.status < 300:
		if r.j == nil {
			return nil, cloudFail("failed")
		}
		return r.j, nil
	case r.head.Get("x-ratelimit-remaining") == "0" || r.status == 429:
		return nil, cloudFail("rate-limited")
	case r.status == 401:
		return nil, cloudFail("bad-token")
	case r.status == 403 || r.status == 404:
		return nil, cloudFail("no-access")
	}
	return nil, cloudFail("failed")
}

func ghWho(x *ghX) map[string]any {
	var orgs any
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		// a token that may not list them reads for its person alone
		orgs, _ = x.get("/user/orgs?per_page=50")
	}()
	me, fail := x.get("/user")
	wg.Wait()
	if fail != nil {
		return fail
	}
	list := []any{}
	put := func(v any, org bool) {
		if n := jStr(jObj(v)["login"]); ghNameRe.MatchString(n) && len(list) < 30 {
			list = append(list, map[string]any{"login": n, "org": org})
		}
	}
	put(me, false)
	for _, o := range jArr(orgs) {
		put(o, true)
	}
	return map[string]any{"ok": true, "list": list}
}

func ghSummary(x *ghX, owner string, org *bool) map[string]any {
	u := x.now.UTC()
	y, m := u.Year(), int(u.Month())
	ask := func(kind string) ([]any, map[string]any) {
		j, fail := x.get("/" + kind + "/" + owner + "/settings/billing/usage?year=" + strconv.Itoa(y) + "&month=" + strconv.Itoa(m))
		if fail != nil {
			return nil, fail
		}
		items, ok := jObj(j)["usageItems"].([]any)
		if !ok {
			return nil, cloudFail("failed")
		}
		return items, nil
	}
	isOrg := org == nil || *org
	var items []any
	var fail map[string]any
	if isOrg {
		items, fail = ask("organizations")
	}
	if !isOrg || (org == nil && fail != nil && fail["error"] == "no-access") {
		isOrg = false
		items, fail = ask("users")
	}
	if fail != nil {
		return fail
	}
	return ghSum(items, owner, isOrg, y, m, x.now)
}

// ghUse: a product's or a repository's share of the month.
type ghUse struct {
	name, unit               string
	qty, gross, net, minutes float64
}

// ghSum: the month's items as the card shows them: by product, by
// repository, by day.
func ghSum(items []any, owner string, org bool, y, m int, now time.Time) map[string]any {
	_, n := cloudMonth(now)
	days := make([]float64, n)
	var gross, net, disc, minutes float64
	skus, repos := map[string]*ghUse{}, map[string]*ghUse{}
	skuList, repoList := []*ghUse{}, []*ghUse{}
	of := func(by map[string]*ghUse, list *[]*ghUse, name string) *ghUse {
		u := by[name]
		if u == nil {
			u = &ghUse{name: name}
			by[name] = u
			*list = append(*list, u)
		}
		return u
	}
	for _, v := range items {
		x := jObj(v)
		sku, ok := x["sku"].(string)
		if !ok {
			continue
		}
		q, g, c := cfN(x["quantity"]), cfN(x["grossAmount"]), cfN(x["netAmount"])
		unit := jStr(x["unitType"])
		mins := ghMinRe.MatchString(unit)
		name := jsText(sku, 60)
		if name == "" {
			name = "—"
		}
		gross += g
		net += c
		disc += cfN(x["discountAmount"])
		if mins {
			minutes += q
		}
		_, had := skus[name]
		s := of(skus, &skuList, name)
		if !had {
			s.unit = jsText(unit, 20)
			if mins {
				s.unit = "min"
			}
		}
		s.qty += q
		s.gross += g
		s.net += c
		if repo := jsText(x["repositoryName"], 80); repo != "" {
			r := of(repos, &repoList, repo)
			r.gross += g
			r.net += c
			if mins {
				r.minutes += q
			}
		}
		if ms, ok := cloudParseMS(x["date"]); ok {
			if d := time.UnixMilli(int64(ms)).UTC(); d.Year() == y && int(d.Month()) == m {
				days[d.Day()-1] += g
			}
		}
	}
	for i := range days {
		days[i] = cloudR2(days[i])
	}
	for _, l := range [][]*ghUse{skuList, repoList} {
		for _, u := range l {
			u.qty, u.gross, u.net, u.minutes = cloudR2(u.qty), cloudR2(u.gross), cloudR2(u.net), jsRound(u.minutes)
		}
	}
	top := func(l []*ghUse, then func(u *ghUse) float64, show func(u *ghUse) map[string]any) []any {
		sort.SliceStable(l, func(a, b int) bool {
			if l[a].gross != l[b].gross {
				return l[a].gross > l[b].gross
			}
			return then(l[a]) > then(l[b])
		})
		out := []any{}
		for _, u := range l[:min(24, len(l))] {
			out = append(out, show(u))
		}
		return out
	}
	return map[string]any{
		"ok": true, "owner": owner, "org": org, "year": y, "month": m, "captured_at": math.Floor(float64(now.UnixMilli()) / 1000),
		"gross": cloudR2(gross), "net": cloudR2(net), "disc": cloudR2(disc), "minutes": jsRound(minutes),
		"skus": top(skuList, func(u *ghUse) float64 { return u.qty }, func(u *ghUse) map[string]any {
			return map[string]any{"name": u.name, "unit": u.unit, "qty": u.qty, "gross": u.gross, "net": u.net}
		}),
		"repos": top(repoList, func(u *ghUse) float64 { return u.minutes }, func(u *ghUse) map[string]any {
			return map[string]any{"name": u.name, "minutes": u.minutes, "gross": u.gross, "net": u.net}
		}),
		"days": days,
	}
}
