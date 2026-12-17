package main

import (
	"encoding/json"
	"testing"
	"time"
)

// What a row may start: a flag, a slash command, a plain word — and none of
// the words that make these tools act.
func TestTableCommandIsBounded(t *testing.T) {
	ok := func(c adapterCommand) bool { return c.valid() }
	for _, c := range []adapterCommand{
		{Tool: "amp", Args: []string{"usage"}, Format: "text", Fields: map[string]string{"a": `x([0-9]+)`}},
		{Tool: "agy", Args: []string{"-p", "/usage", "--output-format", "json", "--print-timeout", "30s", "--log-file", "{log}"}, Seconds: 45},
		{Tool: "amp", Args: []string{"usage", "--format=json"}},
	} {
		if !ok(c) {
			t.Errorf("refused: %+v", c)
		}
	}
	for name, c := range map[string]adapterCommand{
		"a program not named here": {Tool: "sh", Args: []string{"usage"}},
		"no arguments":             {Tool: "amp"},
		"a sentence":               {Tool: "amp", Args: []string{"delete every file"}},
		"a path":                   {Tool: "amp", Args: []string{"/etc/passwd"}},
		"a home path":              {Tool: "amp", Args: []string{"~/x"}},
		"a prompt verb":            {Tool: "amp", Args: []string{"exec", "cleanup"}},
		"the short prompt flag":    {Tool: "amp", Args: []string{"-x", "cleanup"}},
		"a sign-out":               {Tool: "agy", Args: []string{"logout"}},
		"a quote":                  {Tool: "amp", Args: []string{"usage", `"x"`}},
		"a shell join":             {Tool: "amp", Args: []string{"usage;id"}},
		"a value with a slash":     {Tool: "amp", Args: []string{"--out=/tmp/x"}},
		"too many":                 {Tool: "amp", Args: []string{"a", "b", "c", "d", "f", "g", "h", "i", "j", "k", "l", "m", "n"}},
		"too long a wait":          {Tool: "amp", Args: []string{"usage"}, Seconds: 600},
		"text with no fields":      {Tool: "amp", Args: []string{"usage"}, Format: "text"},
		"a pattern with no group":  {Tool: "amp", Args: []string{"usage"}, Format: "text", Fields: map[string]string{"a": `x[0-9]+`}},
		"a pattern that is broken": {Tool: "amp", Args: []string{"usage"}, Format: "text", Fields: map[string]string{"a": `x([0-9]+`}},
		"fields beside json":       {Tool: "amp", Args: []string{"usage"}, Fields: map[string]string{"a": `x([0-9]+)`}},
		"a format unknown":         {Tool: "amp", Args: []string{"usage"}, Format: "yaml"},
	} {
		if ok(c) {
			t.Errorf("%s was accepted: %+v", name, c)
		}
	}
	// And a table naming such a command is refused whole.
	bad := `{"version":99,"vendors":{"x":{"provider":"amp","name":"Amp","requests":[{"id":"u","run":{"tool":"amp","args":["exec","now"]}}],"windows":[]}}}`
	if _, err := parseAdapters([]byte(bad)); err == nil {
		t.Fatal("a table with a command this helper does not run was parsed")
	}
	both := `{"version":99,"vendors":{"x":{"provider":"amp","name":"Amp","requests":[{"id":"u","url":"https://api.x.ai/a","run":{"tool":"amp","args":["usage"]}}],"windows":[]}}}`
	if _, err := parseAdapters([]byte(both)); err == nil {
		t.Fatal("a request that is a command and a URL was parsed")
	}
}

func builtinRow(t *testing.T, vendor string) *vendorAdapter {
	t.Helper()
	set, err := parseAdapters(builtinAdaptersJSON)
	if err != nil {
		t.Fatalf("the table this build carries: %v", err)
	}
	ad := set.Vendors[vendor]
	if ad == nil {
		t.Fatalf("no row %q", vendor)
	}
	return ad
}

// A tool standing in for a row's, answering what it is given.
func fakeTool(t *testing.T, name, out string, exited bool, err error) *[]string {
	t.Helper()
	was, had := tableTools[name]
	var seen []string
	tableTools[name] = tableTool{
		bin: func() string { return "/nowhere/" + name },
		run: func(_ string, args []string, _ time.Duration) (string, bool, error) {
			seen = append([]string(nil), args...)
			return out, exited, err
		},
	}
	t.Cleanup(func() {
		if had {
			tableTools[name] = was
		} else {
			delete(tableTools, name)
		}
	})
	return &seen
}

func limitOf(p Provider, key string) *Limit {
	for i := range p.Limits {
		if p.Limits[i].Key == key {
			return &p.Limits[i]
		}
	}
	return nil
}

// Amp's row reads what `amp usage` prints, in both spellings the collector
// knows, to the same shares.
func TestAmpRowReadsTheCLIsText(t *testing.T) {
	ad := builtinRow(t, "amp-cli")
	seen := fakeTool(t, "amp", "\x1b[1mSigned in as someone@example.com\x1b[0m\nAmp Free: 100% remaining today (resets daily) - https://ampcode.com/settings#amp-free\nSubscription Megawatt: 19% other usage and 100% orb usage remaining - resets upon renewal in 23 days\nIndividual credits: $8.71 remaining\n", false, nil)
	before := now()
	p := tableCLIFetch(ad, "amp")
	if !p.OK || p.Source != "cli" {
		t.Fatalf("not read: %+v", p)
	}
	if len(*seen) != 1 || (*seen)[0] != "usage" {
		t.Fatalf("ran with %v", *seen)
	}
	if l := limitOf(p, "free"); l == nil || l.UsedPercent != 0 {
		t.Errorf("free: %+v", l)
	}
	sub := limitOf(p, "subscription")
	if sub == nil || sub.UsedPercent != 81 {
		t.Fatalf("subscription: %+v", sub)
	}
	if sub.ResetsAt == nil || *sub.ResetsAt < before+23*86400-5 || *sub.ResetsAt > now()+23*86400+5 {
		t.Errorf("subscription resets: %+v", sub.ResetsAt)
	}
	if l := limitOf(p, "orb"); l == nil || l.UsedPercent != 0 {
		t.Errorf("orb: %+v", l)
	}

	fakeTool(t, "amp", "Signed in as someone@example.com (someorg)\n**Amp Megawatt Tier:** agent usage $19.79 of $20 remaining (99%), orb usage 750h of 750h a1.small orb hours remaining (100%) - period 2026-09-22 to 2026-10-22, resets upon renewal in 15 days\n**Individual credits:** $8.71 remaining\n", false, nil)
	p = tableCLIFetch(ad, "amp")
	if !p.OK {
		t.Fatalf("the plan row in dollars was not read: %+v", p)
	}
	if sub := limitOf(p, "subscription"); sub == nil || sub.UsedPercent != 1.05 {
		t.Errorf("subscription in dollars: %+v", sub)
	}
	if l := limitOf(p, "orb"); l == nil || l.UsedPercent != 0 {
		t.Errorf("orb in hours: %+v", l)
	}
	if p.PlanType == nil || *p.PlanType != "Megawatt" {
		t.Errorf("plan: %v", p.PlanType)
	}

	fakeTool(t, "amp", "You are not logged in. Run `amp login`.\n", true, nil)
	if p = tableCLIFetch(ad, "amp"); p.OK || p.Error != "not-signed-in" {
		t.Errorf("signed out: %+v", p)
	}
	fakeTool(t, "amp", "something else entirely\n", false, nil)
	if p = tableCLIFetch(ad, "amp"); p.OK || p.DetailCode != "cli-shape" {
		t.Errorf("unreadable text: %+v", p)
	}
	fakeTool(t, "amp", "", false, errAmpTimeout)
	if p = tableCLIFetch(ad, "amp"); p.OK || p.DetailCode != "cli-timeout" {
		t.Errorf("a run past its deadline: %+v", p)
	}
}

// Antigravity's row reads the report agy prints, with the log file put in
// the run's own directory.
func TestAntigravityRowReadsTheCLIsReport(t *testing.T) {
	ad := builtinRow(t, "antigravity-cli")
	seen := fakeTool(t, "agy", `{"conversation_id":"","status":"SUCCESS","response":"x","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-weekly","name":"Weekly Limit Remaining","window":"weekly","remaining_fraction":0.75,"reset_time":"2099-10-21T01:25:17Z"},{"id":"gemini-5h","window":"5h","remaining_fraction":1,"disabled":true}]}]}}}`, false, nil)
	p := tableCLIFetch(ad, "antigravity")
	if !p.OK {
		t.Fatalf("not read: %+v", p)
	}
	if len(p.Limits) != 1 || p.Limits[0].Key != "gemini-weekly" || p.Limits[0].UsedPercent != 25 ||
		p.Limits[0].WindowLabel == nil || *p.Limits[0].WindowLabel != "7d" || p.Limits[0].ResetsAt == nil {
		t.Fatalf("limits: %+v", p.Limits)
	}
	if got := *seen; len(got) != 8 || got[0] != "-p" || got[1] != "/usage" || got[7] != tableLogArg {
		t.Fatalf("ran with %v", got)
	}
}

func rowOver(t *testing.T, ad *vendorAdapter, body string, cred map[string]any) Provider {
	t.Helper()
	p := Provider{ID: ad.Provider, Name: ad.Name, Source: "api", CapturedAt: now()}
	return adapterFetch(p, ad, cred, "local", func(method, target string, header map[string]string, data string) (int, []byte, *Provider) {
		if !cpaHostAllowed(target) {
			t.Fatalf("asked a host off the list: %s", target)
		}
		return 200, []byte(body), nil
	})
}

// Copilot's and Kilo's rows read the answers their collectors read.
func TestCopilotAndKiloRowsReadTheirAnswers(t *testing.T) {
	cop := builtinRow(t, "copilot")
	var cred map[string]any
	json.Unmarshal([]byte(`{"github.com:Iv1.abc":{"user":"someone","oauth_token":"gho_test"}}`), &cred)
	if tok := adapterStr(adapterCtx{cred}.get(cop.Credential.Token), 100); tok != "gho_test" {
		t.Fatalf("the token under an unknowable key: %q", tok)
	}
	p := rowOver(t, cop, `{"copilot_plan":"individual","quota_reset_date":"2099-09-01","quota_snapshots":{"premium_interactions":{"entitlement":300,"remaining":225,"percent_remaining":75,"unlimited":false},"chat":{"entitlement":0,"remaining":0,"percent_remaining":100,"unlimited":true}}}`, cred)
	if !p.OK {
		t.Fatalf("copilot not read: %+v", p)
	}
	prem := limitOf(p, "premium")
	if prem == nil || prem.UsedPercent != 25 || prem.ResetsAt == nil ||
		*prem.ResetsAt != float64(time.Date(2099, 9, 1, 0, 0, 0, 0, time.UTC).Unix()) {
		t.Fatalf("premium: %+v", prem)
	}
	if limitOf(p, "chat") != nil {
		t.Error("an unlimited snapshot became a window")
	}
	if p.PlanType == nil || *p.PlanType != "individual" {
		t.Errorf("plan: %v", p.PlanType)
	}

	kilo := builtinRow(t, "kilo")
	p = rowOver(t, kilo, `[{"result":{"data":{"json":{"creditBlocks":[]}}}},{"result":{"data":{"json":{"currentPeriodUsageUsd":5,"currentPeriodBaseCreditsUsd":20,"nextBillingAt":"2099-01-02T00:00:00Z"}}}},{"result":{"data":{"json":null}}}]`, map[string]any{})
	if !p.OK {
		t.Fatalf("kilo not read: %+v", p)
	}
	if l := limitOf(p, "kilo_pass"); l == nil || l.UsedPercent != 25 || l.ResetsAt == nil {
		t.Fatalf("kilo pass: %+v", l)
	}
}

// The collector reads while it can; the row answers where the collector ran
// and could not read, and first where it says so.
func TestCollectorFirstThenTheRow(t *testing.T) {
	ad := &vendorAdapter{Provider: "zz-amp", Name: "Amp",
		Requests: []adapterRequest{{ID: "usage", Run: &adapterCommand{Tool: "zz-tool", Args: []string{"usage"},
			Format: "text", Fields: map[string]string{"left": `([0-9]+)% left`}}}},
		Windows: []adapterWindow{{From: "usage", Key: "w", UsedKind: "remaining_percent", Used: "left"}}}
	was := tableRowFor
	tableRowFor = func(id string) (*vendorAdapter, string) {
		if id == "zz-amp" {
			return ad, "cli"
		}
		return nil, ""
	}
	t.Cleanup(func() { tableRowFor = was })
	fakeTool(t, "zz-tool", "40% left\n", false, nil)

	native := func(ok bool, err, code string) func() Provider {
		return func() Provider {
			p := Provider{ID: "zz-amp", Name: "Amp", Source: "cli", CapturedAt: now()}
			if ok {
				p.OK = true
				p.Limits = []Limit{{Key: "native", UsedPercent: 1}}
				return p
			}
			p.failWith(err, code, "amp")
			return p
		}
	}
	fresh := func() { quotaForceFor("zz-amp") }

	fresh()
	if p := collectNativeOr("zz-amp", native(true, "", "")); !p.OK || limitOf(p, "native") == nil {
		t.Fatalf("a collector that read was not the reading: %+v", p)
	}
	fresh()
	if p := collectNativeOr("zz-amp", native(false, "cli-failed", "cli-shape")); !p.OK || limitOf(p, "w") == nil || limitOf(p, "w").UsedPercent != 60 {
		t.Fatalf("the row did not answer for a collector that could not read: %+v", p)
	}
	fresh()
	if p := collectNativeOr("zz-amp", native(false, "not-installed", "cli-missing")); p.OK || p.DetailCode != "cli-missing" {
		t.Fatalf("a tool that is absent is the collector's to say: %+v", p)
	}
	fresh()
	if p := collectNativeOr("zz-amp", native(false, "not-signed-in", "cli-signin")); p.OK {
		t.Fatalf("a missing sign-in is the collector's to say: %+v", p)
	}
	ad.Prefer = true
	fresh()
	if p := collectNativeOr("zz-amp", native(true, "", "")); !p.OK || limitOf(p, "w") == nil {
		t.Fatalf("a row that says prefer was not asked first: %+v", p)
	}
	// A preferred row that reads nothing gives way — asked of a vendor with
	// no earlier reading, since a cache keeps its last good one.
	other := *ad
	other.Provider = "zz-other"
	tableRowFor = func(id string) (*vendorAdapter, string) {
		if id == "zz-other" {
			return &other, "cli"
		}
		return nil, ""
	}
	fakeTool(t, "zz-tool", "nothing\n", false, nil)
	quotaForceFor("zz-other")
	if p := collectNativeOr("zz-other", native(true, "", "")); !p.OK || limitOf(p, "native") == nil {
		t.Fatalf("a preferred row that read nothing did not give way: %+v", p)
	}
	if p := collectNativeOr("zz-none", native(true, "", "")); !p.OK {
		t.Fatalf("a vendor with no row: %+v", p)
	}
}
