package main

// The table's rows for the vendors read by code: a command to run, and the
// order a row and its collector are asked in.
//
// adapters.json began as the CPA rung's table and grew the local rung
// (local.go): requests to a vendor's endpoint, read by rows. Two kinds of
// reading stayed code alone — a vendor's own CLI run and its output parsed
// (amp.go, antigravity.go), and the endpoints only a collector knew
// (copilot.go, kilo.go) — so a vendor that renamed a flag or a field cost a
// helper release where a row would have done (user 2026-12-17). Both are
// rows now:
//
//   - a request may be a command, `run`, in place of a URL: one of the
//     tools this file names, with arguments from the table, and its output
//     read as a JSON document or, where the tool prints text, as the fields
//     the row's patterns capture. The windows read that document as they
//     read a response.
//   - Copilot and Kilo have rows of the local rung's kind (a credential
//     file, a request, windows).
//
// WHAT A ROW MAY RUN. The table is fetched and applied unattended
// (adapterfeed.go), so what it can make this program start is bounded here,
// in code, and not by the table:
//
//   - the program is one of tableTools, found where its collector finds it
//     (a fixed list of places or its MON_*_BIN, never PATH), run as that
//     collector runs it: the same environment, null stdin, bounded output,
//     a deadline;
//   - an argument is a flag, a slash command or one plain word (tableArgRE)
//     — nothing with a space, a quote or a path in it, so no sentence and
//     no file — and never one of the words that make these tools act
//     (tableArgRefused: they are coding agents, and `exec` is a prompt);
//   - a table that names anything else is refused whole (parseAdapters),
//     as one naming a host off the allow-list is.
//
// That is wider than "the table cannot run anything", which held until
// this file: a signed table can now choose among a tool's own subcommands
// and flags. It still cannot name a program, hand one a prompt or a path,
// or see a credential.
//
// THE ORDER. Where a vendor has both a collector and a row
// (collectNativeOr), the collector reads first and the row is asked when the
// collector ran and could not make sense of what came back — the case a
// newer table is published for — or first, where the row says `prefer`.
// The collectors know more than a row can say (Amp's plan rows, Kilo's summed
// credit blocks), so they stay the reading while they work.

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// A command in place of a request's URL.
type adapterCommand struct {
	// One of tableTools.
	Tool string   `json:"tool"`
	Args []string `json:"args"`
	// The deadline, 5 to 60 seconds; 30 where none is given.
	Seconds int `json:"timeout_s,omitempty"`
	// "json" (default): the output is a JSON object, or holds one. "text":
	// `fields` are read out of it.
	Format string `json:"format,omitempty"`
	// For text: a name and a pattern (RE2) whose first group is the value.
	// The first match in the output answers; a field with none is absent.
	Fields map[string]string `json:"fields,omitempty"`
	// A pattern that, found in the output, says the tool is signed out.
	SignedOut string `json:"signed_out,omitempty"`
}

// Stands in a row's arguments for a log file inside the run's own
// directory (agy's --log-file; antigravity.go agyLogHere).
const tableLogArg = "{log}"

type tableTool struct {
	bin func() string
	run func(bin string, args []string, deadline time.Duration) (string, bool, error)
}

// The programs a row may run, each as its collector runs it. A variable for
// the tests alone.
var tableTools = map[string]tableTool{
	"amp": {
		bin: ampBinary,
		run: func(bin string, args []string, d time.Duration) (string, bool, error) {
			return runVendorCLIWith(bin, args, ampEnv(), d, false)
		},
	},
	"agy": {
		bin: func() string { return vendorBinary(agyBinEnv, agyBinCandidates()) },
		run: func(bin string, args []string, d time.Duration) (string, bool, error) {
			for i, a := range args {
				if a == tableLogArg {
					args[i] = agyLogHere
				}
			}
			return agyExec(bin, d, args...)
		},
	},
}

var (
	tableArgRE   = regexp.MustCompile(`^(--?[a-z][a-z0-9-]{0,30}(=[A-Za-z0-9._-]{1,40})?|/[a-z][a-z0-9-]{0,30}|[A-Za-z0-9][A-Za-z0-9._-]{0,40})$`)
	tableFieldRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`)
	// "1,234.50" as these tools print an amount: the commas go.
	tableGroupedRE = regexp.MustCompile(`^[0-9]{1,3}(,[0-9]{3})+(\.[0-9]+)?$`)
)

// Words that make one of these tools do something other than report: run a
// prompt, change the sign-in, change what is installed or configured.
var tableArgRefused = map[string]bool{
	"exec": true, "e": true, "x": true, "run": true, "apply": true, "resume": true,
	"continue": true, "new": true, "chat": true, "prompt": true, "agent": true,
	"login": true, "logout": true, "auth": true, "update": true, "upgrade": true,
	"install": true, "uninstall": true, "mcp": true, "config": true, "init": true,
	"-x": true, "--execute": true, "--yolo": true, "--dangerously-allow-all": true,
}

const (
	tableArgsMax    = 12
	tableFieldsMax  = 32
	tablePatternMax = 400
)

func tablePattern(s string, groups int) *regexp.Regexp {
	if s == "" || len(s) > tablePatternMax {
		return nil
	}
	re, err := regexp.Compile(s)
	if err != nil || re.NumSubexp() < groups {
		return nil
	}
	return re
}

// Whether this program may run the command as written (the file's header).
func (c *adapterCommand) valid() bool {
	if c == nil {
		return false
	}
	if _, ok := tableTools[c.Tool]; !ok {
		return false
	}
	if len(c.Args) == 0 || len(c.Args) > tableArgsMax {
		return false
	}
	for _, a := range c.Args {
		if a == tableLogArg {
			continue
		}
		if !tableArgRE.MatchString(a) || tableArgRefused[strings.ToLower(a)] {
			return false
		}
	}
	if c.Seconds != 0 && (c.Seconds < 5 || c.Seconds > 60) {
		return false
	}
	if c.SignedOut != "" && tablePattern(c.SignedOut, 0) == nil {
		return false
	}
	switch c.Format {
	case "", "json":
		return len(c.Fields) == 0
	case "text":
		if len(c.Fields) == 0 || len(c.Fields) > tableFieldsMax {
			return false
		}
		for name, pat := range c.Fields {
			if !tableFieldRE.MatchString(name) || tablePattern(pat, 1) == nil {
				return false
			}
		}
		return true
	}
	return false
}

// The JSON object a tool printed: the output itself, or what stands between
// its first `{` and its last `}` where the tool wrote a line around it.
func tableJSON(out string) map[string]any {
	s := strings.TrimSpace(out)
	var doc map[string]any
	if json.Unmarshal([]byte(s), &doc) == nil && doc != nil {
		return doc
	}
	i, j := strings.IndexByte(s, '{'), strings.LastIndexByte(s, '}')
	if i < 0 || j <= i {
		return nil
	}
	if json.Unmarshal([]byte(s[i:j+1]), &doc) == nil && doc != nil {
		return doc
	}
	return nil
}

// One command run and read: the document the row's windows read, or the
// failure, said in the collectors' own codes.
func tableCommandRun(p Provider, c *adapterCommand) (any, *Provider) {
	fail := func(err, code string) *Provider {
		q := p
		q.failWith(err, code, c.Tool)
		return &q
	}
	if !c.valid() {
		return nil, fail("cli-failed", "cli-shape")
	}
	tool := tableTools[c.Tool]
	bin := tool.bin()
	if bin == "" {
		return nil, fail("not-installed", "cli-missing")
	}
	deadline := 30 * time.Second
	if c.Seconds != 0 {
		deadline = time.Duration(c.Seconds) * time.Second
	}
	out, exited, err := tool.run(bin, append([]string(nil), c.Args...), deadline)
	if err != nil {
		if err == errAmpTimeout {
			return nil, fail("unreachable", "cli-timeout")
		}
		return nil, fail("cli-failed", "cli-failed")
	}
	text := ansiRE.ReplaceAllString(out, "")
	if re := tablePattern(c.SignedOut, 0); re != nil && re.MatchString(text) {
		return nil, fail("not-signed-in", "cli-signin")
	}
	shape := "cli-shape"
	if exited {
		shape = "cli-exit"
	}
	if c.Format == "text" {
		doc := map[string]any{}
		for name, pat := range c.Fields {
			m := tablePattern(pat, 1).FindStringSubmatch(text)
			if m == nil || m[1] == "" {
				continue
			}
			v := cleanText(m[1], 120)
			if tableGroupedRE.MatchString(v) {
				v = strings.ReplaceAll(v, ",", "")
			}
			doc[name] = v
		}
		if len(doc) == 0 {
			return nil, fail("cli-failed", shape)
		}
		return doc, nil
	}
	doc := tableJSON(text)
	if doc == nil {
		return nil, fail("cli-failed", shape)
	}
	return doc, nil
}

// The row's reading by its commands: adapterFetch on the "cli" channel,
// which runs them and sends nothing.
func tableCLIFetch(ad *vendorAdapter, id string) Provider {
	p := Provider{ID: id, Name: ad.Name, Source: "cli", CapturedAt: now()}
	out := adapterFetch(p, ad, map[string]any{}, "cli", nil)
	adapterKeep("cli:"+id, &out, now())
	return out
}

// The table's row for a provider read by code, and how it reads: "cli"
// where it has a command, "local" where it has a credential file. Vendors
// are looked through in the order of their names, so the answer is the
// same on every run. A variable for the tests alone.
var tableRowFor = func(id string) (*vendorAdapter, string) {
	vendors := currentAdapters().Vendors
	names := make([]string, 0, len(vendors))
	for name := range vendors {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ad := vendors[name]
		if ad == nil || ad.Provider != id {
			continue
		}
		for i := range ad.Requests {
			if ad.Requests[i].Run != nil {
				return ad, "cli"
			}
		}
		if ad.Credential != nil && ad.Credential.Token != "" && len(ad.Credential.Files) > 0 {
			return ad, "local"
		}
	}
	return nil, ""
}

// A row's own cache and pace, apart from its collector's. Antigravity's is
// asked by a press alone, as its collector is (antigravity.go agCache): a
// run of agy is not something a timer starts.
var tableCache struct {
	sync.Mutex
	per map[string]*provCache
}

func tableCacheFor(id string) *provCache {
	tableCache.Lock()
	defer tableCache.Unlock()
	if tableCache.per == nil {
		tableCache.per = map[string]*provCache{}
	}
	c := tableCache.per[id]
	if c == nil {
		c = &provCache{pace: paceMark{id: id, pressOnly: id == "antigravity"}}
		tableCache.per[id] = c
	}
	return c
}

// Whether a collector's failure is the kind a row may answer in its place:
// it ran, and what came back was not what it knows how to read. Not a tool
// that is absent, a sign-in that is missing or lapsed, or a network that
// did not answer — a row would meet the same.
func tableTakesOver(p Provider) bool {
	if p.OK || p.Error == "token-expired" || p.Error == "not-signed-in" {
		return false
	}
	switch p.DetailCode {
	case "cli-shape", "cli-exit", "cli-nolines", "http-shape", "http-status", "no-window":
		return true
	}
	return false
}

// A vendor's collector and its row (the file's header, THE ORDER).
func collectNativeOr(id string, native func() Provider) Provider {
	ad, channel := tableRowFor(id)
	if ad == nil {
		return native()
	}
	row := func() Provider {
		return tableCacheFor(id).collect(func() Provider {
			if channel == "cli" {
				return tableCLIFetch(ad, id)
			}
			return localFetch(ad, id)
		})
	}
	if ad.Prefer {
		if p := row(); p.OK {
			return p
		}
		return native()
	}
	n := native()
	if !tableTakesOver(n) {
		return n
	}
	if p := row(); p.OK {
		return p
	}
	return n
}
