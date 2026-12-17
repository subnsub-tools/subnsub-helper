package main

// Antigravity: the quota comes from the CLI's own report, and from nothing
// else.
//
// Antigravity (Google's agentic IDE and its CLI, agy) keeps no quota on disk.
// The reading is `agy -p /usage --output-format json`: the CLI answers its own
// /usage command in print mode and exits, with no model turn (num_turns 0,
// zero tokens; verified against agy 1.3.4 on 2026-10-14). That is Amp's cost
// rung exactly: the Google credential stays inside agy's own process, this
// helper never opens the keychain item or token file it lives in, and the
// only thing crossing into this program is text on a pipe.
//
// It is the only road, on purpose. Antigravity's Additional Terms (section 6,
// rewritten 2026-12-01) permit running the unmodified harness through its
// supported interfaces, headless mode included, and forbid using its
// entitlements or credentials (such as OAuth tokens) in third-party software
// outside the official runtime. Two roads that came before it were removed
// on 2026-12-02 for that reason:
//
//   - the table's local rung, which read agy's token file and asked Cloud
//     Code's internal quota endpoint with it (adapters.json v15 drops the
//     rung for older helpers as well);
//   - the loopback probe, which took the IDE language server's CSRF token out
//     of its command line and asked the server's internal quota method.
//
// A machine running CLI Proxy API still has the proxy's own accounts read
// through the proxy (cpa.go); that is the proxy's credential, not agy's, and
// this file does not touch it.
//
// And the CLI is run only when a person asks: a refresh pressed on the page,
// or once when this process starts with nothing held — never on the
// ten-minute floor a watched machine gives the other vendors (agCache below,
// paceMark.pressOnly in pace.go).
//
// The report's shape was worked out from CodexBar's Antigravity provider,
// which is where the credit for this integration belongs — see the README.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// The CLI's report. `agy -p /usage` boots the CLI's language server, signs
	// in with the token the CLI holds, asks Google and exits — about six
	// seconds on a laptop; --print-timeout is the CLI's own cap on the turn,
	// inside ours. MON_AGY_BIN names the binary for an unusual install, as
	// MON_AMP_BIN does for Amp.
	agyBinEnv       = "MON_AGY_BIN"
	agyTimeout      = 45 * time.Second
	agyPrintTimeout = "30s"
	// `agy login --status` reads the sign-in the CLI holds and exits: half a
	// second on a laptop (agy 1.5.31).
	agyStatusTimeout = 15 * time.Second
)

// The cache floor and the stale window are provhttp.go's. pressOnly: the
// report is a process launched and a request to Google made on the user's
// behalf, so it is made when the user asks for it — a press, or the first
// collection of a process holding nothing — and the last answer is served
// between, whatever its age (recorded_at says when it was read).
var agCache = provCache{pace: paceMark{id: "antigravity", pressOnly: true}}

func collectAntigravity() Provider {
	return agCache.collect(fetchAntigravity)
}

func fetchAntigravity() Provider {
	bin := vendorBinary(agyBinEnv, agyBinCandidates())
	if bin == "" {
		// Not installed is the ordinary state on most machines, and it is
		// not a failure of anything.
		p := Provider{ID: "antigravity", Name: "Antigravity", Source: "cli", CapturedAt: now()}
		p.failWith("not-installed", "cli-missing", "agy")
		return p
	}
	return fetchAgyReport(bin)
}

// Where agy is looked for: the collectors' usual places, and the two more the
// CLI inventory (clis.go) also looks in — /usr/bin, and agy.exe in
// ~/.local/bin on Windows — so a CLI the card lists as installed is the one
// read here. MON_AGY_BIN, when set, still decides alone (vendorBinary).
func agyBinCandidates() []string {
	out := vendorCandidates("agy")
	if runtime.GOOS == "windows" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			out = append(out, filepath.Join(home, ".local", "bin", "agy.exe"))
		}
		return out
	}
	return append(out, "/usr/bin/agy")
}

/* ── the CLI's report ───────────────────────────────────────────────────
   `agy -p /usage --output-format json`: the CLI answers its own /usage
   command in print mode and exits, no model turn made. Amp's cost rung and
   Amp's discipline (clirun.go): a binary from a fixed list or MON_AGY_BIN,
   never PATH; an allow-listed environment; null stdin, bounded output, a
   real deadline. */

func fetchAgyReport(bin string) Provider {
	p := Provider{ID: "antigravity", Name: "Antigravity", Source: "cli", CapturedAt: now()}
	fail := func(err, code string, arg ...string) Provider {
		p.failWith(err, code, arg...)
		return p
	}
	// A CLI that said it was signed out is asked that alone until it says
	// otherwise: signed out, the report waits for a sign-in nobody is there
	// to make and ends on the deadline (45 s on a Mac, 2026-12-17), where
	// the status line answers in a fifth of a second.
	if agySignedOut.Load() {
		if _, out := agyStatus(bin); out {
			return fail("not-signed-in", "cli-signin", "agy")
		}
		agySignedOut.Store(false)
	}
	// Whose quota it is. The report names no account, so machines signed in
	// to one account could not be told from machines signed in to several;
	// the CLI's own status line can (agyStatus). Asked beside the report
	// and not after it: the two runs do not wait for each other (both end as
	// they do alone, seen on macOS and Linux 2026-12-17), and the name used
	// to add its half second to a report that takes four to six.
	type status struct {
		account string
		out     bool
	}
	said := make(chan status, 1)
	go func() {
		defer func() {
			if recover() != nil {
				said <- status{}
			}
		}()
		a, out := agyStatus(bin)
		said <- status{a, out}
	}()
	out, exited, err := agyRun(bin)
	if err != nil {
		if st := <-said; st.out {
			agySignedOut.Store(true)
			return fail("not-signed-in", "cli-signin", "agy")
		}
		// Never err.Error(): exec errors quote the path being run, which
		// carries the local username onto every watcher's screen.
		if err == errAmpTimeout {
			return fail("unreachable", "cli-timeout", "agy")
		}
		return fail("cli-failed", "cli-failed", "agy")
	}
	p = parseAgyReport(p, out, exited)
	st := <-said
	if p.OK {
		// Kept only beside a report that was read.
		p.Account = st.account
	} else if st.out {
		agySignedOut.Store(true)
		if p.Error != "not-signed-in" {
			p = Provider{ID: "antigravity", Name: "Antigravity", Source: "cli", CapturedAt: p.CapturedAt}
			p.failWith("not-signed-in", "cli-signin", "agy")
		}
	}
	return p
}

// The account agy is signed in to, as `agy login --status` prints it (agy
// 1.5.31, 2026-12-17):
//
//	Signed in as someone@example.com (Google OAuth).
//
// exit 0 signed in, 1 otherwise. The CLI's own subcommand, like the report:
// the credential stays in agy's process and one line of text crosses into
// this one. An older agy without the flag, a signed-out one, or a line in a
// shape not known here all give "", and the reading is published without a
// name as before.
func agyAccount(bin string) string {
	a, _ := agyStatus(bin)
	return a
}

// Whether the last status line said the CLI is signed out (fetchAgyReport).
var agySignedOut atomic.Bool

// agyStatus is the status line read: the account, and whether the CLI said
// in so many words that it is signed out — a failing exit alone is not that
// (an agy from before the flag fails too, and is asked for its report as
// before).
func agyStatus(bin string) (account string, signedOut bool) {
	out, exited, err := agyExec(bin, agyStatusTimeout, "login", "--status")
	if err != nil {
		return "", false
	}
	if exited {
		return "", agySignedOutRE.MatchString(ansiRE.ReplaceAllString(out, ""))
	}
	return parseAgyAccount(out), false
}

var agySignedInAsRE = regexp.MustCompile(`(?im)^[ \t]*signed in as[ \t]+(\S+)`)

// The address on the status line, or "" without one. Split from the run so
// the shapes can be tested without a CLI.
func parseAgyAccount(out string) string {
	m := agySignedInAsRE.FindStringSubmatch(ansiRE.ReplaceAllString(out, ""))
	if m == nil {
		return ""
	}
	addr := strings.Trim(m[1], "().,;:<>\"'")
	if !strings.Contains(addr, "@") {
		return ""
	}
	return cleanText(addr, 60)
}

// One run of the report, in a private directory of its own.
//
// Signing in, agy opens a browser: `open` or `xdg-open` found on PATH, or
// $BROWSER — in print mode too (CodexBar AntigravityProviderDescriptor
// .runPrintUsage, steipete/CodexBar@ed3c650e). A helper under launchd or
// systemd asking every few minutes would raise Google's sign-in page on the
// user's screen each time the token is gone, so both names resolve to a stub
// that exits 1, first on PATH, and BROWSER names the same stub. The CLI's
// own log goes into the directory as well, one file per run, instead of
// into the user's log folder; the directory is removed with the run.
//
// And no update: any agy launch more than fifteen minutes after its last
// check starts its background auto-updater, which for one CodexBar user
// fetched about 2.1 GB of release tarballs in 30 days of passive probes
// (CodexBar AntigravityProviderDescriptor.childEnvironment,
// steipete/CodexBar@d6c651ca26, #4739). AGY_CLI_DISABLE_AUTO_UPDATE turns it
// off — spelled "true", agy ignores "1" — and an inherited "false" never
// reaches the child, since vendorEnv passes no AGY_ variable through.
func agyRun(bin string) (string, bool, error) {
	return agyExec(bin, agyTimeout, "-p", "/usage", "--output-format", "json",
		"--print-timeout", agyPrintTimeout, "--log-file", agyLogHere)
}

// Stands in agyExec's arguments for a file inside the run's own directory,
// which does not exist until the run does.
const agyLogHere = "\x00log"

// One run of agy with the arguments given, under the report's discipline:
// the private directory, the browser stubs, the updater off, and the whole
// tree on the deadline.
func agyExec(bin string, deadline time.Duration, args ...string) (string, bool, error) {
	dir, err := os.MkdirTemp("", "subnsub-agy-")
	if err != nil {
		return "", false, err
	}
	defer os.RemoveAll(dir)
	stub := []byte("#!/bin/sh\nexit 1\n")
	for _, name := range []string{"open", "xdg-open"} {
		if err := os.WriteFile(filepath.Join(dir, name), stub, 0o700); err != nil {
			return "", false, err
		}
	}
	env := vendorEnv(nil)
	path := "/usr/bin:/bin"
	for i, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			path = v
			env = append(env[:i], env[i+1:]...)
			break
		}
	}
	env = append(env,
		"PATH="+dir+string(os.PathListSeparator)+path,
		"BROWSER="+filepath.Join(dir, "open"),
		"AGY_CLI_DISABLE_AUTO_UPDATE=true")
	// The whole tree on the deadline: agy's server is a child of its own
	// (runVendorCLITree), and a hung one must not outlive this run.
	argv := make([]string, len(args))
	for i, a := range args {
		if a == agyLogHere {
			a = filepath.Join(dir, "agy.log")
		}
		argv[i] = a
	}
	return runVendorCLITree(bin, argv, env, deadline)
}

// The report, as agy 1.3.4 prints it with --output-format json:
//
//	{"conversation_id":"","status":"SUCCESS","response":"Gemini Models\tWeekly Limit Remaining\t100%\t…",
//	 "num_turns":0,"usage":{"total_tokens":0,…},
//	 "command":{"name":"usage","data":{"description":"…","groups":[{"name":"Gemini Models",
//	   "buckets":[{"id":"gemini-weekly","name":"Weekly Limit Remaining","window":"weekly",
//	               "remaining_fraction":1,"reset_time":"2026-10-21T01:25:17Z"},…]},…]}}}
//
// `response` is the same table as text and is not read; the buckets are the
// server's, spelled in snake_case, and agBucket knows both spellings
// (CodexBar parseCLIUsageReport decodes them with convertFromSnakeCase).
type agReport struct {
	Status  string `json:"status"`
	Command *struct {
		Name string    `json:"name"`
		Data agSummary `json:"data"`
	} `json:"command"`
}

// What the CLI says when it is not a report — the sign-in state is the one
// worth telling apart, because its fix is `agy` once in a terminal (CodexBar
// AntigravityCLIPrintFailure.signInMarkers; "not logged in" also covers the
// CLI's own "You are not logged into Antigravity").
var agySignedOutRE = regexp.MustCompile(`(?i)not logged in|not signed in|unauthenticated|authentication required|login required|please (?:log|sign) in`)

// What the CLI printed, read into a Provider — split from the run so the
// shapes can be tested without a CLI.
func parseAgyReport(p Provider, out string, exited bool) Provider {
	fail := func(err, code string, arg ...string) Provider {
		p.failWith(err, code, arg...)
		return p
	}
	text := strings.TrimSpace(ansiRE.ReplaceAllString(out, ""))
	// Whatever the CLI printed before the document (a notice, an update
	// banner) is skipped to the first brace; whatever follows it is ignored.
	var rep agReport
	parsed := false
	if i := strings.IndexByte(text, '{'); i >= 0 {
		parsed = json.NewDecoder(strings.NewReader(text[i:])).Decode(&rep) == nil
	}
	failed := parsed && rep.Status != "" && rep.Status != "SUCCESS"
	if !parsed || failed || rep.Command == nil || rep.Command.Name != "usage" {
		// Same ladder as amp.go: only an explicit signed-out phrase claims
		// that diagnosis; a failing exit or a failed status is reported as
		// that; and a clean exit with no report is a parser this build has
		// to update.
		switch {
		case agySignedOutRE.MatchString(text):
			return fail("not-signed-in", "cli-signin", "agy")
		case exited || failed:
			return fail("cli-failed", "cli-exit", "agy")
		}
		return fail("cli-failed", "cli-shape", "agy")
	}
	lims := agLimits(rep.Command.Data.groups())
	if len(lims) == 0 {
		return fail("no-readings", "cli-nolines", "agy")
	}
	p.OK = true
	p.Limits = lims
	// Live: the CLI asks Google every time it runs.
	p.RecordedAt = fp(now())
	return p
}

/* ── the wire ─────────────────────────────────────────────────────────── */

type agRemaining struct {
	RemainingFraction *float64 `json:"remainingFraction"`
}

// One bucket, in every spelling the summary has been seen in — the CLI's
// report, and the language server's and Cloud Code's replies this file once
// read (CodexBar AntigravityQuotaSummaryParser, steipete/CodexBar@62acfd8ead):
// `bucketId` or `id`, `displayName` or `name` — and the CLI's print report
// spells the same fields in snake_case (`bucket_id`, `remaining_fraction`,
// `reset_time`), which encoding/json does not fold into the camelCase names.
type agBucket struct {
	BucketID      string `json:"bucketId"`
	ID            string `json:"id"`
	BucketIDSnake string `json:"bucket_id"`
	// Two shapes seen for the same number; the nested one is current.
	Remaining              *agRemaining `json:"remaining"`
	RemainingFraction      *float64     `json:"remainingFraction"`
	RemainingFractionSnake *float64     `json:"remaining_fraction"`
	// The period, stated: "weekly" or "5h". When the server says it, the id
	// is not consulted — a bucket named gemini-5h with window "weekly" is
	// weekly — and a window this build does not know is no period at all
	// rather than a guess from the id.
	Window string `json:"window"`
	// A bucket switched off carries no reading, whatever its number says.
	Disabled bool `json:"disabled"`
	// ISO-8601 in current builds, epoch seconds in older ones. Decoded as
	// `any` so a number does not fail the whole document.
	ResetTime      any `json:"resetTime"`
	ResetTimeSnake any `json:"reset_time"`
}

type agGroup struct {
	DisplayName string     `json:"displayName"`
	Name        string     `json:"name"`
	Buckets     []agBucket `json:"buckets"`
}

func (g *agGroup) label() string {
	if g.DisplayName != "" {
		return g.DisplayName
	}
	return g.Name
}

// The groups at the top level, or wrapped in `response` or `summary` as other
// shapes of the same summary have them. All three are accepted rather than
// guessed at.
type agSummary struct {
	Groups   []agGroup `json:"groups"`
	Response *struct {
		Groups []agGroup `json:"groups"`
	} `json:"response"`
	Summary *struct {
		Groups []agGroup `json:"groups"`
	} `json:"summary"`
}

// The groups, from whichever wrapper holds them.
func (s *agSummary) groups() []agGroup {
	if len(s.Groups) > 0 {
		return s.Groups
	}
	if s.Response != nil && len(s.Response.Groups) > 0 {
		return s.Response.Groups
	}
	if s.Summary != nil && len(s.Summary.Groups) > 0 {
		return s.Summary.Groups
	}
	return nil
}

/* ── the reading ──────────────────────────────────────────────────────── */

// Antigravity's own Model Quota UI shows two groups — "Gemini Models" and
// "Claude and GPT models" — each with a weekly and a five-hour bucket. That is
// four rows, which is why the group name becomes the row's SCOPE rather than a
// separate provider: the card already has a shape for "same window, different
// model family" (Claude's weekly_scoped uses it for Opus).
func agLimits(groups []agGroup) []Limit {
	var out []Limit
	for _, g := range groups {
		for _, b := range g.Buckets {
			if b.Disabled {
				continue
			}
			frac := b.RemainingFraction
			if frac == nil {
				frac = b.RemainingFractionSnake
			}
			if b.Remaining != nil && b.Remaining.RemainingFraction != nil {
				frac = b.Remaining.RemainingFraction
			}
			// A fraction is between nothing and everything. Anything else is
			// a protocol change or a bad reading, and clamping it would turn
			// both into a plausible number: -1 saturates to "100% used", which
			// is indistinguishable from a genuinely exhausted quota. Dropped
			// instead, on the same rule the empty bucket follows — a missing
			// reading must never render as a confident one.
			if frac == nil || *frac < -0.001 || *frac > 1.001 {
				continue
			}
			// The server reports what is LEFT; every other provider here
			// reports what is used, and the card draws a bar that fills up.
			used := (1 - *frac) * 100
			if used < 0 {
				used = 0
			}
			if used > 100 {
				used = 100
			}
			id := b.BucketID
			if id == "" {
				id = b.ID
			}
			if id == "" {
				id = b.BucketIDSnake
			}
			lim := Limit{Key: agKey(id), UsedPercent: round2(used)}
			if lbl := agWindow(b.Window, id); lbl != "" {
				lim.WindowLabel = sp(lbl)
			}
			if name := g.label(); name != "" {
				lim.Scope = sp(agScope(name))
			}
			reset := b.ResetTime
			if reset == nil {
				reset = b.ResetTimeSnake
			}
			if e := agReset(reset); e > 0 {
				lim.ResetsAt = fp(e)
			}
			out = append(out, lim)
			if len(out) >= 8 {
				// The relay keeps eight per provider; sending more is a
				// payload nobody will render.
				return out
			}
		}
	}
	return out
}

// The bucket id becomes this row's key, and the key is rendered in every
// browser watching this account. What the CLI prints is another program's
// output, so the id is accepted only in the shape a real one has — letters, digits and separators — and
// anything else becomes the generic word rather than travelling.
func agKey(bucketID string) string {
	k := strings.ToLower(strings.TrimSpace(bucketID))
	if k == "" || len(k) > 24 {
		return "quota"
	}
	for _, r := range k {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return "quota"
		}
	}
	return k
}

// The group name becomes the row's scope, and is free text from the same
// output. Repaired rather than refused — it is the one field
// here whose whole job is to be read by a human — but repaired against what
// text can DO on a page rather than what it says: control characters, bidi
// overrides that can make a label render as something it does not spell, and
// invisible padding. Same rule, and the same list, the relay applies to a
// machine's name.
func agScope(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20, r >= 0x7f && r <= 0x9f:
		case r >= 0x202a && r <= 0x202e:
		case r >= 0x2066 && r <= 0x2069:
		case r == 0xfeff:
		default:
			b.WriteRune(r)
		}
	}
	return trimTo(b.String(), 40)
}

// The window this bucket covers, in the same vocabulary the other providers
// use — "5h" and "7d" are what Codex and Claude already put in this column, and
// a fourth spelling would make the card read as four different things.
//
// A stated `window` is the answer, known or not; the id is read only when
// none is stated (CodexBar AntigravityStatusProbe, @62acfd8ead — "window":
// "unknown" on gemini-5h is no period, not five hours).
func agWindow(window, bucketID string) string {
	if w := strings.TrimSpace(window); w != "" {
		switch strings.ToLower(strings.ReplaceAll(strings.TrimSuffix(strings.ToLower(w), " limit"), "_", "-")) {
		case "weekly", "week":
			return "7d"
		case "session", "5h", "5-hour", "five hour", "five-hour":
			return "5h"
		case "daily", "day":
			return "1d"
		}
		return ""
	}
	u := strings.ToUpper(bucketID)
	switch {
	case strings.Contains(u, "WEEK"):
		return "7d"
	case strings.Contains(u, "FIVE_HOUR"), strings.Contains(u, "5_HOUR"),
		strings.Contains(u, "5H"), strings.Contains(u, "HOUR"):
		return "5h"
	case strings.Contains(u, "DAY"), strings.Contains(u, "DAILY"):
		return "1d"
	case strings.Contains(u, "MONTH"):
		return "30d"
	}
	return ""
}

// ISO-8601 in current builds, epoch seconds in older ones, and milliseconds
// from anything that got the unit wrong. All three land on unix seconds,
// because a reset time in the wrong unit renders as a countdown that is
// plausible and completely false.
func agReset(v any) float64 {
	switch x := v.(type) {
	case string:
		if e := isoToEpoch(x); e > 0 {
			return e
		}
	case float64:
		if x > 1e11 { // milliseconds
			return x / 1000
		}
		if x > 1e9 {
			return x
		}
	}
	return 0
}

func trimTo(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > n {
		return strings.TrimSpace(string(r[:n]))
	}
	return s
}
