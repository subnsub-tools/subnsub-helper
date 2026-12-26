package main

// Approvals — `subnsub-helper approvals …` — let the Dashboard's Agents tab
// answer a coding agent's "may I run this?" from another computer.
//
// Only Claude Code is covered: it runs a PermissionRequest hook when it is
// about to ask, and takes the hook's answer as the person's. The hook is this
// binary (approvals hook). It is not written into anybody's ~/.claude: the
// helper keeps a settings file of its own (claude-settings.json, below) and
// the Dashboard starts the agent with `claude --settings <that file>`, so
// the only sessions that ask here are the ones started from the Dashboard.
//
// A question waits here whether or not a page is open (2026-12-14: a browser
// closed and opened again still finds it): Claude Code shows its own
// question in the terminal at the same time, and whichever is answered
// first counts. The hook lets go when the session's transcript shows the
// result of this very tool call — it was answered in the terminal — or
// after approvalsWait. A hook that cannot find its call in the transcript
// (it is not told where the transcript is, or cannot read it) cannot see
// that, and waits approvalsWaitBlind only. Nothing is ever allowed or
// refused by the helper itself.
//
// What is kept, in <config>/approvals (0700), for as long as a question is
// open: one <id>.req per question (the tool, what it was handed, the folder
// and the session — what is typed goes through the same redaction as the
// session reader's snippets) and, once answered, <id>.ans. Both are removed
// when the hook ends.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// The longest one question waits for a page; the terminal asks the whole
	// time. The settings file gives the hook a little longer.
	approvalsWait    = 24 * time.Hour
	approvalsTimeout = 86460 // seconds, the hook's own limit in the settings file
	// …and without a transcript to watch, where a question answered in the
	// terminal would stay listed until the wait ends.
	approvalsWaitBlind = 10 * time.Minute
	// Of a transcript: how much is read in one go, how much of its end is
	// read when the hook starts, the longest line kept, and how many looks
	// in a row may fail before the hook counts as unable to see.
	approvalsChunk = 1 << 20
	approvalsTail  = 8 << 20
	approvalsLine  = 16 << 20
	approvalsFails = 25
	// What a question shows of the tool's input, in runes.
	approvalsText = 1500
	// Questions open at once; one more is left to the terminal.
	approvalsMax = 32
	// The hook's stdin is one JSON object; a file's whole content can be in it.
	approvalsStdin = 4 << 20
)

type approvalReq struct {
	ID      string `json:"id"`
	At      int64  `json:"at"` // unix milliseconds
	Pid     int    `json:"pid,omitempty"`
	Agent   string `json:"agent"`
	Session string `json:"session,omitempty"`
	Cwd     string `json:"cwd,omitempty"`
	Tool    string `json:"tool"`
	Text    string `json:"text,omitempty"`
	Cut     bool   `json:"cut,omitempty"`
	// The rules "always" would add for the rest of the session, a line each
	// as Claude Code writes them (Bash(npm test:*)); empty where it is not
	// offered.
	Always string `json:"always,omitempty"`
}

// approvalRule is one permission rule as Claude Code's hooks carry it.
type approvalRule struct {
	ToolName    string `json:"toolName"`
	RuleContent string `json:"ruleContent,omitempty"`
}

// approvalAlways reads what Claude Code suggests for "don't ask again"
// (permission_suggestions): the allow rules to add, and the same as text, a
// line each. Nothing unless every one of them can be shown whole and as it
// is — at most four, each one line of plain characters with nothing redacted
// — because what is added is what was shown. A rule with no content is the
// whole tool, and only where the suggestion left the content out: one that
// gives it as empty or as anything but text is not taken for that.
// Suggestions of other kinds (a change of mode, more folders) are not taken.
func approvalAlways(sug []json.RawMessage) ([]approvalRule, string) {
	var rules []approvalRule
	var lines []string
	for _, raw := range sug {
		var u struct {
			Type     string                       `json:"type"`
			Behavior string                       `json:"behavior"`
			Rules    []map[string]json.RawMessage `json:"rules"`
		}
		if json.Unmarshal(raw, &u) != nil || u.Type != "addRules" || u.Behavior != "allow" {
			continue
		}
		for _, r := range u.Rules {
			name, body := "", ""
			if json.Unmarshal(r["toolName"], &name) != nil || !approvalRulePlain(name, 80) || strings.ContainsAny(name, "()") || len(rules) >= 4 {
				return nil, ""
			}
			if c, ok := r["ruleContent"]; ok {
				if json.Unmarshal(c, &body) != nil || !approvalRulePlain(body, 200) || sessRedact(body) != body {
					return nil, ""
				}
			}
			rules = append(rules, approvalRule{ToolName: name, RuleContent: body})
			if body == "" {
				lines = append(lines, name)
			} else {
				lines = append(lines, name+"("+body+")")
			}
		}
	}
	if len(rules) == 0 {
		return nil, ""
	}
	return rules, strings.Join(lines, "\n")
}

// approvalRulePlain: text a rule can be shown as and read back the same — not
// empty, at most max runes, no space at either end or two in a row, and
// nothing that is not drawn as itself (controls, line breaks, the marks that
// turn text around or take no room, spaces other than the plain one).
func approvalRulePlain(s string, max int) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > max || strings.TrimSpace(s) != s || strings.Contains(s, "  ") {
		return false
	}
	for _, r := range s {
		if r == ' ' {
			continue
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Zs, unicode.Co, unicode.Cs) {
			return false
		}
	}
	return true
}

type approvalList struct {
	Pending  []approvalReq `json:"pending"`
	Settings string        `json:"settings,omitempty"` // the file `claude --settings` takes
	Ms       int64         `json:"ms"`
}

func approvalsDir() string {
	c := configDir()
	if c == "" {
		return ""
	}
	return filepath.Join(c, "approvals")
}

func approvalIDOk(id string) bool {
	if len(id) != 16 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// approvalWatch follows a session's transcript for one tool call — the one
// the question is about, known by its tool and input: the hook is not told
// its id — and for that call's result.
type approvalWatch struct {
	path  string
	tool  string
	input map[string]any
	off   int64
	rest  []byte          // a line that has not ended yet
	skip  bool            // inside a line that is not read
	open  map[string]bool // the ids of calls like this one with no result yet
	found bool            // such a call has been seen
	fails int             // looks that could not read, in a row
}

// newApprovalWatch reads the transcript's end as it is now — the call is
// written about when the hook starts, before or after — and nil when there
// is no transcript to read.
func newApprovalWatch(p, tool string, input map[string]any) *approvalWatch {
	if !filepath.IsAbs(p) {
		return nil
	}
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	st, err := f.Stat()
	f.Close()
	if err != nil || !st.Mode().IsRegular() {
		return nil
	}
	w := &approvalWatch{path: p, tool: tool, input: input, open: map[string]bool{}}
	if st.Size() > approvalsTail {
		w.off, w.skip = st.Size()-approvalsTail, true
	}
	w.read()
	// calls like this one that already have their results are earlier ones
	if len(w.open) == 0 {
		w.found = false
	}
	return w
}

// read takes in what the transcript has gained. A transcript written anew
// is followed from its new end.
func (w *approvalWatch) read() {
	f, err := os.Open(w.path)
	if err != nil {
		w.fails++
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		w.fails++
		return
	}
	if st.Size() < w.off {
		w.off, w.rest, w.skip = st.Size(), nil, false
		return
	}
	buf := make([]byte, min(st.Size()-w.off, approvalsChunk))
	for w.off < st.Size() {
		n, err := f.ReadAt(buf[:min(st.Size()-w.off, int64(len(buf)))], w.off)
		if n == 0 {
			if err != nil {
				w.fails++
			}
			return
		}
		w.off += int64(n)
		for b := buf[:n]; len(b) > 0; {
			i := bytes.IndexByte(b, '\n')
			if i < 0 {
				if len(w.rest)+len(b) > approvalsLine {
					w.rest, w.skip = nil, true
				} else if !w.skip {
					w.rest = append(w.rest, b...)
				}
				break
			}
			if !w.skip {
				w.line(append(w.rest, b[:i]...))
			}
			w.rest, w.skip = w.rest[:0], false
			b = b[i+1:]
		}
	}
	w.fails = 0
}

// line is one record of the transcript: an assistant's tool calls, or the
// results handed back.
func (w *approvalWatch) line(l []byte) {
	if !bytes.Contains(l, []byte(`"tool_`)) {
		return
	}
	var rec struct {
		Message struct {
			Content json.RawMessage `json:"content"`
		} `json:"message"`
	}
	if json.Unmarshal(l, &rec) != nil {
		return
	}
	var blocks []struct {
		Type  string          `json:"type"`
		ID    string          `json:"id"`
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
		Of    string          `json:"tool_use_id"`
	}
	if json.Unmarshal(rec.Message.Content, &blocks) != nil {
		return
	}
	for _, b := range blocks {
		switch b.Type {
		case "tool_use":
			var in map[string]any
			if b.ID != "" && b.Name == w.tool && json.Unmarshal(b.Input, &in) == nil && reflect.DeepEqual(in, w.input) {
				w.open[b.ID], w.found = true, true
			}
		case "tool_result":
			delete(w.open, b.Of)
		}
	}
}

// done reports whether the call has its result. Two calls alike and open at
// once are not told apart: both results are waited for.
func (w *approvalWatch) done() bool {
	w.read()
	return w.found && len(w.open) == 0
}

// sees reports whether the call has been found in a transcript that can
// still be read.
func (w *approvalWatch) sees() bool { return w.found && w.fails <= approvalsFails }

// approvalClean is what a card can show: control characters become spaces,
// runs of spaces one, at most max runes. lines keeps the line breaks (a
// command reads differently with them gone), one at a time and with no
// spaces around them; without it the text is one line.
func approvalClean(s string, max int, lines bool) (string, bool) {
	out := make([]rune, 0, 256)
	cut := false
	for _, r := range s {
		nl := lines && (r == '\n' || r == 0x2028 || r == 0x2029)
		if !nl && (r == utf8.RuneError || r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 || r == 0x2028 || r == 0x2029) {
			r = ' '
		}
		last := rune('\n')
		if len(out) > 0 {
			last = out[len(out)-1]
		}
		if nl {
			if last == '\n' {
				continue
			}
			if last == ' ' {
				out = out[:len(out)-1]
			}
			r = '\n'
		} else if r == ' ' && (last == ' ' || last == '\n') {
			continue
		}
		if len(out) >= max {
			cut = true
			break
		}
		out = append(out, r)
	}
	return strings.TrimRight(string(out), " \n"), cut
}

// approvalText is what the question is about, from the tool's own input: the
// command for a shell, the file for the tools that take one, the address for
// a fetch, and the input as JSON for anything else.
func approvalText(tool string, input map[string]any) (string, bool) {
	str := func(k string) string { s, _ := input[k].(string); return s }
	s := ""
	switch tool {
	case "Bash":
		s = str("command")
	case "Write", "Edit", "MultiEdit", "Read", "NotebookEdit":
		if s = str("file_path"); s == "" {
			s = str("notebook_path")
		}
	case "WebFetch":
		s = str("url")
	case "WebSearch":
		s = str("query")
	}
	if s == "" && len(input) > 0 {
		if b, err := json.Marshal(input); err == nil {
			s = string(b)
		}
	}
	// Redaction works on text of any length; the cut comes after it, so a
	// secret is never half shown.
	if len(s) > 64<<10 {
		s = s[:64<<10]
		t, _ := approvalClean(sessRedact(s), approvalsText, true)
		return t, true
	}
	return approvalClean(sessRedact(s), approvalsText, true)
}

// approvalsHookOpts are the hook's clocks, the tests' to shorten.
type approvalsHookOpts struct {
	wait, blind, tick time.Duration
	stop              <-chan struct{}
}

// approvalsHook is one question from stdin to stdout. It prints the decision
// Claude Code reads, or nothing — in which case Claude Code asks in its own
// terminal. It never fails loudly: a hook that errors is a hook in the way.
func approvalsHook(dir string, in io.Reader, out io.Writer, o approvalsHookOpts) {
	if dir == "" {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(in, approvalsStdin+1))
	if err != nil || len(raw) > approvalsStdin {
		return
	}
	var q struct {
		Event   string            `json:"hook_event_name"`
		Script  string            `json:"transcript_path"`
		Session string            `json:"session_id"`
		Cwd     string            `json:"cwd"`
		Tool    string            `json:"tool_name"`
		Input   map[string]any    `json:"tool_input"`
		Suggest []json.RawMessage `json:"permission_suggestions"`
	}
	if json.Unmarshal(raw, &q) != nil || q.Event != "PermissionRequest" || q.Tool == "" {
		return
	}
	if ents, err := os.ReadDir(dir); err == nil {
		n := 0
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".req") {
				n++
			}
		}
		if n >= approvalsMax {
			return
		}
	}
	idb := make([]byte, 8)
	if _, err := rand.Read(idb); err != nil {
		return
	}
	req := approvalReq{ID: hex.EncodeToString(idb), At: time.Now().UnixMilli(), Pid: os.Getpid(), Agent: "claude"}
	req.Tool, _ = approvalClean(q.Tool, 80, false)
	req.Session, _ = approvalClean(q.Session, 120, false)
	if filepath.IsAbs(q.Cwd) {
		req.Cwd, _ = approvalClean(q.Cwd, 600, false)
	}
	req.Text, req.Cut = approvalText(q.Tool, q.Input)
	// what is not shown whole is not allowed from a page, once or always
	var always []approvalRule
	if !req.Cut {
		always, req.Always = approvalAlways(q.Suggest)
	}
	body, err := json.Marshal(req)
	if err != nil {
		return
	}
	// before the question can be answered anywhere, so no result is missed
	watch := newApprovalWatch(q.Script, q.Tool, q.Input)
	reqPath, ansPath := filepath.Join(dir, req.ID+".req"), filepath.Join(dir, req.ID+".ans")
	if writeFileAtomic(reqPath, body) != nil {
		return
	}
	// The question goes first (deferred calls run last to first): with the
	// answer gone and the question still there, a second answer would find
	// room and be taken as the first.
	defer os.Remove(ansPath)
	defer os.Remove(reqPath)
	start := time.Now()
	for {
		if b, err := os.ReadFile(ansPath); err == nil && strings.HasSuffix(string(b), "\n") {
			switch strings.TrimSpace(string(b)) {
			case "allow":
				io.WriteString(out, `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"}}}`+"\n")
			case "always":
				// allowed, and the rules shown are added for this session only: no settings file is written from a page.
				// Without rules of its own it was not offered: the terminal asks.
				if len(always) == 0 {
					return
				}
				d := map[string]any{"behavior": "allow", "updatedPermissions": []any{map[string]any{"type": "addRules", "rules": always, "behavior": "allow", "destination": "session"}}}
				if b, err := json.Marshal(map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "PermissionRequest", "decision": d}}); err == nil {
					out.Write(append(b, '\n'))
				}
			case "deny":
				io.WriteString(out, `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"Denied from the SUB&SUB Dashboard."}}}`+"\n")
			}
			return // "pass", or anything else: the terminal asks
		}
		wait := o.blind
		if watch != nil {
			if watch.done() {
				return
			}
			if watch.sees() {
				wait = o.wait
			}
		}
		if time.Since(start) > wait {
			return
		}
		select {
		case <-o.stop:
			return
		case <-time.After(o.tick):
		}
	}
}

// approvalsSettings writes the settings file `claude --settings` takes — the
// one hook, by this binary's own path — when it is missing or says something
// else, and returns its path ("" when it cannot be had).
func approvalsSettings(dir string) string {
	exe, err := os.Executable()
	if err != nil || exe == "" || strings.ContainsAny(exe, "'\n\r") {
		return ""
	}
	type hook struct {
		Type    string `json:"type"`
		Command string `json:"command"`
		Timeout int    `json:"timeout"`
	}
	type group struct {
		Matcher string `json:"matcher"`
		Hooks   []hook `json:"hooks"`
	}
	body, err := json.MarshalIndent(map[string]any{"hooks": map[string]any{"PermissionRequest": []group{{
		Matcher: "", Hooks: []hook{{Type: "command", Command: "'" + exe + "' approvals hook", Timeout: approvalsTimeout}},
	}}}}, "", "  ")
	if err != nil {
		return ""
	}
	p := filepath.Join(dir, "claude-settings.json")
	if old, err := os.ReadFile(p); err == nil && string(old) == string(body) {
		return p
	}
	if writeFileAtomic(p, body) != nil {
		return ""
	}
	os.Chmod(p, 0o600)
	return p
}

// approvalsPending reads the open questions, oldest first, and clears away
// what a hook that is gone left behind.
func approvalsPending(dir string, now time.Time) []approvalReq {
	out := []approvalReq{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range ents {
		name := e.Name()
		id := strings.TrimSuffix(name, ".req")
		if id == name || !approvalIDOk(id) {
			continue
		}
		p := filepath.Join(dir, name)
		var r approvalReq
		b, err := os.ReadFile(p)
		gone := err != nil || json.Unmarshal(b, &r) != nil || r.ID != id ||
			now.Sub(time.UnixMilli(r.At)) > approvalsWait+time.Minute || !approvalAlive(r.Pid)
		if gone {
			os.Remove(p)
			os.Remove(filepath.Join(dir, id+".ans"))
			continue
		}
		// answered and not yet taken: no longer a question
		if _, err := os.Stat(filepath.Join(dir, id+".ans")); err == nil {
			continue
		}
		r.Pid = 0
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].At != out[j].At {
			return out[i].At < out[j].At
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// approvalsAnswer records the answer to an open question: "" when it is
// recorded, "not-found" when the question is no longer open, "no-rule" for
// an "always" the question does not offer.
func approvalsAnswer(dir, id, what string) string {
	if !approvalIDOk(id) {
		return "not-found"
	}
	b, err := os.ReadFile(filepath.Join(dir, id+".req"))
	if err != nil {
		return "not-found"
	}
	if what == "always" {
		// only where the question offers it: its rules are in the hook that asked
		var r approvalReq
		if json.Unmarshal(b, &r) != nil || r.Always == "" {
			return "no-rule"
		}
	}
	// Created only where there is none, so of two pages answering at once
	// the first answer stands. (Not a hard link from a finished file: Android
	// allows none.) The answer ends with a line break, and the hook takes no
	// answer without one, so it never acts on half of one.
	ans := filepath.Join(dir, id+".ans")
	f, err := os.OpenFile(ans, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return "not-found" // answered already
		}
		return "failed"
	}
	// The hook that takes an answer removes its question, then the answer. One
	// that did both between the look at the question above and the making of
	// this file left room that is no room: a second answer would be taken down
	// as given, and its file left for nobody. So the question is looked for
	// again while the file is still empty, which the hook takes for no answer
	// yet: with the question gone, this is not one.
	if _, err := os.Stat(filepath.Join(dir, id+".req")); err != nil {
		f.Close()
		os.Remove(ans)
		if os.IsNotExist(err) {
			return "not-found"
		}
		return "failed"
	}
	_, werr := f.WriteString(what + "\n")
	if cerr := f.Close(); werr != nil || cerr != nil {
		os.Remove(ans)
		return "failed"
	}
	return ""
}

// approvalsListJSON is the list as the page reads it. The console that
// carries it stops at 16 KiB, and half a list is no list: past approvalsListMax
// the always rules are left out, the last question's first — such a question
// can still be allowed once, or always from its terminal.
const approvalsListMax = 12 << 10

func approvalsListJSON(l approvalList) []byte {
	l.Pending = append([]approvalReq(nil), l.Pending...) // the caller keeps its own
	b, _ := json.Marshal(l)
	for i := len(l.Pending) - 1; i >= 0 && len(b) > approvalsListMax; i-- {
		if l.Pending[i].Always != "" {
			l.Pending[i].Always = ""
			b, _ = json.Marshal(l)
		}
	}
	return b
}

func runApprovalsCLI(rest []string) int {
	usage := func() int {
		warnf("usage: subnsub-helper approvals list [--json]              (the questions open now)")
		warnf("       subnsub-helper approvals answer --id ID allow|always|deny|pass  (always: allow, and the rules it lists for the rest of the session; pass: leave it to the terminal)")
		warnf("       subnsub-helper approvals hook                       (Claude Code's PermissionRequest hook; reads stdin)")
		warnf("(answers a coding agent's permission questions for the sessions the Dashboard started)")
		return 2
	}
	if len(rest) == 0 {
		return usage()
	}
	dir := approvalsDir()
	if rest[0] == "hook" {
		// Whatever goes wrong, the hook is silent and succeeds: Claude Code
		// then asks in its terminal.
		if dir == "" {
			return 0
		}
		stop := make(chan struct{})
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		go func() { <-sig; close(stop) }()
		approvalsHook(dir, os.Stdin, os.Stdout, approvalsHookOpts{wait: approvalsWait, blind: approvalsWaitBlind, tick: 200 * time.Millisecond, stop: stop})
		return 0
	}
	if dir == "" || os.MkdirAll(dir, 0o700) != nil {
		warnf("approvals: no config directory")
		return 1
	}
	switch rest[0] {
	case "list":
		asJSON := false
		for _, a := range rest[1:] {
			if a != "--json" {
				return usage()
			}
			asJSON = true
		}
		t0 := time.Now()
		l := approvalList{Pending: approvalsPending(dir, t0), Settings: approvalsSettings(dir)}
		l.Ms = time.Since(t0).Milliseconds()
		if asJSON {
			fmt.Fprintln(os.Stdout, string(approvalsListJSON(l)))
			return 0
		}
		if len(l.Pending) == 0 {
			fmt.Fprintln(os.Stdout, "no questions open")
		}
		for _, r := range l.Pending {
			fmt.Fprintln(os.Stdout, r.ID+"  "+strconv.FormatInt((t0.UnixMilli()-r.At)/1000, 10)+"s  "+r.Tool+"  "+r.Text)
			for _, a := range strings.Split(r.Always, "\n") {
				if a != "" {
					fmt.Fprintln(os.Stdout, "    always: "+a)
				}
			}
		}
		return 0
	case "answer":
		id, what, asJSON := "", "", false
		for i := 1; i < len(rest); i++ {
			switch a := rest[i]; {
			case a == "--json":
				asJSON = true
			case a == "--id" && i+1 < len(rest):
				i++
				id = rest[i]
			case (a == "allow" || a == "always" || a == "deny" || a == "pass") && what == "":
				what = a
			default:
				return usage()
			}
		}
		if id == "" || what == "" {
			return usage()
		}
		e := approvalsAnswer(dir, id, what)
		if asJSON {
			b, _ := json.Marshal(map[string]any{"ok": e == "", "error": e})
			fmt.Fprintln(os.Stdout, string(b))
			return 0
		}
		if e != "" {
			warnf("approvals: %s", e)
			return 1
		}
		return 0
	}
	return usage()
}
