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
// A question waits here only while a page is looking: every `approvals list`
// marks the time, and a hook that finds the mark older than approvalsSeen
// answers nothing at all, at once or as soon as the mark goes stale — and
// Claude Code asks in its own terminal as it always did. Nothing is ever
// allowed or refused by the helper itself.
//
// What is kept, in <config>/approvals (0700), for as long as a question is
// open: one <id>.req per question (the tool, what it was handed, the folder
// and the session — what is typed goes through the same redaction as the
// session reader's snippets) and, once answered, <id>.ans. Both are removed
// when the hook ends.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	// How long after a page last listed the questions it still counts as
	// looking. The page lists every few seconds while its tab shows.
	approvalsSeen = 20 * time.Second
	// The longest one question waits for the page; after it Claude Code asks
	// in its terminal. The settings file gives the hook a little longer.
	approvalsWait    = 10 * time.Minute
	approvalsTimeout = 660 // seconds, the hook's own limit in the settings file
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

// approvalSeenAt is when a page last listed the questions; zero for never.
func approvalSeenAt(dir string) time.Time {
	st, err := os.Stat(filepath.Join(dir, "seen"))
	if err != nil {
		return time.Time{}
	}
	return st.ModTime()
}

func approvalTouch(dir string, t time.Time) {
	p := filepath.Join(dir, "seen")
	if err := os.Chtimes(p, t, t); err != nil {
		if f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			f.Close()
			os.Chtimes(p, t, t)
		}
	}
}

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
	seen, wait, tick time.Duration
	stop             <-chan struct{}
}

// approvalsHook is one question from stdin to stdout. It prints the decision
// Claude Code reads, or nothing — in which case Claude Code asks in its own
// terminal. It never fails loudly: a hook that errors is a hook in the way.
func approvalsHook(dir string, in io.Reader, out io.Writer, o approvalsHookOpts) {
	if dir == "" {
		return
	}
	if time.Since(approvalSeenAt(dir)) > o.seen {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(in, approvalsStdin+1))
	if err != nil || len(raw) > approvalsStdin {
		return
	}
	var q struct {
		Event   string         `json:"hook_event_name"`
		Session string         `json:"session_id"`
		Cwd     string         `json:"cwd"`
		Tool    string         `json:"tool_name"`
		Input   map[string]any `json:"tool_input"`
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
	body, err := json.Marshal(req)
	if err != nil {
		return
	}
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
			case "deny":
				io.WriteString(out, `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"Denied from the SUB&SUB Dashboard."}}}`+"\n")
			}
			return // "pass", or anything else: the terminal asks
		}
		if time.Since(start) > o.wait || time.Since(approvalSeenAt(dir)) > o.seen {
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
// recorded, "not-found" when the question is no longer open.
func approvalsAnswer(dir, id, what string) string {
	if !approvalIDOk(id) {
		return "not-found"
	}
	if _, err := os.Stat(filepath.Join(dir, id+".req")); err != nil {
		return "not-found"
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
	_, werr := f.WriteString(what + "\n")
	if cerr := f.Close(); werr != nil || cerr != nil {
		os.Remove(ans)
		return "failed"
	}
	return ""
}

func runApprovalsCLI(rest []string) int {
	usage := func() int {
		warnf("usage: subnsub-helper approvals list [--json]              (the questions open now; marks a page as looking)")
		warnf("       subnsub-helper approvals answer --id ID allow|deny|pass  (pass: leave it to the terminal)")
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
		approvalsHook(dir, os.Stdin, os.Stdout, approvalsHookOpts{seen: approvalsSeen, wait: approvalsWait, tick: 200 * time.Millisecond, stop: stop})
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
		approvalTouch(dir, t0)
		l := approvalList{Pending: approvalsPending(dir, t0), Settings: approvalsSettings(dir)}
		l.Ms = time.Since(t0).Milliseconds()
		if asJSON {
			b, _ := json.Marshal(l)
			fmt.Fprintln(os.Stdout, string(b))
			return 0
		}
		if len(l.Pending) == 0 {
			fmt.Fprintln(os.Stdout, "no questions open")
		}
		for _, r := range l.Pending {
			fmt.Fprintln(os.Stdout, r.ID+"  "+strconv.FormatInt((t0.UnixMilli()-r.At)/1000, 10)+"s  "+r.Tool+"  "+r.Text)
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
			case (a == "allow" || a == "deny" || a == "pass") && what == "":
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
