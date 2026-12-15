package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const approvalsAskFmt = `{"hook_event_name":"PermissionRequest","session_id":"3f2a9c1e-aaaa-bbbb-cccc-000000000001","cwd":%s,"tool_name":"Bash","tool_input":{"command":"npm test -- upload\n  --watch=false","description":"run the tests"}}`

// approvalsAsk is the question with the folder it is asked from: one that is
// a full path on the system the test runs on.
var approvalsCwd = func() string { d, _ := os.Getwd(); return d }()
var approvalsAsk = func() string {
	c, _ := json.Marshal(approvalsCwd)
	return strings.Replace(approvalsAskFmt, "%s", string(c), 1)
}()

func approvalsOpts() approvalsHookOpts {
	return approvalsHookOpts{wait: 3 * time.Second, blind: 3 * time.Second, tick: 5 * time.Millisecond}
}

// waitReq is the one question open in dir, once the hook has written it.
func waitReq(t *testing.T, dir string) approvalReq {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if l := approvalsPending(dir, time.Now()); len(l) == 1 {
			return l[0]
		}
	}
	ents, _ := os.ReadDir(dir)
	names := []string{}
	for _, e := range ents {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		names = append(names, e.Name()+"="+string(b))
	}
	t.Fatalf("the hook wrote no question; the folder holds %q", names)
	return approvalReq{}
}

func TestApprovalsHookAnswers(t *testing.T) {
	for _, c := range []struct{ what, behavior string }{{"allow", "allow"}, {"deny", "deny"}, {"pass", ""}} {
		dir := t.TempDir()
		var out bytes.Buffer
		done := make(chan struct{})
		go func() { approvalsHook(dir, strings.NewReader(approvalsAsk), &out, approvalsOpts()); close(done) }()
		r := waitReq(t, dir)
		if r.Tool != "Bash" || r.Text != "npm test -- upload\n--watch=false" || r.Cwd != approvalsCwd || r.Agent != "claude" || r.Pid != 0 ||
			r.Session != "3f2a9c1e-aaaa-bbbb-cccc-000000000001" {
			t.Fatalf("question: %+v", r)
		}
		if e := approvalsAnswer(dir, "0000000000000000", c.what); e != "not-found" {
			t.Fatalf("an id nobody asked under: %q", e)
		}
		if e := approvalsAnswer(dir, r.ID, c.what); e != "" {
			t.Fatalf("answer %s: %q", c.what, e)
		}
		if e := approvalsAnswer(dir, r.ID, "allow"); e != "not-found" {
			t.Fatalf("a second answer must not replace the first: %q", e)
		}
		<-done
		if c.behavior == "" {
			if out.Len() != 0 {
				t.Fatalf("pass prints nothing, got %q", out.String())
			}
		} else {
			var got struct {
				H struct {
					Event    string `json:"hookEventName"`
					Decision struct {
						Behavior string `json:"behavior"`
					} `json:"decision"`
				} `json:"hookSpecificOutput"`
			}
			if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.H.Event != "PermissionRequest" || got.H.Decision.Behavior != c.behavior {
				t.Fatalf("%s: %q (%v)", c.what, out.String(), err)
			}
		}
		if l, _ := filepath.Glob(filepath.Join(dir, "*.req")); len(l) != 0 {
			t.Fatalf("%s: the question is left behind", c.what)
		}
		if l, _ := filepath.Glob(filepath.Join(dir, "*.ans")); len(l) != 0 {
			t.Fatalf("%s: the answer is left behind", c.what)
		}
	}
}

func TestApprovalsHookTakesNoHalfAnswer(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	done := make(chan struct{})
	go func() { approvalsHook(dir, strings.NewReader(approvalsAsk), &out, approvalsOpts()); close(done) }()
	r := waitReq(t, dir)
	ans := filepath.Join(dir, r.ID+".ans")
	if err := os.WriteFile(ans, []byte("allow"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		t.Fatalf("an answer still being written was acted on: %q", out.String())
	case <-time.After(100 * time.Millisecond):
	}
	if err := os.WriteFile(ans, []byte("allow\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	<-done
	if !strings.Contains(out.String(), `"behavior":"allow"`) {
		t.Fatalf("the finished answer: %q", out.String())
	}
}

// A question answered in the terminal shows in the session's transcript as
// the result of that tool call: the hook lets go then, and not for another
// call's result nor for one like it from before.
func TestApprovalsHookLetsGoWhenTheTerminalAnswers(t *testing.T) {
	dir, script := t.TempDir(), filepath.Join(t.TempDir(), "s.jsonl")
	add := func(line string) {
		f, err := os.OpenFile(script, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(line)
		f.Close()
	}
	var q struct {
		Input json.RawMessage `json:"tool_input"`
	}
	if err := json.Unmarshal([]byte(approvalsAsk), &q); err != nil {
		t.Fatal(err)
	}
	use := func(id, name string, in []byte) string {
		return `{"type":"assistant","message":{"content":[{"type":"text","text":"x"},{"type":"tool_use","id":"` + id + `","name":"` + name + `","input":` + string(in) + `}]}}` + "\n"
	}
	res := func(id string) string {
		return `{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"` + id + `","content":[{"type":"text","text":"ok"}]}]}}` + "\n"
	}
	// the same command, asked and answered before this question
	add(use("t0", "Bash", q.Input) + res("t0"))
	sp, _ := json.Marshal(script)
	ask := strings.Replace(approvalsAsk, `"tool_name"`, `"transcript_path":`+string(sp)+`,"tool_name"`, 1)
	o := approvalsOpts()
	o.wait, o.blind = time.Minute, time.Minute
	var out bytes.Buffer
	done := make(chan struct{})
	go func() { approvalsHook(dir, strings.NewReader(ask), &out, o); close(done) }()
	waitReq(t, dir)
	still := func(why string) {
		t.Helper()
		select {
		case <-done:
			t.Fatalf("the hook let go %s", why)
		case <-time.After(150 * time.Millisecond):
		}
	}
	still("for a result from before the question")
	// the call is written after the hook starts, beside another call
	add(use("t1", "Bash", q.Input) + use("t2", "Bash", []byte(`{"command":"ls"}`)) + use("t3", "Read", q.Input))
	add(res("t2") + res("t3"))
	still("for another call's result")
	// its own result, written in two halves
	r := res("t1")
	add(r[:40])
	still("for half a line")
	add(r[40:])
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the hook kept waiting after the terminal answered")
	}
	if out.Len() != 0 {
		t.Fatalf("an answer given in the terminal is not the hook's to repeat: %q", out.String())
	}
	if l := approvalsPending(dir, time.Now()); len(l) != 0 {
		t.Fatalf("the question is still listed: %v", l)
	}
}

// A hook that never finds its call in the transcript cannot tell, and waits
// the short time only.
func TestApprovalsHookWaitsLessWithoutItsCall(t *testing.T) {
	dir, script := t.TempDir(), filepath.Join(t.TempDir(), "s.jsonl")
	if err := os.WriteFile(script, []byte(`{"type":"user","message":{"content":"hello"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sp, _ := json.Marshal(script)
	ask := strings.Replace(approvalsAsk, `"tool_name"`, `"transcript_path":`+string(sp)+`,"tool_name"`, 1)
	var out bytes.Buffer
	o := approvalsOpts()
	o.wait, o.blind = time.Minute, 150*time.Millisecond
	t0 := time.Now()
	approvalsHook(dir, strings.NewReader(ask), &out, o)
	if out.Len() != 0 || time.Since(t0) > 2*time.Second || time.Since(t0) < 150*time.Millisecond {
		t.Fatalf("want nothing after the short wait, got %q after %v", out.String(), time.Since(t0))
	}
}

// Without a transcript to watch the hook cannot tell, and waits the short
// time only.
func TestApprovalsHookWaitsLessBlind(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	o := approvalsOpts()
	o.wait, o.blind = time.Minute, 150*time.Millisecond
	t0 := time.Now()
	approvalsHook(dir, strings.NewReader(approvalsAsk), &out, o)
	if out.Len() != 0 || time.Since(t0) > 2*time.Second || time.Since(t0) < 150*time.Millisecond {
		t.Fatalf("want nothing after the short wait, got %q after %v", out.String(), time.Since(t0))
	}
}

func TestApprovalsHookIgnoresWhatIsNotAQuestion(t *testing.T) {
	dir := t.TempDir()
	for _, in := range []string{"", "not json", `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`, `{"hook_event_name":"PermissionRequest"}`} {
		var out bytes.Buffer
		t0 := time.Now()
		approvalsHook(dir, strings.NewReader(in), &out, approvalsOpts())
		if out.Len() != 0 || time.Since(t0) > time.Second {
			t.Fatalf("%q: want nothing at once, got %q", in, out.String())
		}
	}
}

func TestApprovalsPendingClearsTheDead(t *testing.T) {
	dir := t.TempDir()
	put := func(r approvalReq) {
		b, _ := json.Marshal(r)
		if err := os.WriteFile(filepath.Join(dir, r.ID+".req"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	put(approvalReq{ID: "aaaaaaaaaaaaaaaa", At: now.UnixMilli(), Pid: os.Getpid(), Agent: "claude", Tool: "Bash", Text: "second"})
	put(approvalReq{ID: "bbbbbbbbbbbbbbbb", At: now.Add(-time.Second).UnixMilli(), Pid: os.Getpid(), Agent: "claude", Tool: "Bash", Text: "first"})
	put(approvalReq{ID: "cccccccccccccccc", At: now.Add(-approvalsWait - time.Hour).UnixMilli(), Pid: os.Getpid(), Agent: "claude", Tool: "Bash", Text: "past the wait"})
	put(approvalReq{ID: "dddddddddddddddd", At: now.UnixMilli(), Pid: 0, Agent: "claude", Tool: "Bash", Text: "nobody's"})
	os.WriteFile(filepath.Join(dir, "eeeeeeeeeeeeeeee.req"), []byte("{"), 0o600)
	l := approvalsPending(dir, now)
	if len(l) != 2 || l[0].Text != "first" || l[1].Text != "second" || l[0].Pid != 0 {
		t.Fatalf("pending: %+v", l)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.req")); len(left) != 2 {
		t.Fatalf("the dead are cleared away, %d left", len(left))
	}
	if e := approvalsAnswer(dir, "aaaaaaaaaaaaaaaa", "deny"); e != "" {
		t.Fatal(e)
	}
	if l := approvalsPending(dir, now); len(l) != 1 || l[0].ID != "bbbbbbbbbbbbbbbb" {
		t.Fatalf("an answered question is no longer listed: %+v", l)
	}
}

func TestApprovalText(t *testing.T) {
	if s, cut := approvalText("Write", map[string]any{"file_path": "/home/u/a.txt", "content": strings.Repeat("x", 100000)}); s != "/home/u/a.txt" || cut {
		t.Fatalf("a write is its file, not its content: %q %v", s, cut)
	}
	if s, cut := approvalText("Bash", map[string]any{"command": strings.Repeat("é", 4000)}); len([]rune(s)) != approvalsText || !cut {
		t.Fatalf("a long command is cut at %d runes: %d %v", approvalsText, len([]rune(s)), cut)
	}
	if s, _ := approvalText("mcp__x__do", map[string]any{"a": 1}); s != `{"a":1}` {
		t.Fatalf("an unknown tool shows its input: %q", s)
	}
	if s, _ := approvalText("Bash", map[string]any{"command": "a\x1b[31m\tb\u2028c \n\n  d\r\n"}); s != "a [31m b\nc\nd" {
		t.Fatalf("control characters must not reach a card, and line breaks stay, one at a time: %q", s)
	}
}

func TestApprovalsSettings(t *testing.T) {
	dir := t.TempDir()
	p := approvalsSettings(dir)
	if p == "" {
		t.Skip("this binary's path cannot go in a settings file")
	}
	var s struct {
		Hooks map[string][]struct {
			Matcher string
			Hooks   []struct {
				Type, Command string
				Timeout       int
			}
		}
	}
	b, _ := os.ReadFile(p)
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	g := s.Hooks["PermissionRequest"]
	if len(s.Hooks) != 1 || len(g) != 1 || len(g[0].Hooks) != 1 || g[0].Hooks[0].Type != "command" ||
		!strings.HasSuffix(g[0].Hooks[0].Command, "' approvals hook") || g[0].Hooks[0].Timeout != approvalsTimeout {
		t.Fatalf("settings: %s", b)
	}
	st1, _ := os.Stat(p)
	if approvalsSettings(dir) != p {
		t.Fatal("a second call names the same file")
	}
	if st2, _ := os.Stat(p); !st2.ModTime().Equal(st1.ModTime()) {
		t.Fatal("a file that already says it is not written again")
	}
}

const approvalsAskAlways = `{"session_id":"3f2a9c1e-aaaa-bbbb-cccc-000000000001","cwd":"/tmp","permission_mode":"default","hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"npm test"},` +
	`"permission_suggestions":[{"type":"setMode","mode":"acceptEdits","destination":"session"},{"type":"addRules","rules":[{"toolName":"Bash","ruleContent":"npm test:*"}],"behavior":"allow","destination":"localSettings"}]}`

func TestApprovalsHookAlways(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	done := make(chan struct{})
	go func() { approvalsHook(dir, strings.NewReader(approvalsAskAlways), &out, approvalsOpts()); close(done) }()
	r := waitReq(t, dir)
	if r.Always != "Bash(npm test:*)" {
		t.Fatalf("always: %q", r.Always)
	}
	if e := approvalsAnswer(dir, r.ID, "always"); e != "" {
		t.Fatalf("answer: %q", e)
	}
	<-done
	var got struct {
		H struct {
			Decision struct {
				Behavior string `json:"behavior"`
				Updated  []struct {
					Type        string         `json:"type"`
					Rules       []approvalRule `json:"rules"`
					Behavior    string         `json:"behavior"`
					Destination string         `json:"destination"`
				} `json:"updatedPermissions"`
			} `json:"decision"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.H.Decision.Behavior != "allow" || len(got.H.Decision.Updated) != 1 {
		t.Fatalf("%q (%v)", out.String(), err)
	}
	u := got.H.Decision.Updated[0]
	// for the session whatever was suggested: a page writes no settings file
	if u.Type != "addRules" || u.Behavior != "allow" || u.Destination != "session" || len(u.Rules) != 1 || u.Rules[0] != (approvalRule{"Bash", "npm test:*"}) {
		t.Fatalf("update: %+v", u)
	}
}

func TestApprovalsAlwaysOnlyWhereOffered(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	done := make(chan struct{})
	go func() { approvalsHook(dir, strings.NewReader(approvalsAsk), &out, approvalsOpts()); close(done) }()
	r := waitReq(t, dir)
	if r.Always != "" {
		t.Fatalf("nothing was suggested: %q", r.Always)
	}
	if e := approvalsAnswer(dir, r.ID, "always"); e != "no-rule" {
		t.Fatalf("always where it is not offered: %q", e)
	}
	// the question is still open for another answer
	if e := approvalsAnswer(dir, r.ID, "deny"); e != "" {
		t.Fatalf("deny after it: %q", e)
	}
	<-done
}

func TestApprovalAlways(t *testing.T) {
	raw := func(s ...string) []json.RawMessage {
		var l []json.RawMessage
		for _, x := range s {
			l = append(l, json.RawMessage(x))
		}
		return l
	}
	for _, c := range []struct {
		name string
		in   []json.RawMessage
		want string
	}{
		{"a rule with content and one without", raw(`{"type":"addRules","behavior":"allow","rules":[{"toolName":"Bash","ruleContent":"git status:*"},{"toolName":"WebSearch"}]}`), "Bash(git status:*)\nWebSearch"},
		{"a deny rule is not taken", raw(`{"type":"addRules","behavior":"deny","rules":[{"toolName":"Bash"}]}`), ""},
		{"a change of mode is not taken", raw(`{"type":"setMode","mode":"bypassPermissions","destination":"session"}`), ""},
		{"a rule on two lines: none", raw(`{"type":"addRules","behavior":"allow","rules":[{"toolName":"Bash","ruleContent":"a\nb"}]}`), ""},
		{"a rule too long to show: none", raw(`{"type":"addRules","behavior":"allow","rules":[{"toolName":"Bash","ruleContent":"` + strings.Repeat("x", 201) + `"}]}`), ""},
		{"a tool's name with a bracket: none", raw(`{"type":"addRules","behavior":"allow","rules":[{"toolName":"Bash(x)","ruleContent":"y"}]}`), ""},
		{"five rules: none", raw(`{"type":"addRules","behavior":"allow","rules":[{"toolName":"A"},{"toolName":"B"},{"toolName":"C"},{"toolName":"D"},{"toolName":"E"}]}`), ""},
		{"content given as empty is not the whole tool: none", raw(`{"type":"addRules","behavior":"allow","rules":[{"toolName":"Bash","ruleContent":""}]}`), ""},
		{"content given as null: none", raw(`{"type":"addRules","behavior":"allow","rules":[{"toolName":"Bash","ruleContent":null}]}`), ""},
		{"a mark that turns the text around: none", raw(`{"type":"addRules","behavior":"allow","rules":[{"toolName":"Bash","ruleContent":"ls \u202e:*"}]}`), ""},
		{"a character that takes no room: none", raw(`{"type":"addRules","behavior":"allow","rules":[{"toolName":"Bash","ruleContent":"ls\u200b:*"}]}`), ""},
		{"a space at the end: none", raw(`{"type":"addRules","behavior":"allow","rules":[{"toolName":"Bash","ruleContent":"ls "}]}`), ""},
		{"not JSON", raw(`7`), ""},
	} {
		rules, text := approvalAlways(c.in)
		if text != c.want || (text == "") != (len(rules) == 0) {
			t.Fatalf("%s: %q, %d rules", c.name, text, len(rules))
		}
	}
}

func TestApprovalsListJSONKeepsWithinTheConsole(t *testing.T) {
	var l approvalList
	for i := 0; i < 20; i++ {
		l.Pending = append(l.Pending, approvalReq{ID: "000000000000000" + string(rune('a'+i)), Agent: "claude", Tool: "Bash", Text: strings.Repeat("x", 300), Always: strings.Repeat("y", 800)})
	}
	b := approvalsListJSON(l)
	var got approvalList
	if err := json.Unmarshal(b, &got); err != nil || len(b) > approvalsListMax || len(got.Pending) != 20 {
		t.Fatalf("%d bytes, %d questions (%v)", len(b), len(got.Pending), err)
	}
	if got.Pending[0].Always == "" || got.Pending[19].Always != "" {
		t.Fatalf("the first keeps its rules, the last gives them up")
	}
	if l.Pending[19].Always == "" {
		t.Fatalf("the caller's list is not changed")
	}
}

func TestApprovalsHookAlwaysWithoutRulesLeavesItToTheTerminal(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	done := make(chan struct{})
	go func() { approvalsHook(dir, strings.NewReader(approvalsAsk), &out, approvalsOpts()); close(done) }()
	r := waitReq(t, dir)
	// past the verb, which refuses it: the hook holds the rules and has none
	if err := os.WriteFile(filepath.Join(dir, r.ID+".ans"), []byte("always\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	<-done
	if out.Len() != 0 {
		t.Fatalf("no decision is printed, got %q", out.String())
	}
}
