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
	return approvalsHookOpts{seen: 2 * time.Second, wait: 3 * time.Second, tick: 5 * time.Millisecond}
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

func TestApprovalsHookSilentWhenNobodyLooks(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	t0 := time.Now()
	approvalsHook(dir, strings.NewReader(approvalsAsk), &out, approvalsOpts())
	if out.Len() != 0 || time.Since(t0) > time.Second {
		t.Fatalf("no page ever listed: want nothing at once, got %q after %v", out.String(), time.Since(t0))
	}
	approvalTouch(dir, time.Now().Add(-time.Minute))
	approvalsHook(dir, strings.NewReader(approvalsAsk), &out, approvalsOpts())
	if out.Len() != 0 {
		t.Fatalf("a page that left a minute ago is not looking: %q", out.String())
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("nothing but the mark is kept, got %d files", len(ents))
	}
}

func TestApprovalsHookAnswers(t *testing.T) {
	for _, c := range []struct{ what, behavior string }{{"allow", "allow"}, {"deny", "deny"}, {"pass", ""}} {
		dir := t.TempDir()
		approvalTouch(dir, time.Now())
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
	approvalTouch(dir, time.Now())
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

func TestApprovalsHookLetsGoWhenThePageLeaves(t *testing.T) {
	dir := t.TempDir()
	approvalTouch(dir, time.Now())
	var out bytes.Buffer
	o := approvalsOpts()
	o.seen, o.wait = 150*time.Millisecond, time.Minute
	t0 := time.Now()
	approvalsHook(dir, strings.NewReader(approvalsAsk), &out, o)
	if out.Len() != 0 || time.Since(t0) > 2*time.Second {
		t.Fatalf("want nothing soon after the mark goes stale, got %q after %v", out.String(), time.Since(t0))
	}
}

func TestApprovalsHookIgnoresWhatIsNotAQuestion(t *testing.T) {
	dir := t.TempDir()
	approvalTouch(dir, time.Now())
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
	put(approvalReq{ID: "cccccccccccccccc", At: now.Add(-time.Hour).UnixMilli(), Pid: os.Getpid(), Agent: "claude", Tool: "Bash", Text: "an hour old"})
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
