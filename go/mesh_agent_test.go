//go:build linux || darwin || freebsd

package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// agentPipe is a session with the server in this process: what a caller
// writes and reads, and what ends it.
func agentPipe() (io.WriteCloser, io.Reader, func()) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() {
		agentServe(inR, outW)
		outW.Close()
	}()
	return inW, outR, func() { inW.Close(); outR.Close() }
}

type agentCaller struct {
	t  *testing.T
	w  io.Writer
	sc *bufio.Scanner
	id int64
}

func newAgentCaller(t *testing.T) *agentCaller {
	t.Helper()
	w, r, end := agentPipe()
	t.Cleanup(end)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), agentAnsMax)
	return &agentCaller{t: t, w: w, sc: sc}
}

func (c *agentCaller) ask(a agentAsk) agentAnswer {
	c.t.Helper()
	c.id++
	a.ID = c.id
	b, _ := json.Marshal(a)
	if _, err := c.w.Write(append(b, '\n')); err != nil {
		c.t.Fatal(err)
	}
	if !c.sc.Scan() {
		c.t.Fatalf("no answer to %s: %v", b, c.sc.Err())
	}
	var ans agentAnswer
	if err := json.Unmarshal(c.sc.Bytes(), &ans); err != nil || ans.ID != a.ID {
		c.t.Fatalf("answer to %s: %s %v", b, c.sc.Bytes(), err)
	}
	return ans
}

// agentTree is a home with a project in it, and the project's folder as the
// system resolves it.
func agentTree(t *testing.T) (home, proj string) {
	t.Helper()
	home = scratchHome(t)
	real, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	proj = filepath.Join(real, "proj")
	for name, body := range map[string]string{
		"AGENTS.md":                   "rules\n",
		"a.go":                        "package a\n\n// TODO first\nfunc A() {}\n",
		"src/b.ts":                    "export const b = 1 // todo second\n",
		"src/deep/c.tsx":              "no newline at the end",
		"src/deep/d.txt":              "one\r\ntwo\r\n",
		".git/config":                 "TODO in git\n",
		"node_modules/m/index.js":     "TODO in a module\n",
		"bin.dat":                     "TODO\x00binary\n",
		"Lib.photoslibrary/inside.go": "TODO private\n",
	} {
		p := filepath.Join(proj, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(proj, "Lib.photoslibrary"), filepath.Join(proj, "way-in")); err != nil {
		t.Fatal(err)
	}
	return real, proj
}

func TestAgentHelloAndRead(t *testing.T) {
	home, proj := agentTree(t)
	c := newAgentCaller(t)
	h := c.ask(agentAsk{Op: "hello"})
	if !h.OK || h.V != agentProtoVersion || h.Root != home || h.Home != home || len(h.Rules) != 0 {
		t.Fatalf("hello with no root: %+v", h)
	}
	if h = c.ask(agentAsk{Op: "hello", Root: "proj/a.go"}); h.Error != "not-dir" {
		t.Fatalf("a file as the root: %+v", h)
	}
	h = c.ask(agentAsk{Op: "hello", Root: "~/proj"})
	if !h.OK || h.Root != proj || strings.Join(h.Rules, ",") != "AGENTS.md" {
		t.Fatalf("hello: %+v", h)
	}
	r := c.ask(agentAsk{Op: "read", Path: "a.go"})
	if !r.OK || r.Path != "a.go" || r.Total != 4 || r.From != 1 || r.Next != 0 || r.Text != "package a\n\n// TODO first\nfunc A() {}\n" || len(r.Sha) != 64 {
		t.Fatalf("read: %+v", r)
	}
	// A part of it: the digest is the whole file's, and the next line is said.
	part := c.ask(agentAsk{Op: "read", Path: filepath.Join(proj, "a.go"), From: 2, Lines: 2})
	if !part.OK || part.Text != "\n// TODO first\n" || part.Next != 4 || part.Sha != r.Sha || part.Total != 4 {
		t.Fatalf("a part: %+v", part)
	}
	if past := c.ask(agentAsk{Op: "read", Path: "a.go", From: 9}); !past.OK || past.Text != "" || past.Next != 0 {
		t.Fatalf("past the end: %+v", past)
	}
	// The bytes are the file's own: a line's \r, and no newline made up.
	if d := c.ask(agentAsk{Op: "read", Path: "src/deep/d.txt"}); d.Text != "one\r\ntwo\r\n" || d.Total != 2 {
		t.Fatalf("crlf: %+v", d)
	}
	if e := c.ask(agentAsk{Op: "read", Path: "src/deep/c.tsx"}); e.Text != "no newline at the end" || e.Total != 1 {
		t.Fatalf("no last newline: %+v", e)
	}
	for path, want := range map[string]string{
		"nothing.go":                  "not-found",
		"src":                         "not-file",
		"bin.dat":                     "binary",
		"Lib.photoslibrary/inside.go": "private",
		"way-in/inside.go":            "private",
		"a\x00b":                      "bad-path",
	} {
		if a := c.ask(agentAsk{Op: "read", Path: path}); a.OK || a.Error != want || a.Text != "" {
			t.Fatalf("read %q: %+v, want %s", path, a, want)
		}
	}
	if a := c.ask(agentAsk{Op: "write", Path: "a.go"}); a.Error != "bad-op" {
		t.Fatalf("an op that is not here: %+v", a)
	}
	// A long file comes a piece at a time, each within what an answer holds.
	long := strings.Repeat(strings.Repeat("x", 99)+"\n", 5000)
	if err := os.WriteFile(filepath.Join(proj, "long.txt"), []byte(long), 0o600); err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	for from := 1; from > 0; {
		a := c.ask(agentAsk{Op: "read", Path: "long.txt", From: from, Lines: agentReadLinesMax})
		if !a.OK || len(a.Text) > agentReadBytes || a.Total != 5000 {
			t.Fatalf("a piece: %d bytes, %+v", len(a.Text), a.Error)
		}
		got.WriteString(a.Text)
		from = a.Next
	}
	if got.String() != long {
		t.Fatal("the pieces do not make the file")
	}
	// One line longer than an answer: cut, and said to be.
	if err := os.WriteFile(filepath.Join(proj, "wide.txt"), []byte(strings.Repeat("y", agentReadBytes+10)+"\nend\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if a := c.ask(agentAsk{Op: "read", Path: "wide.txt"}); !a.Cut || len(a.Text) != agentReadBytes || a.Next != 2 {
		t.Fatalf("a wide line: cut=%v %d next=%d", a.Cut, len(a.Text), a.Next)
	}
}

func TestAgentLsGlobGrep(t *testing.T) {
	_, proj := agentTree(t)
	c := newAgentCaller(t)
	if h := c.ask(agentAsk{Op: "hello", Root: proj}); !h.OK {
		t.Fatal(h)
	}
	ls := c.ask(agentAsk{Op: "ls"})
	var names []string
	for _, e := range ls.Entries {
		n := e.Name
		if e.Dir {
			n += "/"
		}
		if e.Link {
			n += "@"
		}
		names = append(names, n)
	}
	// The library is named, as a name in a listing; it is not gone into.
	if got := strings.Join(names, " "); !ls.OK || got != ".git/ AGENTS.md Lib.photoslibrary/ a.go bin.dat node_modules/ src/ way-in@" {
		t.Fatalf("ls: %q %+v", got, ls)
	}
	if a := c.ask(agentAsk{Op: "ls", Path: "Lib.photoslibrary"}); a.Error != "private" {
		t.Fatalf("ls of a library: %+v", a)
	}
	if a := c.ask(agentAsk{Op: "ls", Path: "a.go"}); a.Error != "not-dir" {
		t.Fatalf("ls of a file: %+v", a)
	}

	glob := func(a agentAsk) string {
		t.Helper()
		a.Op = "glob"
		ans := c.ask(a)
		if !ans.OK {
			t.Fatalf("glob %+v: %+v", a, ans)
		}
		return strings.Join(ans.Paths, " ")
	}
	for _, tc := range []struct {
		ask  agentAsk
		want string
	}{
		{agentAsk{Pattern: "*.go"}, "a.go"},
		{agentAsk{Pattern: "**/*.{ts,tsx}"}, "src/b.ts src/deep/c.tsx"},
		{agentAsk{Pattern: "src/**"}, "src/b.ts src/deep src/deep/c.tsx src/deep/d.txt"},
		{agentAsk{Pattern: "*.ts*", Path: "src/deep"}, "src/deep/c.tsx"},
		{agentAsk{Pattern: "**/*.js"}, ""},
		{agentAsk{Pattern: "**/*.js", All: true}, "node_modules/m/index.js"},
		{agentAsk{Pattern: "**/config"}, ""},
		{agentAsk{Pattern: "**/inside.go"}, ""},
	} {
		if got := glob(tc.ask); got != tc.want {
			t.Fatalf("glob %+v: %q, want %q", tc.ask, got, tc.want)
		}
	}
	if a := c.ask(agentAsk{Op: "glob", Pattern: "**", Max: 2}); !a.OK || len(a.Paths) != 2 || !a.More {
		t.Fatalf("glob at its limit: %+v", a)
	}
	for _, bad := range []string{"", "/etc/*", "a/[", "{a,b", "a//b", "**/**/**/**/**/x"} {
		if a := c.ask(agentAsk{Op: "glob", Pattern: bad}); a.Error != "bad-pattern" {
			t.Fatalf("glob %q: %+v", bad, a)
		}
	}

	grep := func(a agentAsk) string {
		t.Helper()
		a.Op = "grep"
		ans := c.ask(a)
		if !ans.OK {
			t.Fatalf("grep %+v: %+v", a, ans)
		}
		var out []string
		for _, h := range ans.Hits {
			out = append(out, h.Path+":"+itoa(h.Line)+":"+h.Text)
		}
		return strings.Join(out, " | ")
	}
	// Not .git, not node_modules, not what is not text, not the library.
	if got := grep(agentAsk{Pattern: "TODO"}); got != "a.go:3:// TODO first" {
		t.Fatalf("grep: %q", got)
	}
	if got := grep(agentAsk{Pattern: "todo", Fold: true}); got != "a.go:3:// TODO first | src/b.ts:1:export const b = 1 // todo second" {
		t.Fatalf("grep in either case: %q", got)
	}
	if got := grep(agentAsk{Pattern: "todo", Fold: true, Glob: "*.ts"}); got != "src/b.ts:1:export const b = 1 // todo second" {
		t.Fatalf("grep with a filter: %q", got)
	}
	if got := grep(agentAsk{Pattern: "^two$", Path: "src/deep/d.txt"}); got != "" {
		t.Fatalf("a line keeps its \\r while it is matched: %q", got)
	}
	if got := grep(agentAsk{Pattern: "two", Path: "src/deep/d.txt"}); got != "src/deep/d.txt:2:two" {
		t.Fatalf("grep of one file: %q", got)
	}
	if got := grep(agentAsk{Pattern: "TODO", All: true}); !strings.Contains(got, "node_modules/m/index.js:1:") {
		t.Fatalf("grep with all: %q", got)
	}
	if a := c.ask(agentAsk{Op: "grep", Pattern: "o", Fold: true, Max: 1}); !a.OK || len(a.Hits) != 1 || !a.More {
		t.Fatalf("grep at its limit: %+v", a)
	}
	if a := c.ask(agentAsk{Op: "grep", Pattern: "(?=x)"}); a.Error != "bad-pattern" {
		t.Fatalf("a pattern RE2 does not read: %+v", a)
	}
	if a := c.ask(agentAsk{Op: "grep", Pattern: "x", Path: "way-in"}); a.Error != "private" {
		t.Fatalf("grep through a link into a library: %+v", a)
	}
	// One file, named, that cannot be searched: why is said, not "no match".
	if a := c.ask(agentAsk{Op: "grep", Pattern: "TODO", Path: "bin.dat"}); a.Error != "binary" {
		t.Fatalf("grep of one file that is not text: %+v", a)
	}
	// A pipe nobody writes to is not a file, and holds nothing up.
	if err := syscall.Mkfifo(filepath.Join(proj, "pipe"), 0o600); err != nil {
		t.Skip("no FIFO here:", err)
	}
	if a := c.ask(agentAsk{Op: "read", Path: "pipe"}); a.Error != "not-file" {
		t.Fatalf("read of a pipe: %+v", a)
	}
	if got := grep(agentAsk{Pattern: "TODO"}); got != "a.go:3:// TODO first" {
		t.Fatalf("grep past a pipe: %q", got)
	}
}

// A caller that asks and then ends its input still gets the whole answer.
func TestAgentServeAnswersAfterItsInputEnds(t *testing.T) {
	_, proj := agentTree(t)
	b, _ := json.Marshal(agentAsk{ID: 1, Op: "grep", Pattern: "TODO", Path: proj})
	var out strings.Builder
	if code := agentServe(strings.NewReader(string(b)+"\n"), &out); code != 0 {
		t.Fatalf("ended with %d", code)
	}
	var a agentAnswer
	if json.Unmarshal([]byte(out.String()), &a) != nil || !a.OK || a.More || len(a.Hits) != 1 {
		t.Fatalf("the answer: %s", out.String())
	}
}

// A request that is not JSON is answered and the session goes on; answers
// to several asked at once all come.
func TestAgentServeFrames(t *testing.T) {
	_, proj := agentTree(t)
	w, r, end := agentPipe()
	defer end()
	sc := bufio.NewScanner(r)
	io.WriteString(w, "not json\n\n")
	if !sc.Scan() || !strings.Contains(sc.Text(), `"bad-frame"`) {
		t.Fatalf("a bad frame: %q", sc.Text())
	}
	var lines strings.Builder
	for i := 1; i <= 20; i++ {
		b, _ := json.Marshal(agentAsk{ID: int64(i), Op: "read", Path: filepath.Join(proj, "a.go"), Lines: 1})
		lines.Write(append(b, '\n'))
	}
	go io.WriteString(w, lines.String())
	seen := map[int64]bool{}
	for len(seen) < 20 {
		if !sc.Scan() {
			t.Fatalf("answers stopped at %d: %v", len(seen), sc.Err())
		}
		var a agentAnswer
		if json.Unmarshal(sc.Bytes(), &a) != nil || !a.OK || seen[a.ID] {
			t.Fatalf("an answer: %s", sc.Bytes())
		}
		seen[a.ID] = true
	}
}

// The subsystem over the helper network's own SSH: a rule for "ssh" is what
// lets it be asked, and it ends with the rule.
func TestMeshSSHAgentSubsystem(t *testing.T) {
	f := newMeshFixture(t)
	if r := f.peer(t, "macOther01", sshEntry(t, f, "ssh")); r.Code != 0 {
		t.Fatal(r)
	}
	if err := os.WriteFile(filepath.Join(f.home, "note.txt"), []byte("over ssh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cl, done := sshOver(t, f)
	defer done()
	se, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer se.Close()
	in, _ := se.StdinPipe()
	out, _ := se.StdoutPipe()
	if err := se.RequestSubsystem("no-such"); err == nil {
		t.Fatal("a subsystem nobody offers was started")
	}
	if err := se.RequestSubsystem(sshAgentSub); err != nil {
		t.Fatalf("no agent subsystem: %v", err)
	}
	sc := bufio.NewScanner(out)
	io.WriteString(in, `{"id":7,"op":"read","path":"note.txt"}`+"\n")
	var a agentAnswer
	if !sc.Scan() || json.Unmarshal(sc.Bytes(), &a) != nil || a.ID != 7 || a.Text != "over ssh\n" {
		t.Fatalf("read over ssh: %q %v", sc.Text(), sc.Err())
	}
	// The rule taken away: the session ends, and nothing more is answered.
	if r := f.peer(t, "macOther01", sshEntry(t, f)); r.Code != 0 {
		t.Fatal(r)
	}
	gone := make(chan bool, 1)
	go func() { gone <- !sc.Scan() }()
	select {
	case ok := <-gone:
		if !ok {
			t.Fatalf("answered after the rule went: %q", sc.Text())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the session outlived its rule")
	}
}

// The MCP server, with the other computer's end in this process: what an
// agent is told, what its calls answer, and a stream lost and opened again.
func TestMcpServe(t *testing.T) {
	_, proj := agentTree(t)
	var (
		mu    sync.Mutex
		dials int
		ends  []func()
	)
	l := &agentLink{root: proj, dial: func() (io.WriteCloser, io.Reader, func(), error) {
		w, r, end := agentPipe()
		mu.Lock()
		dials++
		ends = append(ends, end)
		mu.Unlock()
		return w, r, end, nil
	}}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	code := make(chan int, 1)
	go func() { code <- mcpServe(inR, outW, l, "Other"); outW.Close() }()
	sc := bufio.NewScanner(outR)
	sc.Buffer(make([]byte, 0, 64<<10), mcpLineMax)
	type reply struct {
		ID     int             `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *mcpErr         `json:"error"`
	}
	id := 0
	rpc := func(method, params string) reply {
		t.Helper()
		id++
		msg := `{"jsonrpc":"2.0","id":` + itoa(id) + `,"method":"` + method + `"`
		if params != "" {
			msg += `,"params":` + params
		}
		if _, err := io.WriteString(inW, msg+"}\n"); err != nil {
			t.Fatal(err)
		}
		if !sc.Scan() {
			t.Fatalf("no answer to %s: %v", method, sc.Err())
		}
		var r reply
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil || r.ID != id {
			t.Fatalf("answer to %s: %s", method, sc.Bytes())
		}
		return r
	}
	call := func(name, args string) (string, bool) {
		t.Helper()
		r := rpc("tools/call", `{"name":"`+name+`","arguments":`+args+`}`)
		var res struct {
			Content []struct{ Type, Text string }
			IsError bool
		}
		if r.Error != nil || json.Unmarshal(r.Result, &res) != nil || len(res.Content) != 1 || res.Content[0].Type != "text" {
			t.Fatalf("call %s: %s %+v", name, r.Result, r.Error)
		}
		return res.Content[0].Text, res.IsError
	}

	var init struct {
		ProtocolVersion string
		Instructions    string
		ServerInfo      struct{ Name string }
	}
	if r := rpc("initialize", `{"protocolVersion":"2025-03-26","capabilities":{}}`); json.Unmarshal(r.Result, &init) != nil ||
		init.ProtocolVersion != "2025-03-26" || init.ServerInfo.Name != "subnsub-helper" ||
		!strings.Contains(init.Instructions, proj) || !strings.Contains(init.Instructions, "AGENTS.md") {
		t.Fatalf("initialize: %s", r.Result)
	}
	// A notification is not answered: the next answer is the next request's.
	io.WriteString(inW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
	if r := rpc("ping", ""); string(r.Result) != "{}" {
		t.Fatalf("ping: %s", r.Result)
	}
	if r := rpc("resources/list", ""); r.Error == nil || r.Error.Code != -32601 {
		t.Fatalf("a method not here: %+v", r)
	}
	var list struct {
		Tools []struct {
			Name        string
			InputSchema struct{ Type string }
		}
	}
	if r := rpc("tools/list", ""); json.Unmarshal(r.Result, &list) != nil || len(list.Tools) != 4 || list.Tools[0].Name != "read" || list.Tools[0].InputSchema.Type != "object" {
		t.Fatalf("tools/list: %s", r.Result)
	}

	if text, bad := call("read", `{"path":"a.go","from":3,"lines":1}`); bad || !strings.HasPrefix(text, "a.go, lines 3-3 of 4 (sha256 ") ||
		!strings.Contains(text, "\n     3\t// TODO first\n[there is more: read again with from=4]\n") {
		t.Fatalf("read: %q", text)
	}
	if text, bad := call("read", `{"path":"src/deep/c.tsx"}`); bad || !strings.HasSuffix(text, "     1\tno newline at the end\n") {
		t.Fatalf("read with no last newline: %q", text)
	}
	if text, bad := call("ls", `{"path":"src"}`); bad || text != "b.ts\ndeep/\n" {
		t.Fatalf("ls: %q", text)
	}
	if text, bad := call("glob", `{"pattern":"**/*.{ts,tsx}"}`); bad || text != "src/b.ts\nsrc/deep/c.tsx\n" {
		t.Fatalf("glob: %q", text)
	}
	if text, bad := call("grep", `{"pattern":"todo","i":true,"glob":"*.ts"}`); bad || text != "src/b.ts:1: export const b = 1 // todo second\n" {
		t.Fatalf("grep: %q", text)
	}
	if text, bad := call("read", `{"path":"way-in/inside.go"}`); !bad || !strings.Contains(text, "library") {
		t.Fatalf("a library: %q %v", text, bad)
	}
	// A tool that is not here, and a call without what it needs, are the
	// protocol's errors, not a tool's.
	for _, params := range []string{`{"name":"exec","arguments":{"cmd":"id"}}`, `{"name":"read","arguments":{}}`, `{"name":"grep","arguments":{"pattern":7}}`, `7`} {
		if r := rpc("tools/call", params); r.Error == nil || r.Error.Code != -32602 {
			t.Fatalf("tools/call %s: %s %+v", params, r.Result, r.Error)
		}
	}
	// Several messages in one line are answered in one, the notification
	// among them not at all.
	io.WriteString(inW, `[{"jsonrpc":"2.0","id":901,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},`+
		`{"jsonrpc":"2.0","id":902,"method":"tools/call","params":{"name":"ls","arguments":{"path":"src"}}}]`+"\n")
	var batch []reply
	if !sc.Scan() || json.Unmarshal(sc.Bytes(), &batch) != nil || len(batch) != 2 || batch[0].ID != 901 || batch[1].ID != 902 ||
		!strings.Contains(string(batch[1].Result), `b.ts\ndeep/`) {
		t.Fatalf("a batch: %s", sc.Bytes())
	}
	io.WriteString(inW, "[]\n")
	if !sc.Scan() || !strings.Contains(sc.Text(), "-32600") {
		t.Fatalf("an empty batch: %s", sc.Text())
	}
	// A root the caller's arguments name is not taken: it was set when the
	// server was started.
	if text, bad := call("ls", `{"root":"/","path":""}`); bad || !strings.Contains(text, "AGENTS.md") {
		t.Fatalf("ls with a root in its arguments: %q", text)
	}

	// The stream goes; the next call opens another and is answered.
	mu.Lock()
	ends[0]()
	mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for {
		l.mu.Lock()
		gone := l.w == nil
		l.mu.Unlock()
		if gone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the link did not notice its stream was gone")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if text, bad := call("ls", `{"path":"src"}`); bad || text != "b.ts\ndeep/\n" {
		t.Fatalf("ls on a new stream: %q", text)
	}
	mu.Lock()
	if dials != 2 {
		t.Fatalf("streams opened: %d", dials)
	}
	mu.Unlock()

	inW.Close()
	select {
	case c := <-code:
		if c != 0 {
			t.Fatalf("the server ended with %d", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not end with its input")
	}
}

// A computer that cannot be reached: the agent is told when it starts and
// at each call, and the server stays up.
func TestMcpServeUnreachable(t *testing.T) {
	l := &agentLink{dial: func() (io.WriteCloser, io.Reader, func(), error) {
		return nil, nil, nil, errAgentGone
	}}
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ls","arguments":{}}}` + "\n")
	var out strings.Builder
	if code := mcpServe(in, &out, l, "Other"); code != 0 {
		t.Fatalf("ended with %d", code)
	}
	got := out.String()
	if !strings.Contains(got, "could not be reached") || !strings.Contains(got, `"isError":true`) || !strings.Contains(got, errAgentGone.Error()) {
		t.Fatalf("what the agent was told: %s", got)
	}
}

// A stream that takes nothing in and says nothing: the wait runs out, the
// stream is let go of, and the agent is told which of the two it was.
func TestAgentLinkGivesUpOnASilentStream(t *testing.T) {
	was := mcpAnswerWait
	mcpAnswerWait = 100 * time.Millisecond
	defer func() { mcpAnswerWait = was }()
	ended := make(chan struct{}, 4)
	l := &agentLink{dial: func() (io.WriteCloser, io.Reader, func(), error) {
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		return inW, outR, func() { inR.Close(); outW.Close(); ended <- struct{}{} }, nil
	}}
	done := make(chan error, 1)
	go func() { _, err := l.call(agentAsk{Op: "ls"}); done <- err }()
	select {
	case err := <-done:
		if err != errAgentLate {
			t.Fatalf("a silent stream: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the call waited on a stream that answers nothing")
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the silent stream was kept")
	}
}
