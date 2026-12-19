//go:build linux || darwin || freebsd || windows

package main

// 'subnsub-helper mcp MACHINE' — the files of another of the owner's
// computers, given to a coding agent on this one as MCP tools.
//
// An agent's own tools read and search the disk of the machine it runs on.
// For another computer it has a shell line through ssh and nothing else:
// quoted twice, one round trip a look. This is the other way: the agent
// starts this command as an MCP server (standard input and output, one JSON
// object a line), and each tool call becomes one request to the helper on
// the other computer (mesh_agent.go), over the helper network's own SSH.
//
// WHO MAY is not decided here. The stream is asked of the helper running on
// this machine through mesh.sock, as 'nc' asks (mesh_local.go), for "ssh" on
// the computer named: the rule that lets this computer ask "ssh" there is
// what lets an agent here look. No key and no account: the stream's own
// session has already proved both ends to each other (mesh_stream.go), so
// the host key the SSH inside it shows is not asked about again.
//
// The stream is opened when a tool is first called and again after it is
// lost: a tunnel that dropped costs the agent nothing but the wait. Every
// request here only looks, so one that was on its way when the stream went
// is asked again.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// One message from the agent, and one answer from the other computer.
	mcpLineMax   = 4 << 20
	agentAnsMax  = 8 << 20
	mcpShakeWait = 20 * time.Second
)

// How long one request is waited for. A test shortens it.
var mcpAnswerWait = 150 * time.Second

var (
	errAgentGone = errors.New("the connection to that computer was lost")
	errAgentLate = errors.New("that computer did not answer in time")
)

// agentLink is the requests' way to the other computer: one stream at a
// time, opened when needed.
type agentLink struct {
	// dial opens the subsystem: what is written to it, what it answers, and
	// what ends it.
	dial func() (io.WriteCloser, io.Reader, func(), error)
	root string

	// Held while a stream is being opened: one at a time.
	opening sync.Mutex

	mu    sync.Mutex
	w     io.WriteCloser
	end   func()
	gen   int
	next  int64
	wait  map[int64]chan agentAnswer
	hello agentAnswer

	wmu sync.Mutex
}

// drop lets go of stream gen, if it is still the one held: whoever waits on
// it is told it is gone.
func (l *agentLink) drop(gen int) {
	l.mu.Lock()
	if l.gen != gen || l.w == nil {
		l.mu.Unlock()
		return
	}
	end, wait := l.end, l.wait
	l.w, l.end, l.wait = nil, nil, nil
	l.mu.Unlock()
	for _, ch := range wait {
		close(ch)
	}
	if end != nil {
		end()
	}
}

func (l *agentLink) close() {
	l.mu.Lock()
	gen := l.gen
	l.mu.Unlock()
	l.drop(gen)
}

// send asks one thing on stream gen and waits for its answer.
func (l *agentLink) send(gen int, a agentAsk) (agentAnswer, error) {
	l.mu.Lock()
	if l.gen != gen || l.w == nil {
		l.mu.Unlock()
		return agentAnswer{}, errAgentGone
	}
	l.next++
	a.ID = l.next
	ch := make(chan agentAnswer, 1)
	l.wait[a.ID] = ch
	w := l.w
	l.mu.Unlock()
	// The wait is for all of it, the write included: a stream that takes
	// nothing in holds a write as long as it is open. When it runs out the
	// stream is let go of, which ends the write and whoever else waits on it.
	var late atomic.Bool
	t := time.AfterFunc(mcpAnswerWait, func() {
		late.Store(true)
		l.drop(gen)
	})
	defer t.Stop()
	b, _ := json.Marshal(a)
	l.wmu.Lock()
	_, err := w.Write(append(b, '\n'))
	l.wmu.Unlock()
	if err != nil {
		l.drop(gen)
	} else if ans, ok := <-ch; ok {
		return ans, nil
	}
	if late.Load() {
		return agentAnswer{}, errAgentLate
	}
	return agentAnswer{}, errAgentGone
}

// ensure has a stream open, greeted, and says which it is.
func (l *agentLink) ensure() (int, error) {
	l.opening.Lock()
	defer l.opening.Unlock()
	l.mu.Lock()
	if l.w != nil {
		gen := l.gen
		l.mu.Unlock()
		return gen, nil
	}
	l.mu.Unlock()
	w, r, end, err := l.dial()
	if err != nil {
		return 0, err
	}
	l.mu.Lock()
	l.gen++
	gen := l.gen
	l.w, l.end, l.wait = w, end, map[int64]chan agentAnswer{}
	l.mu.Unlock()
	go func() {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64<<10), agentAnsMax)
		for sc.Scan() {
			var ans agentAnswer
			if json.Unmarshal(sc.Bytes(), &ans) != nil {
				break
			}
			l.mu.Lock()
			var ch chan agentAnswer
			if l.gen == gen && l.wait != nil {
				ch = l.wait[ans.ID]
				delete(l.wait, ans.ID)
			}
			l.mu.Unlock()
			if ch != nil {
				ch <- ans
			}
		}
		l.drop(gen)
	}()
	hello, err := l.send(gen, agentAsk{Op: "hello", Root: l.root})
	if err == nil && !hello.OK {
		err = errors.New(agentRefusal(hello.Error, l.root))
	}
	if err == nil && hello.V != agentProtoVersion {
		err = errors.New("that computer's helper speaks another version of this: update the helper on both")
	}
	if err != nil {
		l.drop(gen)
		return 0, err
	}
	l.mu.Lock()
	l.hello = hello
	l.mu.Unlock()
	return gen, nil
}

// call asks one thing, opening the stream first where there is none, and
// once more on a new stream where the first went while it was asked.
func (l *agentLink) call(a agentAsk) (agentAnswer, error) {
	var last error
	for try := 0; try < 2; try++ {
		gen, err := l.ensure()
		if err != nil {
			return agentAnswer{}, err
		}
		ans, err := l.send(gen, a)
		if err == nil {
			return ans, nil
		}
		if last = err; err != errAgentGone {
			break
		}
	}
	return agentAnswer{}, last
}

// agentRefusal says an answer's error as a sentence an agent can act on.
func agentRefusal(code, what string) string {
	if what == "" {
		what = "that path"
	}
	switch code {
	case "not-found":
		return what + ": nothing is there"
	case "not-file":
		return what + " is not a file"
	case "not-dir":
		return what + " is not a folder"
	case "private":
		return what + " is a Photos or Music library, or inside one: the helper never opens those"
	case "denied":
		return what + ": the system there does not let the helper's user read it"
	case "binary":
		return what + " is not text"
	case "too-big":
		return what + " is too large to read this way"
	case "bad-path":
		return what + " is not a path that computer can read"
	case "bad-pattern":
		return "that pattern cannot be read"
	}
	return "refused: " + code
}

// mcpDialer opens the subsystem on machine through the helper running here.
func mcpDialer(machine string, via []string, direct bool) func() (io.WriteCloser, io.Reader, func(), error) {
	return func() (io.WriteCloser, io.Reader, func(), error) {
		c, r, name, err := meshOpenCLI(machine, meshSvcSSH, via, direct)
		if err != nil {
			return nil, nil, nil, err
		}
		c.SetDeadline(time.Now().Add(mcpShakeWait))
		// The stream is a session between this computer and the one named,
		// each proved to the other by its mesh identity before a byte of SSH
		// (mesh_stream.go), and it was asked of this user's own helper
		// through a socket only this user reaches. The host key shown inside
		// it is that same identity, and is not asked about a second time.
		cc, chans, reqs, err := ssh.NewClientConn(&meshBuf{Conn: c, r: r}, name, &ssh.ClientConfig{User: "agent", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
		if err != nil {
			c.Close()
			return nil, nil, nil, fmt.Errorf("%s: no session: %v", name, err)
		}
		// The deadline stands until the subsystem has answered: each step
		// before that waits on the other computer.
		cl := ssh.NewClient(cc, chans, reqs)
		end := func() { cl.Close(); c.Close() }
		se, err := cl.NewSession()
		if err != nil {
			end()
			return nil, nil, nil, fmt.Errorf("%s: no session: %v", name, err)
		}
		in, err := se.StdinPipe()
		if err != nil {
			end()
			return nil, nil, nil, err
		}
		out, err := se.StdoutPipe()
		if err != nil {
			end()
			return nil, nil, nil, err
		}
		if err := se.RequestSubsystem(sshAgentSub); err != nil {
			end()
			return nil, nil, nil, fmt.Errorf("%s: its helper does not answer a coding agent yet; update the helper there", name)
		}
		c.SetDeadline(time.Time{})
		return in, out, end, nil
	}
}

// ── MCP ──────────────────────────────────────────────────────────────────

type mcpMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpErr         `json:"error,omitempty"`
}

// The protocol versions answered as asked; any other gets the newest here.
var mcpVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

type mcpProp struct {
	Type        string `json:"type"`
	Description string `json:"description"`
}

type mcpSchema struct {
	Type       string             `json:"type"`
	Properties map[string]mcpProp `json:"properties"`
	Required   []string           `json:"required,omitempty"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema mcpSchema      `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

func mcpTools(machine string) []mcpTool {
	where := "A path is from the folder this server was started for, or a full path on that computer."
	looks := map[string]any{"readOnlyHint": true}
	return []mcpTool{
		{Name: "read", Annotations: looks,
			Description: "Read a text file on " + machine + ". Lines come numbered, with the file's sha256 and how many lines it has. " + where,
			InputSchema: mcpSchema{Type: "object", Required: []string{"path"}, Properties: map[string]mcpProp{
				"path":  {Type: "string", Description: "The file."},
				"from":  {Type: "integer", Description: "The first line to read, counted from 1. Left out: 1."},
				"lines": {Type: "integer", Description: "How many lines to read. Left out: 2000."},
			}}},
		{Name: "ls", Annotations: looks,
			Description: "List a folder on " + machine + ": a folder's name ends in /, a link's in @. " + where,
			InputSchema: mcpSchema{Type: "object", Properties: map[string]mcpProp{
				"path": {Type: "string", Description: "The folder. Left out: the folder this server was started for."},
			}}},
		{Name: "glob", Annotations: looks,
			Description: "Find files and folders on " + machine + " by a pattern on their path: * and ? within a name, ** for any number of folders, {a,b} for either. The pattern is matched from the folder searched, so *.go is that folder alone and **/*.go every depth. .git is not gone into. Unless all is true, neither is node_modules, what the repository's .gitignore files leave out, or another repository inside the one searched.",
			InputSchema: mcpSchema{Type: "object", Required: []string{"pattern"}, Properties: map[string]mcpProp{
				"pattern": {Type: "string", Description: "The pattern, for example src/**/*.{ts,tsx}."},
				"path":    {Type: "string", Description: "The folder to search. Left out: the folder this server was started for."},
				"max":     {Type: "integer", Description: "The most paths to answer with. Left out: 500."},
				"all":     {Type: "boolean", Description: "Go into node_modules, ignored files and folders, and other repositories inside this one too."},
			}}},
		{Name: "grep", Annotations: looks,
			Description: "Search the text files on " + machine + " for a regular expression (RE2 syntax: no look-around, no backreferences), a line at a time. Answers path:line: text. .git is not gone into. Unless all is true, neither is node_modules, what the repository's .gitignore files leave out, or another repository inside the one searched. A file over 4 MB or not text is passed by.",
			InputSchema: mcpSchema{Type: "object", Required: []string{"pattern"}, Properties: map[string]mcpProp{
				"pattern": {Type: "string", Description: "The regular expression."},
				"path":    {Type: "string", Description: "The folder or the one file to search. Left out: the folder this server was started for."},
				"glob":    {Type: "string", Description: "Search only the files this pattern fits, as glob reads one; with no / in it, a name at any depth (*.go)."},
				"i":       {Type: "boolean", Description: "Letters match in either case."},
				"max":     {Type: "integer", Description: "The most lines to answer with. Left out: 200."},
				"all":     {Type: "boolean", Description: "Go into node_modules, ignored files and folders, and other repositories inside this one too."},
			}}},
	}
}

// mcpText is an answer as the agent reads it.
func mcpText(op string, ans agentAnswer) string {
	var b strings.Builder
	switch op {
	case "read":
		if ans.Total == 0 {
			fmt.Fprintf(&b, "%s is empty (sha256 %s)\n", ans.Path, ans.Sha)
			break
		}
		lines := strings.SplitAfter(ans.Text, "\n")
		if n := len(lines); n > 0 && lines[n-1] == "" {
			lines = lines[:n-1]
		}
		if len(lines) == 0 {
			fmt.Fprintf(&b, "%s has %d lines: none from line %d (sha256 %s)\n", ans.Path, ans.Total, ans.From, ans.Sha)
			break
		}
		fmt.Fprintf(&b, "%s, lines %d-%d of %d (sha256 %s)\n", ans.Path, ans.From, ans.From+len(lines)-1, ans.Total, ans.Sha)
		for i, l := range lines {
			fmt.Fprintf(&b, "%6d\t%s", ans.From+i, l)
			if !strings.HasSuffix(l, "\n") {
				b.WriteByte('\n')
			}
		}
		if ans.Cut {
			b.WriteString("[this line is longer than one answer holds, and is cut]\n")
		}
		if ans.Next > 0 {
			fmt.Fprintf(&b, "[there is more: read again with from=%d]\n", ans.Next)
		}
	case "ls":
		if len(ans.Entries) == 0 {
			fmt.Fprintf(&b, "%s is empty\n", ans.Path)
		}
		for _, e := range ans.Entries {
			b.WriteString(e.Name)
			switch {
			case e.Dir:
				b.WriteByte('/')
			case e.Link:
				b.WriteByte('@')
			}
			b.WriteByte('\n')
		}
		if ans.More {
			b.WriteString("[the folder holds more than one answer lists]\n")
		}
	case "glob":
		if len(ans.Paths) == 0 && ans.More {
			b.WriteString("nothing fits that pattern in what was gone through before the search stopped\n")
		} else if len(ans.Paths) == 0 {
			b.WriteString("nothing fits that pattern\n")
		}
		for _, p := range ans.Paths {
			b.WriteString(p + "\n")
		}
		if ans.More {
			b.WriteString("[there is more: the search stopped at its limit of paths or of time; narrow the pattern or the folder]\n")
		}
	case "grep":
		if len(ans.Hits) == 0 && ans.More {
			b.WriteString("no line matches in what was searched before the search stopped\n")
		} else if len(ans.Hits) == 0 {
			b.WriteString("no line matches\n")
		}
		for _, h := range ans.Hits {
			fmt.Fprintf(&b, "%s:%d: %s\n", h.Path, h.Line, h.Text)
		}
		if ans.More {
			b.WriteString("[there is more: the search stopped at its limit of lines or of time; narrow the pattern, the glob or the folder]\n")
		}
	}
	return b.String()
}

// mcpCall is one tool call: what the agent reads and whether the tool
// failed, or, for a call that names no tool here or whose arguments cannot
// be read, the protocol's own error.
func mcpCall(l *agentLink, params json.RawMessage) (string, bool, *mcpErr) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if json.Unmarshal(params, &p) != nil {
		return "", false, &mcpErr{Code: -32602, Message: "the call cannot be read"}
	}
	switch p.Name {
	case "read", "ls", "glob", "grep":
	default:
		return "", false, &mcpErr{Code: -32602, Message: "unknown tool: " + p.Name}
	}
	var a agentAsk
	if len(p.Arguments) > 0 && json.Unmarshal(p.Arguments, &a) != nil {
		return "", false, &mcpErr{Code: -32602, Message: "the arguments of " + p.Name + " cannot be read"}
	}
	// The root is the one this server was started for, whatever a call says.
	a.Op, a.ID, a.Root = p.Name, 0, ""
	if (a.Op == "read" && a.Path == "") || ((a.Op == "glob" || a.Op == "grep") && a.Pattern == "") {
		return "", false, &mcpErr{Code: -32602, Message: p.Name + " needs its required argument"}
	}
	ans, err := l.call(a)
	if err != nil {
		return err.Error(), true, nil
	}
	if !ans.OK {
		return agentRefusal(ans.Error, a.Path), true, nil
	}
	return mcpText(a.Op, ans), false, nil
}

// mcpInstructions tells the agent what it is looking at; a stream that could
// not be opened yet is said, and tried again at the first call.
func mcpInstructions(l *agentLink, machine string) string {
	s := "These tools look at the files of " + machine + ", another of this person's computers, through the SUB&SUB helper network. They only look: nothing is written, moved, removed or run there."
	if _, err := l.ensure(); err != nil {
		return s + " It could not be reached just now (" + err.Error() + "); a tool call tries again."
	}
	l.mu.Lock()
	h := l.hello
	l.mu.Unlock()
	s += " It runs " + h.OS + "/" + h.Arch + ". Paths start from " + h.Root + "; a full path elsewhere on it is answered too."
	if len(h.Rules) > 0 {
		s += " That folder holds " + strings.Join(h.Rules, ", ") + ": read it before working on what is there."
	}
	return s
}

// mcpAnswer is the answer to one message, nil for one that gets none: a
// notification, or an answer to something never asked.
func mcpAnswer(l *agentLink, machine string, m mcpMsg) *mcpReply {
	if len(m.ID) == 0 || m.Method == "" {
		return nil
	}
	r := &mcpReply{JSONRPC: "2.0", ID: m.ID}
	switch m.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(m.Params, &p)
		v := mcpVersions[0]
		for _, known := range mcpVersions {
			if p.ProtocolVersion == known {
				v = known
			}
		}
		r.Result = map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "subnsub-helper", "version": helperVersion},
			"instructions":    mcpInstructions(l, machine),
		}
	case "ping":
		r.Result = map[string]any{}
	case "tools/list":
		r.Result = map[string]any{"tools": mcpTools(machine)}
	case "tools/call":
		text, bad, e := mcpCall(l, m.Params)
		if e != nil {
			r.Error = e
			break
		}
		r.Result = map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": bad}
	default:
		r.Error = &mcpErr{Code: -32601, Message: "method not found"}
	}
	return r
}

// mcpServe is the server: messages from in, answers on out, until in ends.
// A line holds one message or, as the 2025-03-26 protocol has it, several in
// an array, answered together in one.
func mcpServe(in io.Reader, out io.Writer, l *agentLink, machine string) int {
	var (
		wmu sync.Mutex
		wg  sync.WaitGroup
	)
	write := func(v any) {
		b, err := json.Marshal(v)
		if err != nil {
			return
		}
		wmu.Lock()
		out.Write(append(b, '\n'))
		wmu.Unlock()
	}
	unread := func(code int, msg string) {
		write(mcpReply{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &mcpErr{Code: code, Message: msg}})
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64<<10), mcpLineMax)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if line[0] == '[' {
			var ms []mcpMsg
			if json.Unmarshal(line, &ms) != nil {
				unread(-32700, "parse error")
				continue
			}
			if len(ms) == 0 {
				unread(-32600, "invalid request")
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				var rs []*mcpReply
				for _, m := range ms {
					if r := mcpAnswer(l, machine, m); r != nil {
						rs = append(rs, r)
					}
				}
				if len(rs) > 0 {
					write(rs)
				}
			}()
			continue
		}
		var m mcpMsg
		if json.Unmarshal(line, &m) != nil {
			unread(-32700, "parse error")
			continue
		}
		// A call waits on the other computer, and the next message is read
		// meanwhile; the rest are answered in the order they came.
		if m.Method != "tools/call" {
			if r := mcpAnswer(l, machine, m); r != nil {
				write(r)
			}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := mcpAnswer(l, machine, m); r != nil {
				write(r)
			}
		}()
	}
	// What was asked before the input ended is still answered.
	wg.Wait()
	l.close()
	if sc.Err() != nil {
		return 1
	}
	return 0
}

// runMcpCLI is 'mcp MACHINE [--root DIR] [--via A,B | --direct]'.
func runMcpCLI(args []string) int {
	const say = "say: subnsub-helper mcp MACHINE [--root DIR] [--via MACHINE,… | --direct]"
	var pos, via []string
	direct, root := false, ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--direct":
			direct = true
		case a == "--via" && i+1 < len(args):
			i++
			via = append(via, strings.Split(args[i], ",")...)
		case strings.HasPrefix(a, "--via="):
			via = append(via, strings.Split(strings.TrimPrefix(a, "--via="), ",")...)
		case a == "--root" && i+1 < len(args):
			i++
			root = args[i]
		case strings.HasPrefix(a, "--root="):
			root = strings.TrimPrefix(a, "--root=")
		case strings.HasPrefix(a, "-"):
			warnf(say)
			return 2
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) != 1 || (direct && len(via) > 0) {
		warnf(say)
		return 2
	}
	if !meshSupported {
		warnf("not on this system")
		return 1
	}
	l := &agentLink{dial: mcpDialer(pos[0], via, direct), root: root}
	return mcpServe(os.Stdin, os.Stdout, l, pos[0])
}
