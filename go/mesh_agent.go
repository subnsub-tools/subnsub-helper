//go:build linux || darwin || freebsd || windows

package main

// The files of this computer as a coding agent asks for them: a subsystem of
// the helper's own SSH (mesh_ssh.go), beside sftp and started the same way,
// this program again with the protocol on its standard input and output.
//
// WHY, when a shell and sftp are already given. An agent on another computer
// that has only those composes a shell line for every look: quoted twice, a
// round trip each, the answer a screen of text to pick apart. Here a look is
// one line of JSON and its answer another, and several may be on their way at
// once. The other end is 'subnsub-helper mcp' (mesh_mcp.go), which gives
// them to any agent as MCP tools.
//
// WHO MAY. Whoever a rule lets ask "ssh" of this computer, while the console
// is on: the session was settled before this process was started, and it
// ends with the stream (meshAnswer). Nothing is given here that the shell on
// the same connection would not give, so no rule of its own is asked for.
// The root a session names is where its paths start, for the caller's
// convenience: it is not a wall, and a full path elsewhere is answered.
//
// WHAT IS HERE: looking, and no more. hello, read, ls, glob, grep. Nothing is
// written, moved, removed or run.
//
// The one refusal the helper makes everywhere holds: a Photos or Music
// library is never opened, read or listed (private.go), a link that leads
// into one included. A search passes one by, and passes by a folder macOS
// would ask a person about unless it began in one. It also leaves out what
// the repository itself ignores (mesh_agent_ignore.go).
//
// THE PROTOCOL: one JSON object a line each way. A request carries an id and
// an op; its answer carries the id, ok, and either what was asked for or
// error, one of: bad-frame, bad-op, bad-path, bad-pattern, not-found,
// not-file, not-dir, private, denied, binary, too-big. Answers come as they
// are ready, in any order.
//
//	{"id":1,"op":"hello","root":"/home/me/proj"}
//	  → {"id":1,"ok":true,"v":1,"os":"linux","home":"…","root":"…","rules":["AGENTS.md"],…}
//	{"id":2,"op":"read","path":"a.go","from":1,"lines":400}
//	  → {"id":2,"ok":true,"path":"a.go","sha":"<sha256 of the file>","size":…,"total":812,
//	     "from":1,"text":"…","next":401}
//	{"id":3,"op":"ls","path":"src"}
//	  → {"id":3,"ok":true,"path":"src","entries":[{"name":"a.go","size":12},{"name":"sub","dir":true}]}
//	{"id":4,"op":"glob","pattern":"**/*.{ts,tsx}","path":"src","max":500}
//	  → {"id":4,"ok":true,"paths":["src/a.ts"],"more":false}
//	{"id":5,"op":"grep","pattern":"TODO","glob":"*.go","i":false,"max":200}
//	  → {"id":5,"ok":true,"hits":[{"path":"a.go","line":7,"text":"// TODO"}],"more":false}

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	agentProtoVersion = 1
	// One request's line.
	agentLineMax = 1 << 20
	// Requests answered at once; the next is not read until one is done.
	agentAtOnce = 8

	// A file read whole, to say its lines and its digest.
	agentReadMax = 32 << 20
	// What one read answers with: lines, and bytes of them.
	agentReadLines    = 2000
	agentReadLinesMax = 10000
	agentReadBytes    = 256 << 10

	agentLsMax = 5000

	agentGlobHits    = 500
	agentGlobHitsMax = 5000
	// Bytes of paths one search answers with.
	agentGlobBytes  = 1 << 20
	agentPatternMax = 512
	agentBracesMax  = 64

	agentGrepHits    = 200
	agentGrepHitsMax = 2000
	// A file larger than this is not searched, and a hit's line is cut here.
	agentGrepFile = 4 << 20
	agentGrepLine = 400
	// Bytes of hits one search answers with.
	agentGrepBytes = 512 << 10

	// How far into a file a NUL says it is not text.
	agentBinaryLook = 8000
)

// How long one search may walk. A test shortens it.
var agentWalkTime = 30 * time.Second

// The files in a folder that tell an agent how to work there.
var agentRuleNames = []string{"AGENTS.md", "CLAUDE.md", ".cursorrules", ".windsurfrules"}

type agentAsk struct {
	ID      int64  `json:"id"`
	Op      string `json:"op"`
	Path    string `json:"path,omitempty"`
	Root    string `json:"root,omitempty"`
	From    int    `json:"from,omitempty"`
	Lines   int    `json:"lines,omitempty"`
	Pattern string `json:"pattern,omitempty"`
	Glob    string `json:"glob,omitempty"`
	Fold    bool   `json:"i,omitempty"`
	Max     int    `json:"max,omitempty"`
	// A search also goes into node_modules, into what .gitignore leaves out
	// and into another repository inside the one searched.
	All bool `json:"all,omitempty"`
}

type agentEntry struct {
	Name string `json:"name"`
	Dir  bool   `json:"dir,omitempty"`
	Link bool   `json:"link,omitempty"`
	Size int64  `json:"size,omitempty"`
}

type agentHit struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

type agentAnswer struct {
	ID    int64  `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`

	// hello
	V      int      `json:"v,omitempty"`
	OS     string   `json:"os,omitempty"`
	Arch   string   `json:"arch,omitempty"`
	Helper string   `json:"helper,omitempty"`
	Home   string   `json:"home,omitempty"`
	Root   string   `json:"root,omitempty"`
	Ops    []string `json:"ops,omitempty"`
	Rules  []string `json:"rules,omitempty"`

	// read
	Path  string `json:"path,omitempty"`
	Sha   string `json:"sha,omitempty"`
	Size  int64  `json:"size,omitempty"`
	Total int    `json:"total,omitempty"`
	From  int    `json:"from,omitempty"`
	Text  string `json:"text,omitempty"`
	// The line a next read goes on from; 0 when this one reached the end.
	Next int `json:"next,omitempty"`
	// The one line answered was longer than an answer holds, and is cut.
	Cut bool `json:"cut,omitempty"`

	Entries []agentEntry `json:"entries,omitempty"`
	Paths   []string     `json:"paths,omitempty"`
	Hits    []agentHit   `json:"hits,omitempty"`
	// There was more than the answer holds, or than the time allowed found.
	More bool `json:"more,omitempty"`
}

var agentOps = []string{"hello", "read", "ls", "glob", "grep"}

// agentSession is one caller's: where its paths start.
type agentSession struct {
	mu   sync.RWMutex
	home string
	root string
}

func (s *agentSession) at() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.root
}

// agentErrCode names what the system said of a path.
func agentErrCode(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return "not-found"
	case errors.Is(err, fs.ErrPermission), errors.Is(err, syscall.EACCES):
		return "denied"
	case errors.Is(err, syscall.EINVAL):
		return "bad-path"
	}
	return "denied"
}

// resolve is a path a caller named as this system has it, followed to its
// end: a full one as it is, "~" the home folder, any other from the
// session's root. A library, and a link into one, is refused before anything
// of it is looked at (sshfs.go's own check, which sftp stands on).
func (s *agentSession) resolve(raw string) (string, string) {
	if len(raw) > 4096 || strings.ContainsRune(raw, 0) {
		return "", "bad-path"
	}
	p := sshFSLocal(raw)
	switch {
	case p == "" || p == ".":
		p = s.at()
	case p == "~":
		p = s.home
	case strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`):
		p = filepath.Join(s.home, p[2:])
	case !filepath.IsAbs(p):
		p = filepath.Join(s.at(), p)
	}
	if p == "" || !filepath.IsAbs(p) {
		return "", "bad-path"
	}
	// On this computer's own disks, before anything of it is looked at
	// (sshFSClean: a share on another computer is not, on Windows).
	p, err := sshFSClean(sshFSRemote(p))
	if err != nil {
		return "", agentErrCode(err)
	}
	if privateIn(p) {
		return "", "private"
	}
	real, err := sshFSFollow(sshFSRemote(p))
	if err != nil {
		return "", agentErrCode(err)
	}
	return real, ""
}

// show is a path as an answer names it: from the root where it is under it,
// in full where it is not, with the one separator on every system.
func (s *agentSession) show(p string) string {
	if rel, err := filepath.Rel(s.at(), p); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
		return filepath.ToSlash(rel)
	}
	return p
}

func agentBinary(b []byte) bool {
	if len(b) > agentBinaryLook {
		b = b[:agentBinaryLook]
	}
	return bytes.IndexByte(b, 0) >= 0
}

// agentReadFile reads a file that is one: not a folder, not a pipe or a
// device that would hold the read, and not past most. It is looked at before
// it is opened, since opening a pipe nobody writes to already waits, and
// again once open, which is the file that is read.
func agentReadFile(p string, most int64) ([]byte, string) {
	if fi, err := os.Stat(p); err != nil {
		return nil, agentErrCode(err)
	} else if !fi.Mode().IsRegular() {
		return nil, "not-file"
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, agentErrCode(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, agentErrCode(err)
	}
	if !fi.Mode().IsRegular() {
		return nil, "not-file"
	}
	if fi.Size() > most {
		return nil, "too-big"
	}
	b, err := io.ReadAll(io.LimitReader(f, most+1))
	if err != nil {
		return nil, agentErrCode(err)
	}
	if int64(len(b)) > most {
		return nil, "too-big"
	}
	return b, ""
}

func (s *agentSession) hello(a agentAsk, out *agentAnswer) {
	if a.Root != "" {
		real, code := s.resolve(a.Root)
		if code != "" {
			out.Error = code
			return
		}
		if fi, err := os.Stat(real); err != nil || !fi.IsDir() {
			out.Error = "not-dir"
			return
		}
		s.mu.Lock()
		s.root = real
		s.mu.Unlock()
	}
	root := s.at()
	out.OK, out.V, out.OS, out.Arch, out.Helper = true, agentProtoVersion, runtime.GOOS, runtime.GOARCH, helperVersion
	out.Home, out.Root, out.Ops = s.home, root, agentOps
	for _, n := range agentRuleNames {
		// Only one a read would give.
		real, code := s.resolve(filepath.Join(root, n))
		if code != "" {
			continue
		}
		if fi, err := os.Stat(real); err == nil && fi.Mode().IsRegular() {
			out.Rules = append(out.Rules, n)
		}
	}
}

func (s *agentSession) read(a agentAsk, out *agentAnswer) {
	real, code := s.resolve(a.Path)
	if code != "" {
		out.Error = code
		return
	}
	b, code := agentReadFile(real, agentReadMax)
	if code != "" {
		out.Error = code
		return
	}
	if agentBinary(b) {
		out.Error = "binary"
		return
	}
	sum := sha256.Sum256(b)
	out.OK, out.Path, out.Sha, out.Size = true, s.show(real), hex.EncodeToString(sum[:]), int64(len(b))
	out.Total = bytes.Count(b, []byte{'\n'})
	if len(b) > 0 && b[len(b)-1] != '\n' {
		out.Total++
	}
	from, most := a.From, a.Lines
	if from < 1 {
		from = 1
	}
	if most < 1 {
		most = agentReadLines
	}
	if most > agentReadLinesMax {
		most = agentReadLinesMax
	}
	out.From = from
	// The lines before the first one asked for are passed over, and the ones
	// asked for taken as they stand, each with its own line end.
	rest := b
	for n := 1; n < from && len(rest) > 0; n++ {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			rest = nil
			break
		}
		rest = rest[i+1:]
	}
	var text []byte
	n := from
	for ; len(rest) > 0 && n < from+most; n++ {
		l := rest
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			l = rest[:i+1]
		}
		if len(text)+len(l) > agentReadBytes {
			if len(text) > 0 {
				break
			}
			text, out.Cut = append(text, l[:agentReadBytes]...), true
		} else {
			text = append(text, l...)
		}
		rest = rest[len(l):]
	}
	out.Text = strings.ToValidUTF8(string(text), "\uFFFD")
	if len(rest) > 0 {
		out.Next = n
	}
}

func (s *agentSession) ls(a agentAsk, out *agentAnswer) {
	real, code := s.resolve(a.Path)
	if code != "" {
		out.Error = code
		return
	}
	fi, err := os.Stat(real)
	if err != nil {
		out.Error = agentErrCode(err)
		return
	}
	if !fi.IsDir() {
		out.Error = "not-dir"
		return
	}
	ents, err := os.ReadDir(real)
	if err != nil {
		out.Error = agentErrCode(err)
		return
	}
	out.OK, out.Path, out.Entries = true, s.show(real), []agentEntry{}
	for _, e := range ents {
		if len(out.Entries) >= agentLsMax {
			out.More = true
			break
		}
		ent := agentEntry{Name: e.Name(), Dir: e.IsDir(), Link: e.Type()&fs.ModeSymlink != 0}
		if e.Type().IsRegular() {
			if fi, err := e.Info(); err == nil {
				ent.Size = fi.Size()
			}
		}
		out.Entries = append(out.Entries, ent)
	}
}

// agentBraces writes out a pattern's {a,b} choices: every pattern it stands
// for. One with more than agentBracesMax of them is not a pattern here.
func agentBraces(p string) ([]string, bool) {
	open := strings.IndexByte(p, '{')
	if open < 0 {
		return []string{p}, true
	}
	depth, shut := 0, -1
	var cuts []int
	for i := open; i < len(p) && shut < 0; i++ {
		switch p[i] {
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				shut = i
			}
		case ',':
			if depth == 1 {
				cuts = append(cuts, i)
			}
		}
	}
	if shut < 0 {
		return nil, false
	}
	var out []string
	at := open + 1
	for _, c := range append(cuts, shut) {
		rest, ok := agentBraces(p[:open] + p[at:c] + p[shut+1:])
		if !ok || len(out)+len(rest) > agentBracesMax {
			return nil, false
		}
		out = append(out, rest...)
		at = c + 1
	}
	return out, true
}

// agentGlob is a pattern ready to be asked: each choice of it, part by part.
type agentGlob [][]string

// agentGlobParse reads a pattern: parts between slashes as path.Match reads
// them, "**" for any number of folders, {a,b} for either. With loose, one
// with no slash in it is a name at any depth, as a search's filter is meant.
func agentGlobParse(p string, loose bool) (agentGlob, bool) {
	p = strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(p)), "./")
	if p == "" || len(p) > agentPatternMax || strings.HasPrefix(p, "/") {
		return nil, false
	}
	if loose && !strings.Contains(p, "/") {
		p = "**/" + p
	}
	alts, ok := agentBraces(p)
	if !ok {
		return nil, false
	}
	var g agentGlob
	for _, alt := range alts {
		parts := strings.Split(alt, "/")
		stars := 0
		for _, part := range parts {
			if part == "**" {
				stars++
				continue
			}
			if _, err := path.Match(part, ""); err != nil || part == "" {
				return nil, false
			}
		}
		// Each "**" tries every depth for the ones after it.
		if stars > 4 {
			return nil, false
		}
		g = append(g, parts)
	}
	return g, true
}

func agentGlobParts(pat, name []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			// At the end: everything under the folder, not the folder.
			if len(pat) == 1 {
				return len(name) > 0
			}
			for i := 0; i <= len(name); i++ {
				if agentGlobParts(pat[1:], name[i:]) {
					return true
				}
			}
			return false
		}
		if len(name) == 0 {
			return false
		}
		if ok, _ := path.Match(pat[0], name[0]); !ok {
			return false
		}
		pat, name = pat[1:], name[1:]
	}
	return len(name) == 0
}

// match: rel, a path from where the search began with slashes, fits.
func (g agentGlob) match(rel string) bool {
	name := strings.Split(rel, "/")
	for _, pat := range g {
		if agentGlobParts(pat, name) {
			return true
		}
	}
	return false
}

// agentWalk goes through everything under start, a folder, handing each
// entry to visit with its path from start; visit says whether to go on.
// It does not follow a link, and does not go into a repository's own .git,
// into a library, or into a folder macOS asks a person about unless the walk
// began in one. Unless all, it also leaves out node_modules, what the
// repository's .gitignore files leave out, and another repository inside the
// one it is in (mesh_agent_ignore.go). It reports whether it saw everything:
// not when visit stopped it or the time ran out.
func agentWalk(ctx context.Context, start string, all bool, visit func(p, rel string, d fs.DirEntry) bool) bool {
	asked := filesGuarded(start)
	whole := true
	var ig *agentIgnore
	if !all {
		ig = agentIgnoreFor(start)
	}
	filepath.WalkDir(start, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			whole = false
			return filepath.SkipAll
		}
		if p == start {
			if err != nil {
				return filepath.SkipAll
			}
			return nil
		}
		if err != nil {
			return nil
		}
		name := d.Name()
		if privateName(name) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() && (name == ".git" || (!all && name == "node_modules") || (!asked && filesGuarded(p))) {
			return filepath.SkipDir
		}
		if ig != nil {
			ig.leave(p)
			if ig.ignored(p, d.IsDir()) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				repo := agentIsRepo(p)
				if repo && ig.inRepo() {
					return filepath.SkipDir
				}
				ig.enter(p, repo)
			}
		}
		rel, rerr := filepath.Rel(start, p)
		if rerr != nil {
			return nil
		}
		if !visit(p, filepath.ToSlash(rel), d) {
			whole = false
			return filepath.SkipAll
		}
		return nil
	})
	return whole
}

func agentMax(asked, usual, most int) int {
	if asked < 1 {
		return usual
	}
	if asked > most {
		return most
	}
	return asked
}

func (s *agentSession) glob(ctx context.Context, a agentAsk, out *agentAnswer) {
	g, ok := agentGlobParse(a.Pattern, false)
	if !ok {
		out.Error = "bad-pattern"
		return
	}
	start, code := s.resolve(a.Path)
	if code != "" {
		out.Error = code
		return
	}
	if fi, err := os.Stat(start); err != nil || !fi.IsDir() {
		out.Error = "not-dir"
		return
	}
	most := agentMax(a.Max, agentGlobHits, agentGlobHitsMax)
	ctx, cancel := context.WithTimeout(ctx, agentWalkTime)
	defer cancel()
	out.Paths = []string{}
	size := 0
	whole := agentWalk(ctx, start, a.All, func(p, rel string, d fs.DirEntry) bool {
		if !g.match(rel) {
			return true
		}
		shown := s.show(p)
		if size += len(shown) + 8; len(out.Paths) >= most || size > agentGlobBytes {
			return false
		}
		out.Paths = append(out.Paths, shown)
		return true
	})
	sort.Strings(out.Paths)
	out.OK, out.More = true, !whole
}

// grepFile adds a file's matching lines to out, and says whether there is
// room for more. A file that cannot be searched is passed by, and why is
// said: a search of a folder goes on, a search of that one file answers it.
func (s *agentSession) grepFile(re *regexp.Regexp, p string, most int, size *int, out *agentAnswer) (bool, string) {
	b, code := agentReadFile(p, agentGrepFile)
	if code != "" {
		return true, code
	}
	if agentBinary(b) {
		return true, "binary"
	}
	shown := s.show(p)
	for n := 1; len(b) > 0; n++ {
		line := b
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			line, b = b[:i], b[i+1:]
		} else {
			b = nil
		}
		if !re.Match(line) {
			continue
		}
		if len(out.Hits) >= most || *size >= agentGrepBytes {
			return false, ""
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) > agentGrepLine {
			line = line[:agentGrepLine]
		}
		text := strings.ToValidUTF8(string(line), "\uFFFD")
		*size += len(shown) + len(text) + 32
		out.Hits = append(out.Hits, agentHit{Path: shown, Line: n, Text: text})
	}
	return true, ""
}

func (s *agentSession) grep(ctx context.Context, a agentAsk, out *agentAnswer) {
	if a.Pattern == "" || len(a.Pattern) > 4096 {
		out.Error = "bad-pattern"
		return
	}
	expr := a.Pattern
	if a.Fold {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		out.Error = "bad-pattern"
		return
	}
	var g agentGlob
	if a.Glob != "" {
		var ok bool
		if g, ok = agentGlobParse(a.Glob, true); !ok {
			out.Error = "bad-pattern"
			return
		}
	}
	start, code := s.resolve(a.Path)
	if code != "" {
		out.Error = code
		return
	}
	fi, err := os.Stat(start)
	if err != nil {
		out.Error = agentErrCode(err)
		return
	}
	most, size := agentMax(a.Max, agentGrepHits, agentGrepHitsMax), 0
	out.Hits = []agentHit{}
	if !fi.IsDir() {
		// One file, named: searched whatever a filter says.
		room, code := s.grepFile(re, start, most, &size, out)
		if code != "" {
			out.Error = code
			return
		}
		out.OK, out.More = true, !room
		return
	}
	ctx, cancel := context.WithTimeout(ctx, agentWalkTime)
	defer cancel()
	whole := agentWalk(ctx, start, a.All, func(p, rel string, d fs.DirEntry) bool {
		if !d.Type().IsRegular() || (g != nil && !g.match(rel)) {
			return true
		}
		room, _ := s.grepFile(re, p, most, &size, out)
		return room
	})
	out.OK, out.More = true, !whole
}

func (s *agentSession) answer(ctx context.Context, a agentAsk) agentAnswer {
	out := agentAnswer{ID: a.ID}
	switch a.Op {
	case "hello":
		s.hello(a, &out)
	case "read":
		s.read(a, &out)
	case "ls":
		s.ls(a, &out)
	case "glob":
		s.glob(ctx, a, &out)
	case "grep":
		s.grep(ctx, a, &out)
	default:
		out.Error = "bad-op"
	}
	if !out.OK {
		out = agentAnswer{ID: a.ID, Error: out.Error}
	}
	return out
}

// agentServe answers requests from in on out until in ends: 0 when it ended
// as a caller ends it, 1 when what came was not the protocol.
func agentServe(in io.Reader, out io.Writer) int {
	home, _ := os.UserHomeDir()
	if home == "" {
		home = sshFSRoot
	}
	if real, err := filepath.EvalSymlinks(home); err == nil {
		home = real
	}
	s := &agentSession{home: home, root: home}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var (
		wmu   sync.Mutex
		wg    sync.WaitGroup
		slots = make(chan struct{}, agentAtOnce)
	)
	write := func(a agentAnswer) {
		b, err := json.Marshal(a)
		if err != nil {
			b, _ = json.Marshal(agentAnswer{ID: a.ID, Error: "denied"})
		}
		wmu.Lock()
		out.Write(append(b, '\n'))
		wmu.Unlock()
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64<<10), agentLineMax)
	code := 0
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var a agentAsk
		if json.Unmarshal(line, &a) != nil {
			write(agentAnswer{Error: "bad-frame"})
			continue
		}
		// The root is a session's own: one that changes it is answered
		// before the next is read.
		if a.Op == "hello" {
			wg.Wait()
			write(s.answer(ctx, a))
			continue
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			write(s.answer(ctx, a))
		}()
	}
	if sc.Err() != nil {
		code = 1
		cancel()
	}
	// The input ended as a caller ends it: what was asked is answered whole.
	wg.Wait()
	return code
}

// runAgentServerCLI is the subsystem: not a command a person types.
func runAgentServerCLI() int { return agentServe(os.Stdin, os.Stdout) }
