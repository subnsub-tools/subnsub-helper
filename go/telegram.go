package main

// The Shelf saved to Telegram by the primary helper: to Saved Messages, or to
// the chat the owner chose for the account (telegram_chats.go). The
// Telegram client is a separate program (helper/telegram), published in this
// helper's release and fetched only on demand. Its credentials and session
// never go on a command line. MON_TELEGRAM_BIN selects a test client.
//
// telegram_accounts.go owns the primary's account list and login turns;
// telegram_send.go the receipts; telegram_wire.go the member and put.sock
// protocol; telegram_talk.go Out!'s chats. One supervised client handles
// backups and login. Other signed-in accounts run only while used for chats.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	tgDirName     = "telegram"
	tgVersionFile = "subnsub-telegram.version"
	tgAppFile     = "app.json"
	tgSessionFile = "session.json"
	tgSentFile    = "sent.json"
	tgBinEnv      = "MON_TELEGRAM_BIN"
	tgAskWait     = 20 * time.Second
	tgFirstWait   = time.Minute
	tgFetchWait   = 5 * time.Minute
	tgSendWait    = 30 * time.Minute
	tgRestartMin  = 5 * time.Second
	tgRestartMax  = 5 * time.Minute
	tgSaidFor     = time.Minute
)

var errTgGone = errors.New("subnsub-telegram is not running")

// tgLife serializes changes of turn. tgRun guards admission to that turn,
// the account file, session identity, in-flight items and receipts. Never
// wait on the client with tgRun held: its event reader also takes it.
var tgLife sync.Mutex
var tgRun struct {
	sync.Mutex
	st        tgState
	proc      *tgProc
	talk      map[string]*tgProc // Chat-only clients, one per other account.
	turn      int
	stopping  bool
	cancel    context.CancelFunc
	done      chan struct{}
	sending   map[string]*tgFlight
	lastSince int64
	// What a change nobody waited for has to say, shown for a while.
	said      string
	saidUntil time.Time
}

func tgDir() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, tgDirName)
}

func tgEnsure() {
	tgRun.Lock()
	defer tgRun.Unlock()
	if tgRun.done != nil || tgRun.stopping || !primaryIsPrimary() {
		return
	}
	app := tgReadApp()
	if app == nil {
		return
	}
	dir, err := app.prepare()
	if err != nil {
		tgRun.st = tgState{State: "failed", Error: "failed"}
		return
	}
	if dir == "" {
		tgRun.st = tgState{State: "signed-out"}
		return
	}
	tgRun.st = tgState{State: "starting"}
	ctx, cancel := context.WithCancel(context.Background())
	tgRun.cancel, tgRun.done = cancel, make(chan struct{})
	go tgSupervise(ctx, tgRun.turn, dir, tgRun.done)
}

func tgSet(turn int, f func(st *tgState)) {
	tgRun.Lock()
	defer tgRun.Unlock()
	if tgRun.turn == turn {
		f(&tgRun.st)
	}
}

// Begin a new turn with tgLife and tgRun held. Join the old supervisor,
// including an unfinished download, before touching its files. A success
// racing cancellation is recorded for the OLD account before moving on.
func tgDrainLocked() {
	tgRun.turn++
	tgRun.stopping = true
	tgRun.st = tgState{State: "starting"}
	p, done := tgRun.proc, tgRun.done
	others := tgRun.talk
	tgRun.talk = nil
	tgRun.proc, tgRun.done = nil, nil
	if tgRun.cancel != nil {
		tgRun.cancel()
		tgRun.cancel = nil
	}
	var flights []chan struct{}
	for _, f := range tgRun.sending {
		f.stop()
		flights = append(flights, f.done)
	}
	tgRun.Unlock()
	// A backup switch can give the supervisor a directory used for chats.
	// Join those clients before any directory can be reused or removed.
	var joined sync.WaitGroup
	for _, other := range others {
		joined.Add(1)
		go func(p *tgProc) { defer joined.Done(); p.stop() }(other)
	}
	if p != nil {
		p.stop()
	}
	joined.Wait()
	if done != nil {
		<-done
	}
	for _, ch := range flights {
		<-ch
	}
	tgRun.Lock()
}

func tgSupervise(ctx context.Context, turn int, dir string, done chan struct{}) {
	defer close(done)
	wait := tgRestartMin
	for ctx.Err() == nil && primaryIsPrimary() {
		bin, code := tgBinary(ctx, turn)
		if code == "" {
			began := time.Now()
			code = tgServeOnce(ctx, turn, bin, dir)
			if time.Since(began) > tgRestartMax {
				wait = tgRestartMin
			}
		}
		if code != "" {
			tgSet(turn, func(st *tgState) { *st = tgState{State: "failed", Error: code} })
		}
		if !sleepCtx(ctx, wait) {
			return
		}
		wait = min(2*wait, tgRestartMax)
	}
}

func tgServeOnce(ctx context.Context, turn int, bin, dir string) string {
	tgRun.Lock()
	if tgRun.turn != turn || !primaryIsPrimary() {
		tgRun.Unlock()
		return ""
	}
	p, err := tgStart(bin, dir, turn)
	if err != nil {
		tgRun.Unlock()
		return "failed"
	}
	tgRun.proc = p
	tgRun.st = tgState{State: "starting"}
	tgRun.Unlock()
	// Its first answer waits for Telegram to be reached. Only an explicit
	// signed-out answer invalidates the session; retry other errors.
	answered := false
	for ctx.Err() == nil {
		first, cancel := context.WithTimeout(ctx, tgFirstWait)
		m, err := p.ask(first, map[string]any{"op": "status"})
		cancel()
		if errors.Is(err, errTgGone) {
			break
		}
		answered = err == nil
		if m["ok"] == true && m["state"] == "signed-in" || m["state"] == "signed-out" || m["error"] == "signed-out" {
			tgSet(turn, func(st *tgState) {
				if st.State != "starting" {
					return // An event said more already.
				}
				if m["state"] == "signed-in" && m["ok"] == true {
					tgSignedInLocked(m)
				} else {
					tgSignedOutLocked()
				}
			})
			break
		}
		tgSet(turn, func(st *tgState) {
			if st.State == "starting" {
				st.Error = tgCode(m["error"])
				if err != nil {
					st.Error = "unreachable"
				}
			}
		})
		select {
		case <-p.done:
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	}
	<-p.done
	tgRun.Lock()
	if tgRun.proc == p {
		tgRun.proc = nil
		tgRun.st = tgState{State: "starting"}
	}
	tgRun.Unlock()
	if !answered {
		return "failed"
	}
	return ""
}

// A client of another version is never run: what the two say to each other
// is their own version's.
func tgInstalled() string {
	if v := strings.TrimSpace(os.Getenv(tgBinEnv)); v != "" {
		return v
	}
	dir := tgDir()
	if dir == "" {
		return ""
	}
	bin := filepath.Join(dir, "subnsub-telegram"+exeSuffix())
	have, _ := os.ReadFile(filepath.Join(dir, tgVersionFile))
	if _, err := os.Stat(bin); err == nil && strings.TrimSpace(string(have)) == helperVersion {
		return bin
	}
	return ""
}

func tgBinary(parent context.Context, turn int) (string, string) {
	if bin := tgInstalled(); bin != "" {
		return bin, ""
	}
	dir := tgDir()
	if dir == "" {
		return "", "failed"
	}
	bin := filepath.Join(dir, "subnsub-telegram"+exeSuffix())
	tgSet(turn, func(st *tgState) { *st = tgState{State: "fetching"} })
	ctx, cancel := context.WithTimeout(parent, tgFetchWait)
	defer cancel()
	if code := tgFetch(ctx, bin); code != "" {
		return "", code
	}
	if err := tgWrite(filepath.Join(dir, tgVersionFile), []byte(helperVersion+"\n")); err != nil {
		warnf("telegram: could not note the version of subnsub-telegram")
	}
	return bin, ""
}

// tgFetch downloads this helper's version of the client to dest, checked
// against the release's SHA256SUMS: from GitHub, and from this site only
// while GitHub cannot be reached (as an update, update.go). A source that
// answers has the last word.
func tgFetch(ctx context.Context, dest string) string {
	asset := "subnsub-telegram-" + runtime.GOOS + "-" + runtime.GOARCH + exeSuffix()
	srcs := []updateSrc{githubSrc(updateGitHub), siteSrc(updateBase)}
	if v := strings.TrimSpace(os.Getenv(updateBaseEnv)); v != "" {
		srcs = []updateSrc{siteSrc(strings.TrimRight(v, "/"))}
	}
	code := "unreachable"
	for _, src := range srcs {
		for _, road := range roadsRanked() {
			if ctx.Err() != nil {
				return "unreachable"
			}
			c, answered := tgFetchFrom(ctx, src, road, asset, dest)
			if c == "" || answered {
				if c != "" {
					warnf("telegram: %s for %s", c, asset)
				}
				return c
			}
			code = c
		}
	}
	return code
}

func tgFetchFrom(ctx context.Context, src updateSrc, road, asset, dest string) (code string, answered bool) {
	client := src.client(road, updateTimeout)
	if !src.github {
		// The site keeps the latest release only, under names without a
		// version: it is this helper's only while the site says so.
		v, err := fetchText(ctx, client, src.version)
		if err != nil {
			return "unreachable", false
		}
		if strings.TrimSpace(v) != helperVersion {
			return "no-build", true
		}
	}
	manifest, err := fetchText(ctx, client, src.manifest(helperVersion))
	if err != nil {
		return "unreachable", false
	}
	want := sumFor(manifest, asset)
	if want == "" {
		return "no-build", true
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.file(helperVersion, asset), nil)
	if err != nil {
		return "failed", true
	}
	req.Header.Set("User-Agent", "subnsub-helper")
	resp, err := client.Do(req)
	if err != nil {
		return "unreachable", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "no-build", true
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".subnsub-telegram-*")
	if err != nil {
		return "failed", true
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	// One byte past the ceiling tells a body at it from one cut off there.
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, updateMaxBytes+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "unreachable", false
	}
	if n > updateMaxBytes || hex.EncodeToString(h.Sum(nil)) != want {
		return "bad-checksum", true
	}
	if err := os.Chmod(tmp.Name(), 0o700); err != nil {
		return "failed", true
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		return "failed", true
	}
	return "", true
}

func tgWrite(path string, b []byte) error {
	tmp := path + ".tmp"
	defer os.Remove(tmp)
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return renameOver(tmp, path)
}

// tgProc is the running client: one JSON line per ask on its stdin, its
// answers and events on its stdout. Never relay raw stderr or RPC errors:
// they could contain a phone number, token, path or other private data.
type tgProc struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	dir string
	// Login admission and the verified identity and receipts use tgRun.
	authBusy bool
	again    bool // It signed in to an account that is signed in already.
	owner    string
	receipts map[string]int
	chats    map[string]tgPeer // The chats listed so far, for the one picked.
	lines    chan []byte
	carried  map[int64]func(map[string]any) // Out!'s questions (telegram_talk.go), under mu.
	mu       sync.Mutex
	next     int64
	wait     map[int64]chan map[string]any
	done     chan struct{}
}

func tgStart(bin, dir string, turn int) (*tgProc, error) {
	cmd := exec.Command(bin, "--dir", dir, "--talk")
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &tgProc{cmd: cmd, in: in, dir: dir, lines: make(chan []byte, 1024), carried: map[int64]func(map[string]any){}, wait: map[int64]chan map[string]any{}, done: make(chan struct{})}
	go func() {
		for {
			select {
			case b := <-p.lines:
				if _, err := in.Write(b); err != nil {
					cmd.Process.Kill()
					return
				}
			case <-p.done:
				return
			}
		}
	}()
	go func() {
		sc := bufio.NewScanner(out)
		// A page of a chat, with the small pictures in it, is one line.
		sc.Buffer(make([]byte, 64<<10), 16<<20)
		for sc.Scan() {
			var m map[string]any
			if json.Unmarshal(sc.Bytes(), &m) != nil {
				continue
			}
			if ev, _ := m["event"].(string); ev != "" {
				if ev == "avatar" {
					tgAvatarEvent(p, turn, m)
					continue
				}
				if turn >= 0 {
					tgEvent(turn, ev, m)
				} else if ev == "signed-out" {
					tgTalkSignedOut(p)
				}
				tgTalkEvent(p, ev, sc.Bytes())
				continue
			}
			id, ok := m["id"].(float64)
			if !ok {
				continue
			}
			p.mu.Lock()
			ch, answer := p.wait[int64(id)], p.carried[int64(id)]
			delete(p.wait, int64(id))
			delete(p.carried, int64(id))
			p.mu.Unlock()
			if ch != nil {
				ch <- m
			}
			if answer != nil {
				answer(m)
			}
		}
		if sc.Err() != nil {
			cmd.Process.Kill()
		}
		cmd.Wait()
		p.mu.Lock()
		waits, carried := p.wait, p.carried
		p.wait, p.carried = nil, nil
		p.mu.Unlock()
		for _, answer := range carried {
			answer(nil)
		}
		for _, ch := range waits {
			close(ch)
		}
		close(p.done)
	}()
	return p, nil
}

// Enqueue without waiting for a pipe write, so admission and a subsequent
// stop are ordered by tgRun. The waiter runs outside the lock.
type tgWait func(context.Context) (map[string]any, error)

func (p *tgProc) submit(req map[string]any) tgWait {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.wait == nil {
		return nil
	}
	p.next++
	id := p.next
	req["id"] = id
	b, err := json.Marshal(req)
	if err != nil {
		return nil
	}
	ch := make(chan map[string]any, 1)
	select {
	case p.lines <- append(b, '\n'):
		p.wait[id] = ch
	default:
		return nil
	}
	return func(ctx context.Context) (map[string]any, error) {
		select {
		case m, ok := <-ch:
			if !ok {
				return nil, errTgGone
			}
			return m, nil
		case <-ctx.Done():
			p.mu.Lock()
			delete(p.wait, id)
			p.mu.Unlock()
			return nil, ctx.Err()
		}
	}
}

func (p *tgProc) ask(ctx context.Context, req map[string]any) (map[string]any, error) {
	wait := p.submit(req)
	if wait == nil {
		return nil, errTgGone
	}
	return wait(ctx)
}

func (p *tgProc) stop() {
	go p.in.Close()
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		p.cmd.Process.Kill()
		<-p.done
	}
}
