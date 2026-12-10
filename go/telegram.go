package main

// telegram.go — the Shelf saved to Telegram's Saved Messages, by the primary
// helper (user 2026-12-10).
//
// With "Save to Telegram" on in out's Shelf settings, what is put on the
// Shelf on any of the owner's Macs is sent to the owner's Saved Messages, the
// chat with oneself, by the primary helper: the machine that stays on and
// keeps the Shelf's files already (host.go). It is logged in once, by
// scanning a QR code with Telegram on the phone, under the api_id and
// api_hash the owner made for it at my.telegram.org.
//
// THE TELEGRAM CLIENT IS NOT IN THIS PROGRAM. It is subnsub-telegram
// (helper/telegram), a program of its own with dependencies of its own,
// published in the same release as this helper and downloaded by the primary
// only when the owner turns this on: from the places an update comes from,
// the build of this helper's own version, checked against that release's
// SHA256SUMS before it is run. Turned off, its session is ended at Telegram
// and its directory — the program, the keys, the session — is removed.
//
// out reaches it on put.sock (put.go), through the helper on its Mac:
//
//	{"op":"telegram","do":"status"}
//	{"op":"telegram","do":"enable","api_id":N,"api_hash":"…"}
//	{"op":"telegram","do":"login"|"cancel"|"disable"}
//	{"op":"telegram","do":"password","password":"…"}
//	    each answered with the state: {"ok":true,"state":"off|fetching|starting|signed-out|qr|password|on|failed",
//	    "qr":"tg://login?token=…","expires":<unix>,"name":"…","hint":"…","error":"<code>",
//	    "since":<unix: when it was turned on; items put on the Shelf before are not sent>}
//	{"op":"telegram-send","id","kind":"file"}           → {"ok":true}: the item as the primary hosts it, sent as a file
//	{"op":"telegram-send","id","kind":"text","size":N}  → {"ok":true,"send":true}, then N bytes of UTF-8
//	                                                      from out, then {"ok":true}
//
// The helper on a member Mac carries them to its primary on the tunnel, on
// two paths a member's host key reaches besides the files' (hostServe):
//
//	POST /v1/host/telegram                  the same asks, as JSON
//	POST /v1/host/telegram/send?id=&kind=   a text's bytes, or none for a file
//
// A file is sent from the primary's hosted copy: out has the item hosted
// first, so its bytes cross between the Macs once, as for a link. Each item is
// sent once (sent.json).
//
// Refusals: off, not-primary, no-primary, unreachable, not-ready (the client
// is still starting), signed-out, not-hosted, busy, bad-args, no-build (this
// platform or version has no published build), bad-checksum, flood, failed.
// A disable's state may carry "not-signed-out": off here, but Telegram could
// not be told to end the session.
//
// Files, in telegram/ in the config dir (0700): subnsub-telegram and the
// version it is, app.json (0600: the owner's api_id and api_hash),
// session.json (subnsub-telegram's, 0600: the login), sent.json (the ids
// sent). MON_TELEGRAM_BIN runs a build at that path instead, for testing.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"subnsubmonitor/transport"
)

const (
	tgDirName     = "telegram"
	tgVersionFile = "subnsub-telegram.version"
	tgAppFile     = "app.json"
	tgSessionFile = "session.json"
	tgSentFile    = "sent.json"
	tgBinEnv      = "MON_TELEGRAM_BIN"
	tgPath        = "/v1/host/telegram"
	tgSendPath    = "/v1/host/telegram/send"
	// A text item's bytes, at most; the Shelf's texts are far shorter.
	tgTextMax = 1 << 20
	// The ids remembered as sent.
	tgSentMax = 5000
	// An ask of the client that is not a send.
	tgAskWait = 20 * time.Second
	// Its first answer, which waits for Telegram to be reached.
	tgFirstWait = time.Minute
	// A download of the client, all of it.
	tgFetchWait = 5 * time.Minute
	// One item sent, a large file's upload included.
	tgSendWait = 30 * time.Minute
	// Between starts of a client that keeps ending.
	tgRestartMin = 5 * time.Second
	tgRestartMax = 5 * time.Minute
)

var tgHashRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

var errTgGone = errors.New("subnsub-telegram is not running")

// tgState is what out is told, and shows in its Shelf settings.
type tgState struct {
	State   string `json:"state"`
	QR      string `json:"qr,omitempty"`
	Expires int64  `json:"expires,omitempty"`
	Name    string `json:"name,omitempty"`
	Hint    string `json:"hint,omitempty"`
	Error   string `json:"error,omitempty"`
	// When it was turned on (unix seconds): what was put on the Shelf before
	// is not sent.
	Since int64 `json:"since,omitempty"`
}

// tgAsk is one of out's asks, as put.sock and the tunnel carry it.
type tgAsk struct {
	Do       string `json:"do"`
	AppID    int    `json:"api_id,omitempty"`
	AppHash  string `json:"api_hash,omitempty"`
	Password string `json:"password,omitempty"`
}

type tgApp struct {
	ID    int    `json:"api_id"`
	Hash  string `json:"api_hash"`
	Since int64  `json:"since,omitempty"`
}

var tgRun struct {
	sync.Mutex
	st   tgState
	proc *tgProc
	// Moved on by every enable and disable: what a supervisor from an
	// earlier turn would still do is not done.
	turn int
	// A supervisor runs for this turn.
	supervised bool
	// Being turned off, or its keys changed: no client is started until
	// that is done.
	stopping bool
	// Ids being sent now.
	sending map[string]bool
}

// One turning on or off at a time.
var tgLife sync.Mutex

var tgSentMu sync.Mutex

func tgDir() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, tgDirName)
}

func tgReadApp() *tgApp {
	dir := tgDir()
	if dir == "" {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(dir, tgAppFile))
	if err != nil {
		return nil
	}
	var a tgApp
	if json.Unmarshal(b, &a) != nil || a.ID <= 0 || !tgHashRE.MatchString(a.Hash) {
		return nil
	}
	return &a
}

// tgEnabled: the owner turned it on here, and has not turned it off.
func tgEnabled() bool { return tgReadApp() != nil }

func tgSnapshot() tgState {
	tgRun.Lock()
	defer tgRun.Unlock()
	st := tgRun.st
	app := tgReadApp()
	if app == nil {
		return tgState{State: "off"}
	}
	if st.State == "" {
		st.State = "starting"
	}
	st.Since = app.Since
	return st
}

// tgSet changes the state, unless the turn has moved on since.
func tgSet(turn int, f func(st *tgState)) {
	tgRun.Lock()
	defer tgRun.Unlock()
	if tgRun.turn == turn {
		f(&tgRun.st)
	}
}

// tgEnsure starts the supervisor where it is on, this machine is the
// primary, and none runs.
func tgEnsure() {
	if !tgEnabled() || !primaryIsPrimary() {
		return
	}
	tgRun.Lock()
	defer tgRun.Unlock()
	if tgRun.supervised || tgRun.stopping {
		return
	}
	tgRun.supervised = true
	go tgSupervise(tgRun.turn)
}

// tgSupervise keeps the client running for one turn: downloaded where it is
// not there yet, or not this helper's version, and started again after it
// ends.
func tgSupervise(turn int) {
	wait := tgRestartMin
	for {
		tgRun.Lock()
		if tgRun.turn != turn {
			tgRun.Unlock()
			return
		}
		// Off, or no longer the primary (the role moved: tgRetire).
		if !tgEnabled() || !primaryIsPrimary() || tgRun.stopping {
			tgRun.supervised = false
			tgRun.Unlock()
			return
		}
		tgRun.Unlock()
		bin, code := tgBinary(turn)
		if code == "" {
			began := time.Now()
			code = tgServeOnce(turn, bin)
			if time.Since(began) > tgRestartMax {
				wait = tgRestartMin
			}
		}
		if code != "" {
			tgSet(turn, func(st *tgState) { *st = tgState{State: "failed", Error: code} })
		}
		time.Sleep(wait)
		wait *= 2
		if wait > tgRestartMax {
			wait = tgRestartMax
		}
	}
}

// tgServeOnce runs the client until it ends: "" when it ran, else why it
// could not.
func tgServeOnce(turn int, bin string) string {
	p, err := tgStart(bin, turn)
	if err != nil {
		warnf("telegram: could not start %s: %v", bin, err)
		return "failed"
	}
	tgRun.Lock()
	if tgRun.turn != turn {
		tgRun.Unlock()
		p.stop()
		return ""
	}
	tgRun.proc = p
	tgRun.st = tgState{State: "starting"}
	tgRun.Unlock()
	// Its first answer waits for Telegram to be reached, which may take a
	// while on a slow road; asked again until it comes. One that ends before
	// it has answered at all did not start (its reason is in the log).
	answered := false
	for {
		ctx, cancel := context.WithTimeout(context.Background(), tgFirstWait)
		m, err := p.ask(ctx, map[string]any{"op": "status"})
		cancel()
		if errors.Is(err, errTgGone) {
			break
		}
		if err != nil {
			tgSet(turn, func(st *tgState) {
				if st.State == "starting" {
					*st = tgState{State: "starting", Error: "unreachable"}
				}
			})
			continue
		}
		answered = true
		if ok, _ := m["ok"].(bool); !ok {
			// Telegram not reached, or an answer it could not give now: only
			// "signed-out" is the session's state. Asked again in a while.
			code, _ := m["error"].(string)
			if code != "signed-out" {
				tgSet(turn, func(st *tgState) {
					if st.State == "starting" {
						*st = tgState{State: "starting", Error: tgCode(code)}
					}
				})
				select {
				case <-p.done:
				case <-time.After(10 * time.Second):
				}
				continue
			}
		}
		tgSet(turn, func(st *tgState) {
			if st.State != "starting" {
				// An event said more already.
				return
			}
			if ok, _ := m["ok"].(bool); !ok {
				*st = tgState{State: "signed-out"}
				return
			}
			if s, _ := m["state"].(string); s == "signed-in" {
				name, _ := m["name"].(string)
				*st = tgState{State: "on", Name: name}
				return
			}
			*st = tgState{State: "signed-out"}
		})
		break
	}
	<-p.done
	tgRun.Lock()
	if tgRun.proc == p {
		tgRun.proc = nil
	}
	tgRun.Unlock()
	if !answered {
		return "failed"
	}
	// Started again in a moment (tgSupervise).
	tgSet(turn, func(st *tgState) { *st = tgState{State: "starting"} })
	return ""
}

// tgBinary is the client to run: this helper's version's, downloaded when it
// is not here yet. One of another version is never run: what the two say to
// each other is their own version's.
func tgBinary(turn int) (string, string) {
	if v := strings.TrimSpace(os.Getenv(tgBinEnv)); v != "" {
		return v, ""
	}
	dir := tgDir()
	if dir == "" {
		return "", "failed"
	}
	bin := filepath.Join(dir, "subnsub-telegram"+exeSuffix())
	have, _ := os.ReadFile(filepath.Join(dir, tgVersionFile))
	if _, err := os.Stat(bin); err == nil && strings.TrimSpace(string(have)) == helperVersion {
		return bin, ""
	}
	tgSet(turn, func(st *tgState) { *st = tgState{State: "fetching"} })
	ctx, cancel := context.WithTimeout(context.Background(), tgFetchWait)
	defer cancel()
	if code := tgFetch(ctx, bin); code != "" {
		return "", code
	}
	if err := tgWrite(filepath.Join(dir, tgVersionFile), []byte(helperVersion+"\n")); err != nil {
		warnf("telegram: could not note the version of subnsub-telegram: %v", err)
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
			c, answered := tgFetchFrom(ctx, src, road, asset, dest)
			if c == "" || answered {
				if c != "" {
					warnf("telegram: %s for %s from %s", c, asset, src.label)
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

// tgWrite writes a file only its owner reads.
func tgWrite(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// tgProc is the running client: one JSON line per ask on its stdin, its
// answers and events on its stdout.
type tgProc struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	// The lines for its stdin, written by one goroutine: an ask waits for
	// its turn and its answer only as long as its context lets it, even
	// where the client has stopped reading.
	lines chan []byte
	mu    sync.Mutex
	next  int64
	// Nil once it has ended.
	wait map[int64]chan map[string]any
	done chan struct{}
}

func tgStart(bin string, turn int) (*tgProc, error) {
	cmd := exec.Command(bin, "--dir", tgDir())
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = tgLog{}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &tgProc{cmd: cmd, in: in, lines: make(chan []byte, 16), wait: map[int64]chan map[string]any{}, done: make(chan struct{})}
	go func() {
		for {
			select {
			case b := <-p.lines:
				if _, err := in.Write(b); err != nil {
					// Its stdin is gone: so is it, or it will be.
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
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			var m map[string]any
			if json.Unmarshal(sc.Bytes(), &m) != nil {
				continue
			}
			if ev, _ := m["event"].(string); ev != "" {
				tgEvent(turn, ev, m)
				continue
			}
			id, ok := m["id"].(float64)
			if !ok {
				continue
			}
			p.mu.Lock()
			ch := p.wait[int64(id)]
			delete(p.wait, int64(id))
			p.mu.Unlock()
			if ch != nil {
				ch <- m
			}
		}
		cmd.Wait()
		p.mu.Lock()
		waits := p.wait
		p.wait = nil
		p.mu.Unlock()
		for _, ch := range waits {
			close(ch)
		}
		close(p.done)
	}()
	return p, nil
}

func (p *tgProc) ask(ctx context.Context, req map[string]any) (map[string]any, error) {
	p.mu.Lock()
	if p.wait == nil {
		p.mu.Unlock()
		return nil, errTgGone
	}
	p.next++
	id := p.next
	ch := make(chan map[string]any, 1)
	p.wait[id] = ch
	p.mu.Unlock()
	forget := func() {
		p.mu.Lock()
		if p.wait != nil {
			delete(p.wait, id)
		}
		p.mu.Unlock()
	}
	req["id"] = id
	b, err := json.Marshal(req)
	if err != nil {
		forget()
		return nil, err
	}
	select {
	case p.lines <- append(b, '\n'):
	case <-p.done:
		forget()
		return nil, errTgGone
	case <-ctx.Done():
		forget()
		return nil, ctx.Err()
	}
	select {
	case m, ok := <-ch:
		if !ok {
			return nil, errTgGone
		}
		return m, nil
	case <-ctx.Done():
		forget()
		return nil, ctx.Err()
	}
}

// stop ends the client: its stdin closed, which it ends on, else killed. The
// close is not waited for: a write the client does not read holds it.
func (p *tgProc) stop() {
	go p.in.Close()
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		p.cmd.Process.Kill()
		<-p.done
	}
}

// tgLog: what the client says on stderr, in this helper's log.
type tgLog struct{}

func (tgLog) Write(b []byte) (int, error) {
	line := strings.TrimSpace(string(b))
	if len(line) > 300 {
		line = line[:300] + "…"
	}
	if line != "" {
		warnf("telegram: %s", line)
	}
	return len(b), nil
}

func tgEvent(turn int, ev string, m map[string]any) {
	str := func(k string) string { s, _ := m[k].(string); return s }
	tgSet(turn, func(st *tgState) {
		switch ev {
		case "qr":
			exp, _ := m["expires"].(float64)
			*st = tgState{State: "qr", QR: str("url"), Expires: int64(exp)}
		case "password":
			*st = tgState{State: "password", Hint: str("hint")}
		case "signed-in":
			*st = tgState{State: "on", Name: str("name")}
		case "login-failed":
			code := tgCode(str("error"))
			if code == "cancelled" {
				code = ""
			}
			*st = tgState{State: "signed-out", Error: code}
		}
	})
}

// tgCode is a refusal's code as out is told it: Telegram's own reason stays
// in this helper's log.
func tgCode(code string) string {
	if strings.HasPrefix(code, "failed:") {
		warnf("telegram: %s", code)
		return "failed"
	}
	if code == "" {
		return "failed"
	}
	return code
}

// tgRunning is the client running now, and the turn it runs in.
func tgRunning() (*tgProc, int) {
	tgRun.Lock()
	defer tgRun.Unlock()
	return tgRun.proc, tgRun.turn
}

// tgControl answers out's asks other than a send, on the primary.
func tgControl(ctx context.Context, a tgAsk) (tgState, string) {
	if !primaryIsPrimary() {
		return tgState{}, "not-primary"
	}
	switch a.Do {
	case "status":
		tgEnsure()
		return tgSnapshot(), ""
	case "enable":
		hash := strings.ToLower(strings.TrimSpace(a.AppHash))
		if a.AppID <= 0 || a.AppID > 1<<31-1 || !tgHashRE.MatchString(hash) {
			return tgSnapshot(), "bad-args"
		}
		return tgEnable(ctx, a.AppID, hash)
	case "disable":
		return tgDisable(ctx), ""
	case "login", "cancel":
	case "password":
		if a.Password == "" {
			return tgSnapshot(), "bad-args"
		}
	default:
		return tgSnapshot(), "bad-args"
	}
	if !tgEnabled() {
		return tgSnapshot(), "off"
	}
	tgEnsure()
	p, turn := tgRunning()
	if p == nil {
		return tgSnapshot(), "not-ready"
	}
	req := map[string]any{"op": a.Do}
	if a.Do == "password" {
		req["password"] = a.Password
	}
	if a.Do == "login" && tgSnapshot().State == "on" {
		return tgSnapshot(), ""
	}
	actx, cancel := context.WithTimeout(ctx, tgAskWait)
	defer cancel()
	m, err := p.ask(actx, req)
	if err != nil {
		return tgSnapshot(), "unreachable"
	}
	if ok, _ := m["ok"].(bool); !ok {
		code, _ := m["error"].(string)
		// A login already under way is the one asked for.
		if !(a.Do == "login" && code == "busy") {
			return tgSnapshot(), tgCode(code)
		}
	}
	switch a.Do {
	case "login":
		tgSet(turn, func(st *tgState) {
			if st.State != "qr" && st.State != "password" && st.State != "on" {
				*st = tgState{State: "qr"}
			}
		})
	case "cancel":
		tgSet(turn, func(st *tgState) {
			if st.State != "on" {
				*st = tgState{State: "signed-out"}
			}
		})
	}
	return tgSnapshot(), ""
}

// tgEnable keeps the owner's keys and starts the client with them. Keys of
// another app end the session made under the old ones.
func tgEnable(ctx context.Context, id int, hash string) (tgState, string) {
	tgLife.Lock()
	defer tgLife.Unlock()
	dir := tgDir()
	if dir == "" {
		return tgSnapshot(), "failed"
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tgSnapshot(), "failed"
	}
	os.Chmod(dir, 0o700)
	old := tgReadApp()
	if old != nil && old.ID == id && old.Hash == hash {
		tgEnsure()
		return tgSnapshot(), ""
	}
	if old != nil {
		tgEnd(ctx)
	}
	// Rounded up: what was put on the Shelf in the second it was turned on,
	// before it was, is not sent.
	since := (time.Now().UnixNano() + int64(time.Second) - 1) / int64(time.Second)
	b, _ := json.Marshal(tgApp{ID: id, Hash: hash, Since: since})
	err := tgWrite(filepath.Join(dir, tgAppFile), b)
	tgRun.Lock()
	tgRun.turn++
	tgRun.supervised = false
	tgRun.stopping = false
	tgRun.st = tgState{State: "starting"}
	tgRun.Unlock()
	if err != nil {
		return tgSnapshot(), "failed"
	}
	tgEnsure()
	return tgSnapshot(), ""
}

// tgEnd ends the session at Telegram and stops the client, for a new turn,
// and leaves no client running until its caller is done (stopping). True
// when there was no session or Telegram ended it; false when the session's
// file was removed here but Telegram could not be told.
func tgEnd(ctx context.Context) bool {
	tgRun.Lock()
	p := tgRun.proc
	tgRun.proc = nil
	tgRun.turn++
	tgRun.supervised = false
	tgRun.stopping = true
	tgRun.st = tgState{}
	tgRun.Unlock()
	dir := tgDir()
	session := false
	if dir != "" {
		_, err := os.Stat(filepath.Join(dir, tgSessionFile))
		session = err == nil
	}
	if p == nil && session {
		// Not running, a session on disk: started once more to end it, so it
		// leaves the account's devices too.
		bin := strings.TrimSpace(os.Getenv(tgBinEnv))
		if bin == "" {
			bin = filepath.Join(dir, "subnsub-telegram"+exeSuffix())
		}
		if _, err := os.Stat(bin); err == nil {
			p, _ = tgStart(bin, -1)
		}
	}
	ended := !session
	if p != nil {
		lctx, cancel := context.WithTimeout(ctx, tgFirstWait)
		m, err := p.ask(lctx, map[string]any{"op": "logout"})
		cancel()
		ok, _ := m["ok"].(bool)
		if err == nil && ok {
			ended = true
		} else if session {
			code, _ := m["error"].(string)
			warnf("telegram: the session could not be ended at Telegram: %v %s", err, code)
		}
		p.stop()
	}
	if dir != "" {
		os.Remove(filepath.Join(dir, tgSessionFile))
		os.Remove(filepath.Join(dir, tgSentFile))
	}
	return ended
}

// tgDisable turns it off: the session ended, everything of it removed. Off
// all the same where Telegram could not be told: the state says so
// ("not-signed-out"), for the owner to end the session in Telegram.
func tgDisable(ctx context.Context) tgState {
	tgLife.Lock()
	defer tgLife.Unlock()
	ended := tgEnd(ctx)
	if dir := tgDir(); dir != "" {
		if err := os.RemoveAll(dir); err != nil {
			warnf("telegram: could not remove %s: %v", dir, err)
		}
	}
	tgRun.Lock()
	tgRun.stopping = false
	tgRun.Unlock()
	if !ended {
		return tgState{State: "off", Error: "not-signed-out"}
	}
	return tgState{State: "off"}
}

// tgRetire: the primary role has ended here, whether another machine took
// it or not (primary.go), and this with it.
func tgRetire() {
	go func() {
		if tgEnabled() {
			tgDisable(context.Background())
		}
	}()
}

// tgSend sends one Shelf item to Saved Messages, on the primary: "" once it is
// there, now or before.
func tgSend(ctx context.Context, id, kind string, text []byte) string {
	if !primaryIsPrimary() {
		return "not-primary"
	}
	if !tgEnabled() {
		return "off"
	}
	var req map[string]any
	switch kind {
	case "text":
		if len(text) == 0 || len(text) > tgTextMax || !utf8.Valid(text) {
			return "bad-args"
		}
		req = map[string]any{"op": "text", "text": string(text), "item": id}
	case "file":
		it, ok := hostFind(id)
		if !ok {
			return "not-hosted"
		}
		req = map[string]any{"op": "file", "path": filepath.Join(hostDir(), it.Token), "name": it.Name, "item": id}
	default:
		return "bad-args"
	}
	// Taken for this ask first, and only then looked up: two asks for one
	// item cannot both find it unsent.
	tgRun.Lock()
	if tgRun.sending == nil {
		tgRun.sending = map[string]bool{}
	}
	if tgRun.sending[id] {
		tgRun.Unlock()
		return "busy"
	}
	tgRun.sending[id] = true
	tgRun.Unlock()
	defer func() {
		tgRun.Lock()
		delete(tgRun.sending, id)
		tgRun.Unlock()
	}()
	if tgWasSent(id) {
		return ""
	}
	tgEnsure()
	p, turn := tgRunning()
	if p == nil {
		return "not-ready"
	}
	if st := tgSnapshot(); st.State != "on" {
		if st.State == "starting" || st.State == "fetching" {
			return "not-ready"
		}
		return "signed-out"
	}
	sctx, cancel := context.WithTimeout(ctx, tgSendWait)
	defer cancel()
	m, err := p.ask(sctx, req)
	if err != nil {
		return "unreachable"
	}
	if ok, _ := m["ok"].(bool); !ok {
		code, _ := m["error"].(string)
		if code == "signed-out" {
			tgSet(turn, func(st *tgState) { *st = tgState{State: "signed-out"} })
		}
		return tgCode(code)
	}
	tgMarkSent(id)
	return ""
}

func tgSentLoad() []string {
	dir := tgDir()
	if dir == "" {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(dir, tgSentFile))
	if err != nil {
		return nil
	}
	var ids []string
	json.Unmarshal(b, &ids)
	return ids
}

func tgWasSent(id string) bool {
	tgSentMu.Lock()
	defer tgSentMu.Unlock()
	for _, s := range tgSentLoad() {
		if s == id {
			return true
		}
	}
	return false
}

func tgMarkSent(id string) {
	tgSentMu.Lock()
	defer tgSentMu.Unlock()
	ids := append(tgSentLoad(), id)
	if len(ids) > tgSentMax {
		ids = ids[len(ids)-tgSentMax:]
	}
	b, _ := json.Marshal(ids)
	if dir := tgDir(); dir != "" {
		if err := tgWrite(filepath.Join(dir, tgSentFile), b); err != nil {
			warnf("telegram: could not note what was sent: %v", err)
		}
	}
}

// ── on the tunnel ────────────────────────────────────────────────────────

// tgServe answers a member's asks on the primary (hostServe).
func (h *directHandler) tgServe(w http.ResponseWriter, r *http.Request) {
	answer := func(v any) {
		b, _ := json.Marshal(v)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(b)
	}
	if r.URL.Path == tgPath {
		var a tgAsk
		if r.ContentLength > putLineMax || json.NewDecoder(io.LimitReader(r.Body, putLineMax)).Decode(&a) != nil {
			h.refuse(w, http.StatusBadRequest, "bad-args")
			return
		}
		st, code := tgControl(r.Context(), a)
		if code != "" {
			h.refuse(w, tgStatus(code), code)
			return
		}
		answer(st)
		return
	}
	q := r.URL.Query()
	id := strings.ToLower(q.Get("id"))
	if !hostIDRE.MatchString(id) {
		h.refuse(w, http.StatusBadRequest, "bad-args")
		return
	}
	var text []byte
	if q.Get("kind") == "text" {
		if r.ContentLength <= 0 || r.ContentLength > tgTextMax {
			h.refuse(w, http.StatusBadRequest, "bad-args")
			return
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, tgTextMax+1))
		if err != nil || int64(len(b)) != r.ContentLength {
			h.refuse(w, http.StatusBadRequest, "bad-args")
			return
		}
		text = b
	}
	if code := tgSend(r.Context(), id, q.Get("kind"), text); code != "" {
		h.refuse(w, tgStatus(code), code)
		return
	}
	answer(map[string]bool{"ok": true})
}

func tgStatus(code string) int {
	switch code {
	case "bad-args":
		return http.StatusBadRequest
	case "not-hosted":
		return http.StatusNotFound
	case "off", "not-primary":
		return http.StatusForbidden
	case "busy", "not-ready", "signed-out":
		return http.StatusConflict
	}
	return http.StatusInternalServerError
}

// tgRoad is the tunnel's way to those paths (hostTunnel).
type tgRoad interface {
	tgCall(ctx context.Context, path string, q url.Values, body []byte) ([]byte, string, error)
}

func (t *hostTunnel) tgCall(ctx context.Context, path string, q url.Values, body []byte) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://tailcat"+path+"?"+q.Encode(), bytes.NewReader(body))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := t.hc.Do(req)
	if err != nil {
		t.silent()
		return nil, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == http.StatusOK {
		return b, "", nil
	}
	if f, derr := transport.Decode(b); derr == nil && f.Type == transport.TypeError {
		var e transport.Error
		if json.Unmarshal(f.Body, &e) == nil && e.Code != "" {
			return nil, e.Code, nil
		}
	}
	return nil, "refused", nil
}

// ── on put.sock ──────────────────────────────────────────────────────────

// tgLocal answers out's telegram and telegram-send on put.sock: here where
// this Mac is the primary, else at the primary, through the tunnel.
func tgLocal(c net.Conn, r *bufio.Reader, ask putAsk) {
	defer c.Close()
	fail := func(code string) { putAnswer(c, map[string]any{"ok": false, "error": code}) }
	state := func(st tgState) {
		putAnswer(c, struct {
			OK bool `json:"ok"`
			tgState
		}{true, st})
	}
	id := strings.ToLower(ask.ID)
	var text []byte
	if ask.Op == "telegram-send" {
		if !hostIDRE.MatchString(id) || (ask.Kind != "text" && ask.Kind != "file") {
			fail("bad-args")
			return
		}
		if ask.Kind == "text" {
			if ask.Size <= 0 || ask.Size > tgTextMax {
				fail("bad-args")
				return
			}
			if putAnswer(c, map[string]any{"ok": true, "send": true}) != nil {
				return
			}
			c.SetReadDeadline(time.Now().Add(time.Minute))
			text = make([]byte, ask.Size)
			if _, err := io.ReadFull(r, text); err != nil {
				return
			}
			c.SetReadDeadline(time.Time{})
		}
	}
	a := tgAsk{Do: ask.Do, AppID: ask.AppID, AppHash: ask.AppHash, Password: ask.Password}
	if primaryIsPrimary() {
		if ask.Op == "telegram" {
			st, code := tgControl(context.Background(), a)
			if code != "" {
				fail(code)
				return
			}
			state(st)
			return
		}
		if code := tgSend(context.Background(), id, ask.Kind, text); code != "" {
			fail(code)
			return
		}
		putAnswer(c, map[string]any{"ok": true})
		return
	}
	addr := hostAtRead()
	if addr == "" {
		fail("no-primary")
		return
	}
	road, err := hostRoadFor(addr)
	if err != nil {
		fail("unavailable")
		return
	}
	defer road.Close()
	tr, ok := road.(tgRoad)
	if !ok {
		fail("unavailable")
		return
	}
	if ask.Op == "telegram" {
		ctx, cancel := context.WithTimeout(context.Background(), tgFirstWait)
		defer cancel()
		body, _ := json.Marshal(a)
		b, code, err := tr.tgCall(ctx, tgPath, nil, body)
		switch {
		case err != nil:
			fail("unreachable")
		case code != "":
			fail(code)
		default:
			var st tgState
			if json.Unmarshal(b, &st) != nil || st.State == "" {
				fail("failed")
				return
			}
			state(st)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), tgSendWait+time.Minute)
	defer cancel()
	_, code, err := tr.tgCall(ctx, tgSendPath, url.Values{"id": {id}, "kind": {ask.Kind}}, text)
	switch {
	case err != nil:
		fail("unreachable")
	case code != "":
		fail(code)
	default:
		putAnswer(c, map[string]any{"ok": true})
	}
}
