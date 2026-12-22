package main

// Each Mac chooses its own chat account among the primary helper's sign-ins.
// Macs looking at the same account share a client, also with backups when
// they use that account. A chat connection never changes the backup account.
//
// On put.sock, and on a member's way to its primary (host.go's door, for the
// same keys as the backups):
//
//	{"op":"telegram-chat"} → {"ok":true}, and the socket is the stream:
//	    helper/telegram/talk.go's questions and answers, one JSON object a
//	    line, and its events. Each side says "here" now and then; one that
//	    has been silent for tgTalkQuiet is gone.
//	{"op":"telegram-chat-file","path":"…"} → {"ok":true,"size":N} and N bytes:
//	    what "fetch" or "face" named.
//	{"op":"telegram-chat-put","size":N} → {"ok":true,"send":true}, N bytes,
//	    then {"ok":true,"path":"…"}: what "share" then names.
//
// The -v2 operations require the account on all three connections. Older
// versions of Out! omit it and see the backup account, as before.
// Signing in and out stays with the backups' own questions
// (telegram_wire.go). Nothing said in a chat is logged or kept here; pictures
// and files stay in the client's cache, beside its session.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"subnsubmonitor/transport"
)

const (
	tgTalkOp       = "telegram-chat"
	tgTalkFileOp   = "telegram-chat-file"
	tgTalkPutOp    = "telegram-chat-put"
	tgTalkPath     = "/v1/host/telegram-chat"
	tgTalkFilePath = tgTalkPath + "/file"
	tgTalkPutPath  = tgTalkPath + "/put"
	tgTalkUpgrade  = "telegram-chat"

	tgTalkLine    = 1 << 20  // A question, at most.
	tgTalkQueue   = 32 << 20 // Answers and events waiting for an Out! that is slow, at most.
	tgTalkMost    = 32       // Streams at once.
	tgTalkFileMax = 4 << 30  // The most Telegram takes.
	tgTalkWrite   = 30 * time.Second
	tgTalkKept    = 24 * time.Hour
)

// How often each side says "here", how long one may be silent, and how long
// the client goes on listening after the last Out! left. Shorter in the tests.
var tgTalkBeat, tgTalkQuiet, tgTalkLinger tgTalkTime

type tgTalkTime struct{ atomic.Int64 }

func (t *tgTalkTime) get() time.Duration  { return time.Duration(t.Load()) }
func (t *tgTalkTime) set(d time.Duration) { t.Store(int64(d)) }

func init() {
	tgTalkBeat.set(40 * time.Second)
	tgTalkQuiet.set(100 * time.Second)
	tgTalkLinger.set(2 * time.Minute)
}

var tgTalkToken = regexp.MustCompile(`^out-[0-9a-f]{32}$`)

// What an Out! may ask. Everything else the client can do (signing in or out,
// the backups' own sends) has its place in telegram_wire.go.
var tgTalkOps = map[string]bool{
	"status": true, "dialogs": true, "history": true, "find": true, "findin": true, "members": true, "say": true, "share": true, "forward": true,
	"edit": true, "delete": true, "react": true, "read": true, "unread": true, "pin": true, "mute": true, "archive": true,
	"heard": true, "typing": true, "online": true, "fetch": true, "face": true, "stop": true,
}

// What happens in the chats, as opposed to a sign-in under way.
var tgTalkEvents = map[string]bool{
	"link": true, "message": true, "edited": true, "deleted": true, "read": true, "typing": true, "presence": true,
	"reactions": true, "muted": true, "progress": true, "reload": true,
}

// The Out!s here, the primary's own and the members'.
var tgTalks struct {
	sync.Mutex
	on map[*tgTalker]bool
}

type tgTalker struct {
	p      *tgProc
	online bool // Under tgTalks.

	mu    sync.Mutex
	queue [][]byte
	size  int
	more  chan struct{}
	gone  chan struct{}
	left  sync.Once
}

// Only a stream can start a client. File transfers use the client whose
// identity the stream already checked. An unnamed request is from an old Mac.
func tgTalkProc(account string, start bool) (*tgProc, string) {
	if !primaryIsPrimary() {
		return nil, "not-primary"
	}
	tgEnsure()
	tgRun.Lock()
	defer tgRun.Unlock()
	app := tgReadApp()
	if app == nil {
		return nil, "off"
	}
	if tgRun.stopping {
		return nil, "not-ready"
	}
	if account != "" {
		profile := app.profile(account)
		if profile == nil || !profile.Valid {
			return nil, "signed-out"
		}
		if profile.Dir != app.session() {
			if p := tgRun.talk[account]; p != nil {
				select {
				case <-p.done:
					delete(tgRun.talk, account)
				default:
					if start || p.owner == account {
						return p, ""
					}
				}
			}
			if !start {
				return nil, "not-ready"
			}
			return tgTalkStartLocked(profile)
		}
	}
	switch tgRun.st.State {
	case "on":
		if tgRun.proc != nil && tgRun.proc.owner != "" && (account == "" || account == tgRun.proc.owner) {
			return tgRun.proc, ""
		}
	case "signed-out", "qr", "requesting-code", "code", "password":
		return nil, "signed-out"
	case "failed":
		if tgRun.st.Error != "" {
			return nil, tgRun.st.Error
		}
		return nil, "failed"
	}
	return nil, "not-ready"
}

// Under tgLife and tgRun. A signed-in profile already has its own client
// directory. Turn -1 keeps its events out of the backup supervisor.
func tgTalkStartLocked(profile *tgProfile) (*tgProc, string) {
	bin := tgInstalled()
	if bin == "" {
		if tgRun.done != nil {
			return nil, "not-ready" // The supervisor is getting the client.
		}
		// No backup account selected. Let a change of account cancel and
		// join this download just as it would the supervisor's.
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		tgRun.cancel, tgRun.done = cancel, done
		tgRun.Unlock()
		tgLife.Unlock()
		_, code := tgBinary(ctx, -1)
		cancel()
		close(done)
		tgLife.Lock()
		tgRun.Lock()
		if tgRun.done != done {
			return nil, "not-ready"
		}
		tgRun.cancel, tgRun.done = nil, nil
		if code != "" {
			return nil, code
		}
		// Admission has to read the profile again after dropping both locks.
		return nil, "not-ready"
	}
	p, err := tgStart(bin, filepath.Join(tgDir(), profile.Dir), -1)
	if err != nil {
		return nil, "failed"
	}
	if tgRun.talk == nil {
		tgRun.talk = make(map[string]*tgProc)
	}
	tgRun.talk[profile.Account] = p
	return p, ""
}

// Serialize admission with idle shutdown and backup changes, but never wait
// for Telegram with either lock held.
func tgTalkJoin(ctx context.Context, account string) (*tgTalker, string) {
	tgLife.Lock()
	tgTalks.Lock()
	full := len(tgTalks.on) >= tgTalkMost
	tgTalks.Unlock()
	if full {
		tgLife.Unlock()
		return nil, "busy"
	}
	p, code := tgTalkProc(account, true)
	if code != "" {
		tgLife.Unlock()
		return nil, code
	}
	k := &tgTalker{p: p, more: make(chan struct{}, 1), gone: make(chan struct{})}
	// Admitted and asked under one lock, as leaving is: the client hears "on"
	// after the "off" of the one who left, never before it.
	tgTalks.Lock()
	if tgTalks.on == nil {
		tgTalks.on = map[*tgTalker]bool{}
	}
	tgTalks.on[k] = true
	wait := p.submit(map[string]any{"op": "talk", "on": true})
	tgTalks.Unlock()
	tgLife.Unlock()
	if wait == nil {
		k.leave()
		return nil, "not-ready"
	}
	ctx, cancel := context.WithTimeout(ctx, tgAskWait)
	defer cancel()
	m, err := wait(ctx)
	if err != nil || m["ok"] != true {
		k.leave()
		if err != nil {
			return nil, "not-ready"
		}
		if m["error"] == "signed-out" {
			tgTalkSignedOut(p)
		}
		return nil, tgCode(m["error"])
	}
	tgRun.Lock()
	if tgRun.talk[account] == p && m["account"] == account {
		p.owner = account
	}
	current := p == tgRun.proc || p == tgRun.talk[account]
	verified := current && p.owner != "" && m["account"] == p.owner && (account == "" || account == p.owner)
	tgRun.Unlock()
	if !verified {
		k.leave()
		return nil, "wrong-account"
	}
	return k, ""
}

func (k *tgTalker) leave() {
	k.left.Do(func() {
		close(k.gone)
		tgTalks.Lock()
		defer tgTalks.Unlock()
		delete(tgTalks.on, k)
		if k.online && !tgTalkOnlineLocked(k.p) {
			k.p.carry(map[string]any{"op": "online", "on": false}, nil)
		}
		if !tgTalkHereLocked(k.p) {
			time.AfterFunc(tgTalkLinger.get(), func() { tgTalkIdle(k.p) })
		}
	})
}

func tgTalkAccountLocked(p *tgProc) string {
	for id, other := range tgRun.talk {
		if other == p {
			return id
		}
	}
	return ""
}

func tgTalkIdle(p *tgProc) {
	tgLife.Lock()
	defer tgLife.Unlock()
	tgTalks.Lock()
	here := tgTalkHereLocked(p)
	tgTalks.Unlock()
	if here {
		return
	}
	tgRun.Lock()
	if id := tgTalkAccountLocked(p); id != "" {
		delete(tgRun.talk, id)
		tgRun.Unlock()
		p.stop()
		return
	}
	tgRun.Unlock()
	p.carry(map[string]any{"op": "talk", "on": false}, nil)
}

func tgTalkHereLocked(p *tgProc) bool {
	for k := range tgTalks.on {
		if k.p == p {
			return true
		}
	}
	return false
}

func tgTalkOnlineLocked(p *tgProc) bool {
	for k := range tgTalks.on {
		if k.p == p && k.online {
			return true
		}
	}
	return false
}

// tgTalkEvent passes on what happened to every Out! here. It runs on the
// client's reader and waits for nobody.
func tgTalkEvent(p *tgProc, ev string, line []byte) {
	if !tgTalkEvents[ev] {
		return
	}
	tgTalkBroadcast(p, line)
}

func tgTalkBroadcast(p *tgProc, line []byte) {
	tgTalks.Lock()
	defer tgTalks.Unlock()
	var b []byte
	for k := range tgTalks.on {
		if k.p == p {
			if b == nil {
				b = append(append(b, line...), '\n')
			}
			k.put(b)
		}
	}
}

// put queues a line. An Out! that does not keep up is let go: it begins again
// and reads the chats anew.
func (k *tgTalker) put(b []byte) {
	k.mu.Lock()
	k.size += len(b)
	over := k.size > tgTalkQueue
	if !over {
		k.queue = append(k.queue, b)
	}
	k.mu.Unlock()
	if over {
		go k.leave()
		return
	}
	select {
	case k.more <- struct{}{}:
	default:
	}
}

func (k *tgTalker) take() [][]byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	q := k.queue
	k.queue, k.size = nil, 0
	return q
}

func (k *tgTalker) say(m map[string]any) {
	if b, err := json.Marshal(m); err == nil {
		k.put(append(b, '\n'))
	}
}

func (k *tgTalker) cache() string { return filepath.Join(k.p.dir, "cache") }

// ask takes one line of an Out! to the client under a number of the client's
// own, and its answer back under the Out!'s.
func (k *tgTalker) ask(line []byte) {
	var m map[string]any
	if json.Unmarshal(line, &m) != nil {
		return
	}
	op, _ := m["op"].(string)
	if op == "here" {
		return
	}
	id := m["id"]
	refuse := func(code string) { k.say(map[string]any{"id": id, "ok": false, "error": code}) }
	if _, ok := id.(float64); !ok || !tgTalkOps[op] {
		refuse("bad-args")
		return
	}
	path, _ := m["path"].(string)
	thumb, _ := m["thumb"].(string)
	// Paths of this machine are named by no Out!.
	delete(m, "path")
	delete(m, "thumb")
	after := func() {}
	switch op {
	case "status":
		m = map[string]any{"op": "talk", "on": true}
	case "online":
		tgTalks.Lock()
		k.online = m["on"] == true && tgTalks.on[k]
		m = map[string]any{"op": "online", "on": tgTalkOnlineLocked(k.p)}
		tgTalks.Unlock()
	case "stop":
		// The backups name theirs by the Shelf item.
		if item, _ := m["item"].(string); item == "" || sessLooksUUID(item) {
			refuse("bad-args")
			return
		}
	case "share":
		var files []string
		for field, token := range map[string]string{"path": path, "thumb": thumb} {
			if token == "" && field == "thumb" {
				continue
			}
			if !tgTalkToken.MatchString(token) {
				refuse("bad-args")
				return
			}
			file := filepath.Join(k.p.dir, "outbox", token)
			m[field] = file
			files = append(files, file)
		}
		after = func() {
			for _, f := range files {
				os.Remove(f)
			}
		}
	}
	if !k.p.carry(m, func(m map[string]any) {
		after()
		if m == nil {
			return // The client ended, and the stream with it.
		}
		if m["error"] == "signed-out" {
			tgTalkSignedOut(k.p)
			return
		}
		m["id"] = id
		if op == "status" && m["ok"] == true {
			k.portrait(m)
		}
		if path, ok := m["path"].(string); ok {
			rel, err := filepath.Rel(k.cache(), path)
			if err != nil || !filepath.IsLocal(rel) {
				refuse("failed")
				return
			}
			m["path"] = filepath.ToSlash(rel)
		}
		k.say(m)
	}) {
		after()
		refuse("busy")
	}
}

// Only the expired account and the Macs using it are affected.
func tgTalkSignedOut(p *tgProc) {
	tgRun.Lock()
	if tgRun.proc == p {
		tgSignedOutLocked()
	} else if id := tgTalkAccountLocked(p); id != "" {
		if app := tgReadApp(); app != nil {
			if profile := app.profile(id); profile != nil && profile.Dir == filepath.Base(p.dir) {
				if profile.Valid {
					tgNoteDown("signed-out", "", id)
				}
				profile.Valid = false
				app.save()
			}
		}
	}
	tgRun.Unlock()
	tgTalks.Lock()
	defer tgTalks.Unlock()
	for k := range tgTalks.on {
		if k.p == p {
			go k.leave()
		}
	}
}

// portrait puts the account's own picture in the place of the tiny one that
// comes with a status (tgPictureLocked).
func (k *tgTalker) portrait(m map[string]any) {
	tgRun.Lock()
	defer tgRun.Unlock()
	if app := tgReadApp(); app != nil {
		if p := app.profile(k.p.owner); p != nil && p.Avatar != "" && m["account"] == p.Account {
			if photo, _ := m["photo"].(string); photo == "" || p.Photo == "" || photo == p.Photo {
				m["avatar"] = p.Avatar
			}
		}
	}
}

// carry sends a question whose answer is handled where it is read, nil once
// the client has ended. False when it was not sent.
func (p *tgProc) carry(req map[string]any, answer func(map[string]any)) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.wait == nil {
		return false
	}
	p.next++
	req["id"] = p.next
	b, err := json.Marshal(req)
	if err != nil {
		return false
	}
	select {
	case p.lines <- append(b, '\n'):
		if answer != nil {
			p.carried[p.next] = answer
		}
		return true
	default:
		return false
	}
}

// stream carries one Out!'s talk until either side ends. allowed is asked now
// and then: a Mac taken off the list is let go.
func (k *tgTalker) stream(c net.Conn, r *bufio.Reader, allowed func() bool) {
	defer k.leave()
	defer c.Close()
	go func() {
		defer c.Close()
		defer k.leave()
		beat := time.NewTicker(tgTalkBeat.get())
		defer beat.Stop()
		write := func(b []byte) bool {
			c.SetWriteDeadline(time.Now().Add(tgTalkWrite))
			_, err := c.Write(b)
			return err == nil
		}
		for {
			select {
			case <-k.gone:
				return
			case <-k.p.done:
				return
			case <-beat.C:
				if allowed != nil && !allowed() || !write([]byte("{\"event\":\"here\"}\n")) {
					return
				}
			case <-k.more:
				for _, b := range k.take() {
					if !write(b) {
						return
					}
				}
			}
		}
	}()
	for {
		c.SetReadDeadline(time.Now().Add(tgTalkQuiet.get()))
		line, err := tgTalkReadLine(r)
		if err != nil {
			return
		}
		k.ask(line)
	}
}

func tgTalkReadLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		line = append(line, part...)
		if err == nil {
			return line, nil
		}
		if err != bufio.ErrBufferFull {
			return nil, err
		}
		if len(line) > tgTalkLine {
			return nil, errors.New("line too long")
		}
	}
}

// Files

// tgTalkOpen opens what the client fetched, named as its answer named it, and
// nothing outside its cache.
func tgTalkOpen(account, name string) (*os.File, int64, string) {
	p, code := tgTalkProc(account, false)
	if code != "" {
		return nil, 0, code
	}
	root, err := os.OpenRoot(filepath.Join(p.dir, "cache"))
	if err != nil {
		return nil, 0, "failed"
	}
	defer root.Close()
	f, err := root.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, 0, "bad-args"
	}
	if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() {
		return f, fi.Size(), ""
	}
	f.Close()
	return nil, 0, "bad-args"
}

// tgTalkAccept keeps a file to be sent until "share" has answered.
func tgTalkAccept(account string, size int64, body io.Reader, tick func()) (token, code string) {
	if size <= 0 || size > tgTalkFileMax {
		return "", "too-large"
	}
	p, code := tgTalkProc(account, false)
	if code != "" {
		return "", code
	}
	dir := filepath.Join(p.dir, "outbox")
	if os.MkdirAll(dir, 0o700) != nil {
		return "", "failed"
	}
	// One whose share never came.
	if old, err := os.ReadDir(dir); err == nil {
		for _, e := range old {
			if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > tgTalkKept {
				os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
	var name [16]byte
	rand.Read(name[:])
	token = "out-" + hex.EncodeToString(name[:])
	f, err := os.OpenFile(filepath.Join(dir, token), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", "failed"
	}
	got, code := hostCopy(f, io.LimitReader(body, size), size, tick)
	if code == "" && got != size {
		code = "bad-size"
	}
	if err := f.Close(); err != nil && code == "" {
		code = "failed"
	}
	if code != "" {
		os.Remove(f.Name())
		return "", code
	}
	return token, ""
}

// The primary's door, for a member's key (hostServe).
func (h *directHandler) tgTalkServe(w http.ResponseWriter, r *http.Request) {
	refuse := func(code string) {
		status := http.StatusConflict
		if code == "bad-args" {
			status = http.StatusForbidden // 400 is a primary from before this.
		}
		h.refuse(w, status, code)
	}
	path, account := r.URL.Path, ""
	if strings.HasSuffix(path, "/v2") {
		path = strings.TrimSuffix(path, "/v2")
		account = r.Header.Get("X-Telegram-Account")
		if !tgAccountOK(account) {
			refuse("bad-args")
			return
		}
	}
	rc := http.NewResponseController(w)
	switch {
	case r.Method == http.MethodGet && path == tgTalkPath && strings.EqualFold(r.Header.Get("Upgrade"), tgTalkUpgrade):
		k, code := tgTalkJoin(r.Context(), account)
		if code != "" {
			refuse(code)
			return
		}
		conn, early, err := hijackAs(w, tgTalkUpgrade)
		if err != nil {
			k.leave()
			return
		}
		var allowed func() bool
		if node, ok := transport.PeerFromContext(r.Context()); ok {
			allowed = func() bool { _, ok := hostMemberForNode(node); return ok }
		}
		go k.stream(conn, bufio.NewReaderSize(io.MultiReader(bytes.NewReader(early), conn), 64<<10), allowed)
	case r.Method == http.MethodPost && path == tgTalkFilePath:
		var ask struct {
			Path string `json:"path"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&ask) != nil {
			refuse("bad-args")
			return
		}
		f, size, code := tgTalkOpen(account, ask.Path)
		if code != "" {
			refuse(code)
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		io.CopyN(&hostWriter{ResponseWriter: w, rc: rc}, f, size)
	case r.Method == http.MethodPost && path == tgTalkPutPath:
		size, err := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64)
		if err != nil || r.ContentLength != size {
			refuse("bad-args")
			return
		}
		token, code := tgTalkAccept(account, size, r.Body, func() { rc.SetReadDeadline(time.Now().Add(hostIdle)) })
		if code != "" {
			refuse(code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "path": token})
	default:
		h.refuse(w, http.StatusForbidden, "not-allowed")
	}
}

// A member's way there

type tgTalkRoad interface {
	tgTalk(ctx context.Context, account string) (stream io.ReadWriteCloser, lost <-chan struct{}, code string, err error)
	tgTalkFile(ctx context.Context, account, name string) (body io.ReadCloser, size int64, code string, err error)
	tgTalkPut(ctx context.Context, account string, size int64, body io.Reader) (token, code string, err error)
}

func (t *hostTunnel) tgTalkAsk(ctx context.Context, account, method, path string, q url.Values, body io.Reader, size int64, upgrade bool) (*http.Response, string, error) {
	// An older primary must refuse the path, not silently ignore the header.
	if account != "" {
		path += "/v2"
	}
	u := "http://tailcat" + path
	if q != nil {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, "", err
	}
	if account != "" {
		req.Header.Set("X-Telegram-Account", account)
	}
	want := http.StatusOK
	if upgrade {
		req.Header.Set("Upgrade", tgTalkUpgrade)
		req.Header.Set("Connection", "Upgrade")
		want = http.StatusSwitchingProtocols
	} else {
		req.ContentLength = size
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := t.hc.Do(req)
	if err != nil {
		if b, ok := body.(*tgTalkBody); !ok || !b.short.Load() {
			t.silent()
		}
		return nil, "", err
	}
	if resp.StatusCode == want {
		return resp, "", nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed:
		return nil, "unknown-op", nil // The primary is from before this.
	}
	if f, derr := transport.Decode(b); derr == nil && f.Type == transport.TypeError {
		var e transport.Error
		if json.Unmarshal(f.Body, &e) == nil && e.Code != "" {
			return nil, e.Code, nil
		}
	}
	return nil, "refused", nil
}

// tgTalkBody notes that Out! stopped sending, which says nothing of the
// tunnel: the chats on it go on.
type tgTalkBody struct {
	r     io.Reader
	left  int64
	short atomic.Bool
}

func (b *tgTalkBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.left -= int64(n)
	if err != nil && b.left > 0 {
		b.short.Store(true)
	}
	return n, err
}

func (t *hostTunnel) tgTalk(ctx context.Context, account string) (io.ReadWriteCloser, <-chan struct{}, string, error) {
	resp, code, err := t.tgTalkAsk(ctx, account, http.MethodGet, tgTalkPath, nil, nil, 0, true)
	if err != nil || code != "" {
		return nil, nil, code, err
	}
	stream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		resp.Body.Close()
		return nil, nil, "failed", nil
	}
	return stream, t.lost, "", nil
}

func (t *hostTunnel) tgTalkFile(ctx context.Context, account, name string) (io.ReadCloser, int64, string, error) {
	ask, _ := json.Marshal(map[string]string{"path": name})
	resp, code, err := t.tgTalkAsk(ctx, account, http.MethodPost, tgTalkFilePath, nil, bytes.NewReader(ask), int64(len(ask)), false)
	if err != nil || code != "" {
		return nil, 0, code, err
	}
	if resp.ContentLength < 0 {
		resp.Body.Close()
		return nil, 0, "failed", nil
	}
	return resp.Body, resp.ContentLength, "", nil
}

func (t *hostTunnel) tgTalkPut(ctx context.Context, account string, size int64, body io.Reader) (string, string, error) {
	resp, code, err := t.tgTalkAsk(ctx, account, http.MethodPost, tgTalkPutPath, url.Values{"size": {strconv.FormatInt(size, 10)}}, &tgTalkBody{r: body, left: size}, size, false)
	if err != nil || code != "" {
		return "", code, err
	}
	defer resp.Body.Close()
	var out struct {
		Path string `json:"path"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 8<<10)).Decode(&out) != nil || !tgTalkToken.MatchString(out.Path) {
		return "", "failed", nil
	}
	return out.Path, "", nil
}

// tgTalkRoadHere is the way to the primary, nil on the primary itself.
var tgTalkRoadHere = func() (road tgTalkRoad, done func(), code string) {
	if primaryIsPrimary() {
		return nil, func() {}, ""
	}
	addr := hostAtRead()
	if addr == "" {
		return nil, nil, "no-primary"
	}
	way, err := hostRoadFor(addr)
	if err != nil {
		return nil, nil, "unavailable"
	}
	road, ok := way.(tgTalkRoad)
	if !ok {
		way.Close()
		return nil, nil, "unavailable"
	}
	return road, way.Close, ""
}

// tgTalkLocal answers the Out! of this Mac: here on the primary, through the
// tunnel to it on a member.
func tgTalkLocal(c net.Conn, r *bufio.Reader, ask putAsk) {
	fail := func(code string) {
		putAnswer(c, map[string]any{"ok": false, "error": code})
		c.Close()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	road, done, code := tgTalkRoadHere()
	if code != "" {
		fail(code)
		return
	}
	defer done()
	switch ask.Op {
	case tgTalkOp:
		if road == nil {
			k, code := tgTalkJoin(ctx, ask.Account)
			if code != "" {
				fail(code)
				return
			}
			if putAnswer(c, map[string]any{"ok": true}) != nil {
				k.leave()
				c.Close()
				return
			}
			k.stream(c, bufio.NewReaderSize(r, 64<<10), nil)
			return
		}
		patience := time.AfterFunc(tgFirstWait, cancel)
		stream, lost, code, err := road.tgTalk(ctx, ask.Account)
		patience.Stop()
		if err != nil {
			fail("unreachable")
			return
		}
		if code != "" {
			fail(code)
			return
		}
		if putAnswer(c, map[string]any{"ok": true}) != nil {
			stream.Close()
			c.Close()
			return
		}
		tgTalkPump(c, r, stream, lost)
	case tgTalkFileOp:
		defer c.Close()
		var body io.ReadCloser
		var size int64
		var code string
		if road == nil {
			var f *os.File
			if f, size, code = tgTalkOpen(ask.Account, ask.Path); code == "" {
				body = f
			}
		} else {
			patience := time.AfterFunc(tgFirstWait, cancel)
			var err error
			body, size, code, err = road.tgTalkFile(ctx, ask.Account, ask.Path)
			patience.Stop()
			if err != nil {
				code = "unreachable"
			}
		}
		if code != "" {
			fail(code)
			return
		}
		defer body.Close()
		if putAnswer(c, map[string]any{"ok": true, "size": size}) != nil {
			return
		}
		watch := newTgTalkWatch(2*hostIdle, func() { cancel(); c.Close() })
		defer watch.end()
		io.CopyN(c, &tgTalkSeen{r: body, watch: watch}, size)
	case tgTalkPutOp:
		defer c.Close()
		if ask.Size <= 0 || ask.Size > tgTalkFileMax {
			fail("too-large")
			return
		}
		if putAnswer(c, map[string]any{"ok": true, "send": true}) != nil {
			return
		}
		var token, code string
		feed := &hostFeed{r: io.LimitReader(r, ask.Size), c: c}
		if road == nil {
			token, code = tgTalkAccept(ask.Account, ask.Size, feed, nil)
		} else {
			watch := newTgTalkWatch(2*hostIdle, cancel)
			defer watch.end()
			var err error
			token, code, err = road.tgTalkPut(ctx, ask.Account, ask.Size, &tgTalkSeen{r: feed, watch: watch})
			if err != nil {
				code = "unreachable"
			}
		}
		c.SetReadDeadline(time.Time{})
		if code != "" {
			fail(code)
			return
		}
		putAnswer(c, map[string]any{"ok": true, "path": token})
	}
}

// tgTalkPump joins this Mac's Out! and the primary's stream until either
// ends, the tunnel is given up, or the primary has said nothing for too long:
// a tunnel that has died does not say so.
func tgTalkPump(c net.Conn, r io.Reader, stream io.ReadWriteCloser, lost <-chan struct{}) {
	var once sync.Once
	over := make(chan struct{})
	end := func() { once.Do(func() { close(over); stream.Close(); c.Close() }) }
	defer end()
	watch := newTgTalkWatch(tgTalkQuiet.get(), end)
	defer watch.end()
	go func() {
		defer end()
		select {
		case <-lost:
		case <-over:
		}
	}()
	go func() {
		defer end()
		io.Copy(stream, r)
	}()
	io.Copy(c, &tgTalkSeen{r: stream, watch: watch})
}

// tgTalkWatch ends what has been silent for too long.
type tgTalkWatch struct {
	last atomic.Int64
	done chan struct{}
}

func newTgTalkWatch(most time.Duration, stop func()) *tgTalkWatch {
	w := &tgTalkWatch{done: make(chan struct{})}
	w.seen()
	go func() {
		t := time.NewTicker(most / 8)
		defer t.Stop()
		for {
			select {
			case <-w.done:
				return
			case <-t.C:
				if time.Since(time.Unix(0, w.last.Load())) > most {
					stop()
					return
				}
			}
		}
	}()
	return w
}

func (w *tgTalkWatch) seen() { w.last.Store(time.Now().UnixNano()) }
func (w *tgTalkWatch) end()  { close(w.done) }

type tgTalkSeen struct {
	r     io.Reader
	watch *tgTalkWatch
}

func (s *tgTalkSeen) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if n > 0 {
		s.watch.seen()
	}
	return n, err
}
