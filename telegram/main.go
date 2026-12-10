// subnsub-telegram — the Shelf's way into Telegram's Saved Messages.
//
// out, the Mac app, keeps a Shelf of files, images and text. With "Save to
// Telegram" on in its Shelf settings, the owner's primary helper
// (helper/go/telegram.go) runs this program and hands it each item, which it
// sends to the chat with oneself: Telegram's Saved Messages. It is a Telegram
// client of the owner's own — the owner's own api_id and api_hash, from
// my.telegram.org, and the owner's own account, logged in by scanning a QR
// code with Telegram on their phone. It sends to Saved Messages and asks
// nothing else of the account: it reads no chat, no contact, no other dialog.
//
// It is a program of its own, which the primary helper downloads only when
// the owner turns this on (user 2026-12-10), so the helper itself stays as
// small as it was, and this program's dependencies are not the helper's.
//
// PROTOCOL: one JSON object per line on stdin, one per line on stdout. Each
// request carries an id its answer repeats; events carry none.
//
//	{"id":1,"op":"status"}                    → {"id":1,"ok":true,"state":"signed-out|qr|password|signed-in","name":"…"}
//	{"id":2,"op":"login"}                     → {"id":2,"ok":true}, then events:
//	    {"event":"qr","url":"tg://login?token=…","expires":<unix seconds>}  (again whenever it is renewed)
//	    {"event":"password","hint":"…"}       the account has a cloud password
//	    {"event":"signed-in","name":"…"}
//	    {"event":"login-failed","error":"<code>"}
//	{"id":3,"op":"password","password":"…"}  → {"id":3,"ok":true} | {"ok":false,"error":"wrong-password"}
//	{"id":4,"op":"cancel"}                    → the login under way ends
//	{"id":5,"op":"logout"}                    → the session ended at Telegram, its file removed
//	{"id":6,"op":"text","text":"…","item":"…"}           → sent as messages of at most 4096 characters each
//	{"id":7,"op":"file","path":"…","name":"…","item":"…"} → sent as a file under that name, never compressed
//
// "item" is the Shelf item's id: one asked for again while it is being sent
// waits for that send, and one sent already (or the parts of a text sent
// already) is not sent again, for as long as this program runs. The helper
// keeps the record across runs.
//
// A refusal is {"id":N,"ok":false,"error":"<code>"}: signed-out, busy,
// no-login, wrong-password, flood, cancelled, bad-args, failed. stdin closing
// (the helper is gone) ends the program.
//
// FILES, in --dir (the helper's, 0700): app.json, {"api_id","api_hash"},
// written by the helper; session.json, this program's, 0600 — the login. The
// helper removes the whole directory when the owner turns this off.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"mime"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"

	"github.com/gotd/td/session"
	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/auth"
	"github.com/gotd/td/telegram/auth/qrlogin"
	"github.com/gotd/td/telegram/message"
	"github.com/gotd/td/telegram/uploader"
	"github.com/gotd/td/tg"
	"github.com/gotd/td/tgerr"
)

// version is the helper's own, set when it is built (-X main.version=…):
// the helper downloads the build of its own version.
var version = "dev"

const (
	// A QR code not scanned in this long is given up.
	loginWait = 10 * time.Minute
	// The most UTF-16 code units Telegram takes in one message.
	messageMax = 4096
	// A FLOOD_WAIT longer than this is not waited out: the helper is told.
	floodMax = 5 * time.Minute
	// Tries of one request in all, FLOOD_WAITs between them included.
	tries = 3
)

type appKeys struct {
	ID   int    `json:"api_id"`
	Hash string `json:"api_hash"`
}

type request struct {
	ID       int64  `json:"id"`
	Op       string `json:"op"`
	Text     string `json:"text,omitempty"`
	Path     string `json:"path,omitempty"`
	Name     string `json:"name,omitempty"`
	Password string `json:"password,omitempty"`
	Item     string `json:"item,omitempty"`
}

// writer puts one JSON line at a time on stdout.
type writer struct {
	mu sync.Mutex
	w  *bufio.Writer
}

func (o *writer) send(v map[string]any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.w.Write(append(b, '\n'))
	o.w.Flush()
}

func main() {
	dir := flag.String("dir", "", "the helper's directory for Telegram")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if *dir == "" {
		fmt.Fprintln(os.Stderr, "subnsub-telegram: --dir is required")
		os.Exit(2)
	}
	var keys appKeys
	b, err := os.ReadFile(filepath.Join(*dir, "app.json"))
	if err != nil || json.Unmarshal(b, &keys) != nil || keys.ID <= 0 || keys.Hash == "" {
		fmt.Fprintln(os.Stderr, "subnsub-telegram: app.json holds no api_id and api_hash")
		os.Exit(3)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s := newShelf(*dir, keys, &writer{w: bufio.NewWriter(os.Stdout)})
	if err := s.run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "subnsub-telegram:", err)
		os.Exit(1)
	}
}

type shelf struct {
	dir    string
	keys   appKeys
	out    *writer
	client *telegram.Client
	disp   tg.UpdateDispatcher

	mu sync.Mutex
	// The QR login under way, and whether it waits for the cloud password.
	login    context.CancelFunc
	password bool
	// Moved on by every login started or ended: a login that ended does
	// not speak for the one after it.
	attempt int
	// One item at a time: Saved Messages keeps the order the Shelf had, and
	// Telegram's limits are met by one sender.
	sending sync.Mutex
	// Per Shelf item, how many of its messages are in Saved Messages (a
	// file is one), under sending.
	sent map[string]int
}

// The items remembered as sent, at most; past it the record starts again.
const sentMax = 10000

func newShelf(dir string, keys appKeys, out *writer) *shelf {
	s := &shelf{dir: dir, keys: keys, out: out, disp: tg.NewUpdateDispatcher(), sent: map[string]int{}}
	s.client = telegram.NewClient(keys.ID, keys.Hash, telegram.Options{
		SessionStorage: &session.FileStorage{Path: filepath.Join(dir, "session.json")},
		UpdateHandler:  s.disp,
		// What the account's list of devices shows for this session.
		Device: telegram.DeviceConfig{
			DeviceModel:   "subnsub-helper",
			SystemVersion: runtime.GOOS + "/" + runtime.GOARCH,
			AppVersion:    "out Shelf " + version,
		},
	})
	return s
}

func (s *shelf) run(ctx context.Context) error {
	lines := make(chan request)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(os.Stdin)
		// A text item comes whole on its line: the helper keeps one under
		// 1 MB, which JSON's escapes make at most six times as long.
		sc.Buffer(make([]byte, 64<<10), 8<<20)
		for sc.Scan() {
			var r request
			if json.Unmarshal(sc.Bytes(), &r) != nil {
				s.out.send(map[string]any{"ok": false, "error": "bad-args"})
				continue
			}
			select {
			case lines <- r:
			case <-ctx.Done():
				return
			}
		}
	}()
	return s.client.Run(ctx, func(ctx context.Context) error {
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case r, ok := <-lines:
				if !ok {
					// The helper is gone.
					return nil
				}
				go s.handle(ctx, r)
			}
		}
	})
}

func (s *shelf) handle(ctx context.Context, r request) {
	reply := func(v map[string]any) {
		v["id"] = r.ID
		s.out.send(v)
	}
	fail := func(code string) { reply(map[string]any{"ok": false, "error": code}) }
	switch r.Op {
	case "status":
		st, err := s.client.Auth().Status(ctx)
		if err != nil {
			fail(errCode(err))
			return
		}
		if st.Authorized && st.User != nil {
			reply(map[string]any{"ok": true, "state": "signed-in", "name": userName(st.User)})
			return
		}
		reply(map[string]any{"ok": true, "state": s.loginState()})
	case "login":
		if !s.startLogin(ctx) {
			fail("busy")
			return
		}
		reply(map[string]any{"ok": true})
	case "password":
		s.mu.Lock()
		waiting := s.password
		s.mu.Unlock()
		if !waiting {
			fail("no-login")
			return
		}
		if r.Password == "" {
			fail("bad-args")
			return
		}
		_, err := s.client.Auth().Password(ctx, r.Password)
		if err != nil {
			if errors.Is(err, auth.ErrPasswordInvalid) || tgerr.Is(err, "PASSWORD_HASH_INVALID") {
				fail("wrong-password")
				return
			}
			fail(errCode(err))
			return
		}
		s.mu.Lock()
		s.password = false
		s.mu.Unlock()
		s.signedIn(ctx)
		reply(map[string]any{"ok": true})
	case "cancel":
		s.endLogin()
		reply(map[string]any{"ok": true})
	case "logout":
		s.endLogin()
		// Ended at Telegram too, so the session is gone from the account's
		// devices, not only from this disk. One Telegram no longer knows is
		// ended already.
		if _, err := s.client.API().AuthLogOut(ctx); err != nil && !auth.IsUnauthorized(err) {
			fail(errCode(err))
			return
		}
		os.Remove(filepath.Join(s.dir, "session.json"))
		reply(map[string]any{"ok": true})
	case "text":
		if strings.TrimSpace(r.Text) == "" {
			fail("bad-args")
			return
		}
		s.sending.Lock()
		err := s.sendText(ctx, r.Item, r.Text)
		s.sending.Unlock()
		if err != nil {
			fail(errCode(err))
			return
		}
		reply(map[string]any{"ok": true})
	case "file":
		if r.Path == "" || r.Name == "" {
			fail("bad-args")
			return
		}
		s.sending.Lock()
		err := s.sendFile(ctx, r.Item, r.Path, r.Name)
		s.sending.Unlock()
		if err != nil {
			fail(errCode(err))
			return
		}
		reply(map[string]any{"ok": true})
	default:
		fail("bad-args")
	}
}

func (s *shelf) loginState() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.password:
		return "password"
	case s.login != nil:
		return "qr"
	}
	return "signed-out"
}

// startLogin shows QR codes until one is scanned, the login is cancelled or
// loginWait passes. False while one is under way already.
func (s *shelf) startLogin(ctx context.Context) bool {
	s.mu.Lock()
	if s.login != nil || s.password {
		s.mu.Unlock()
		return false
	}
	lctx, cancel := context.WithTimeout(ctx, loginWait)
	s.login = cancel
	s.attempt++
	attempt := s.attempt
	s.mu.Unlock()
	current := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.attempt == attempt
	}
	go func() {
		defer cancel()
		qr := qrlogin.NewQR(s.client.API(), s.keys.ID, s.keys.Hash, qrlogin.Options{Migrate: s.client.MigrateTo})
		_, err := qr.Auth(lctx, qrlogin.OnLoginToken(s.disp), func(_ context.Context, t qrlogin.Token) error {
			if current() {
				s.out.send(map[string]any{"event": "qr", "url": t.URL(), "expires": t.Expires().Unix()})
			}
			return nil
		})
		s.mu.Lock()
		if s.attempt != attempt {
			// Ended (endLogin) or followed by another: that one speaks.
			s.mu.Unlock()
			return
		}
		s.login = nil
		if err != nil && tgerr.Is(err, "SESSION_PASSWORD_NEEDED") {
			s.password = true
		}
		waiting := s.password
		s.mu.Unlock()
		switch {
		case err == nil:
			s.signedIn(ctx)
		case waiting:
			hint := ""
			if p, perr := s.client.API().AccountGetPassword(ctx); perr == nil {
				hint = p.Hint
			}
			s.out.send(map[string]any{"event": "password", "hint": hint})
		case lctx.Err() != nil:
			s.out.send(map[string]any{"event": "login-failed", "error": "cancelled"})
		default:
			s.out.send(map[string]any{"event": "login-failed", "error": errCode(err)})
		}
	}()
	return true
}

// endLogin gives up a login under way, the QR codes and the wait for the
// password alike.
func (s *shelf) endLogin() {
	s.mu.Lock()
	cancel := s.login
	s.login = nil
	s.password = false
	s.attempt++
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *shelf) signedIn(ctx context.Context) {
	name := ""
	if u, err := s.client.Self(ctx); err == nil {
		name = userName(u)
	}
	s.out.send(map[string]any{"event": "signed-in", "name": name})
}

func userName(u *tg.User) string {
	name := strings.TrimSpace(u.FirstName + " " + u.LastName)
	if name == "" && u.Username != "" {
		name = "@" + u.Username
	}
	return name
}

// sendText sends the parts of a text not sent already. Under sending.
func (s *shelf) sendText(ctx context.Context, item, text string) error {
	sender := message.NewSender(s.client.API())
	parts := pieces(text, messageMax)
	for i := s.sentOf(item); i < len(parts); i++ {
		err := retry(ctx, func() error {
			_, err := sender.Self().Text(ctx, parts[i])
			return err
		})
		if err != nil {
			return err
		}
		s.note(item, i+1)
	}
	return nil
}

func (s *shelf) sentOf(item string) int {
	if item == "" {
		return 0
	}
	return s.sent[item]
}

func (s *shelf) note(item string, n int) {
	if item == "" {
		return
	}
	if len(s.sent) >= sentMax {
		s.sent = map[string]int{}
	}
	s.sent[item] = n
}

// sendFile sends the file at path as a document called name: a picture keeps
// every pixel, as the Shelf has it.
func (s *shelf) sendFile(ctx context.Context, item, path, name string) error {
	if s.sentOf(item) > 0 {
		return nil
	}
	up := uploader.NewUploader(s.client.API())
	var file tg.InputFileClass
	err := retry(ctx, func() (err error) {
		file, err = up.FromPath(ctx, path)
		return err
	})
	if err != nil {
		return err
	}
	kind := mime.TypeByExtension(strings.ToLower(filepath.Ext(name)))
	if kind == "" {
		kind = "application/octet-stream"
	}
	sender := message.NewSender(s.client.API()).WithUploader(up)
	err = retry(ctx, func() error {
		_, err := sender.Self().Media(ctx, message.UploadedDocument(file).Filename(name).MIME(kind).ForceFile(true))
		return err
	})
	if err == nil {
		s.note(item, 1)
	}
	return err
}

// pieces cuts text into parts of at most max UTF-16 code units, at the last
// line break in a part's second half where there is one; parts with nothing
// but white space are left out (Telegram refuses an empty message).
func pieces(text string, max int) []string {
	var parts []string
	runes := []rune(text)
	for len(runes) > 0 {
		end, units := 0, 0
		for end < len(runes) {
			n := utf16.RuneLen(runes[end])
			if n < 1 {
				n = 1
			}
			if units+n > max {
				break
			}
			units += n
			end++
		}
		if end == 0 {
			// A character longer than max on its own.
			end = 1
		}
		if end < len(runes) {
			for i := end - 1; i > end/2; i-- {
				if runes[i] == '\n' {
					end = i + 1
					break
				}
			}
		}
		if part := string(runes[:end]); strings.TrimSpace(part) != "" {
			parts = append(parts, part)
		}
		runes = runes[end:]
	}
	return parts
}

// retry runs do again after a FLOOD_WAIT Telegram asks to be waited out, up to
// floodMax; anything else is answered at once.
func retry(ctx context.Context, do func() error) error {
	var err error
	for i := 0; i < tries; i++ {
		err = do()
		d, flood := tgerr.AsFloodWait(err)
		if !flood || d > floodMax {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d + time.Second):
		}
	}
	return err
}

// errCode is what the helper is told: a code, never the account's details.
func errCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "cancelled"
	case auth.IsUnauthorized(err):
		return "signed-out"
	}
	if _, flood := tgerr.AsFloodWait(err); flood {
		return "flood"
	}
	if e, ok := tgerr.As(err); ok && e.Type != "" {
		// Telegram's own code (FILE_PARTS_INVALID, PEER_FLOOD, …), for the
		// helper's log: it carries nothing of the account.
		return "failed:" + e.Type
	}
	return "failed"
}
