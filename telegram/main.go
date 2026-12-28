// subnsub-telegram — the Shelf's way into Telegram.
//
// out, the Mac app, keeps a Shelf of files, images and text. With "Back Up
// to Telegram" on in its Shelf settings, the owner's primary helper
// (helper/go/telegram.go) runs this program and hands it each item, which it
// sends to Saved Messages, the chat with oneself, or to the one chat the owner
// chose instead. It is also the client behind Out!'s Telegram chats (talk.go).
// It is a Telegram client of the owner's own: the owner's own api_id and
// api_hash, from my.telegram.org, and the owner's own account, logged in by
// QR or phone. A backup goes nowhere else. When the owner opens the choice it
// lists the account's chats by name (chats.go). It keeps no message on disk.
//
// It is a program of its own, which the primary helper downloads only when
// the owner turns this on (user 2026-12-10), so the helper itself stays as
// small as it was, and this program's dependencies are not the helper's.
//
// PROTOCOL: one JSON object per line on stdin, one per line on stdout. Each
// request carries an id its answer repeats; events carry none.
//
//	{"id":1,"op":"status"}                    → {"id":1,"ok":true,"state":"signed-out|qr|code|password|signed-in","name":"…"}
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
//	{"id":8,"op":"phone","phone":"…"}         → starts phone login instead of QR
//	    {"event":"code","delivery":"app|sms|email|call|other","resend_at":<unix seconds, 0 if unavailable>}
//	{"id":9,"op":"code","code":"…"}           → submit the phone or email code
//	{"id":10,"op":"resend"}                   → another code event if Telegram allows it
//	{"id":11,"op":"stop","item":"…"}          → cancel a pending text or file
//	    {"event":"progress","item":"…","progress":0..100} during file upload
//	{"id":13,"op":"take","message":N,"path":"…","item":"…"} → the file in that message written to path: {"id":13,"ok":true,"size":…},
//	    with progress events as above; "missing" when the message or its file is not there
//	{"id":14,"op":"unsend","messages":[N,…],"item":"…"}     → those messages deleted for everyone in the chat; with
//	    "size":S, the one message named, and only while it holds a file of S bytes: "missing" otherwise
//	{"id":15,"op":"look","messages":[N,…],"item":"…"}       → {"id":15,"ok":true,"found":[{"message":N,"size":S}]}: those of
//	    at most 100 that are still there, with the length of the file in each, -1 for none
//	{"id":12,"op":"chats","query":"…"}        → {"id":12,"ok":true,"chats":[{"id","name","username","kind","hash"}]}
//	    the chats this account can send to whose name matches, the latest first
//
// "text", "file", "take", "unsend" and "look" take "chat":{"id":"…","hash":"…"}, as listed, and go to
// Saved Messages without it. "stop" ends a "take", an "unsend" or a "look" too.
//
// Both signed-in responses carry account (decimal string), name, username,
// masked phone and, with a profile photo, photo (its ID) and avatar (base64
// JPEG), a tiny placeholder. The photo at 160 pixels follows on its own:
//
//	{"event":"avatar","account":"…","photo":"…","avatar":"…"}
//
// Send replies include message_id (first part for split text, 0 if Telegram
// supplied no ID).
//
// "item" is the Shelf item's id: one asked for again while it is being sent
// waits for that send, and one sent already (or the parts of a text sent
// already) is not sent again, for as long as this program runs. The helper
// keeps the record across runs.
//
// A refusal is {"id":N,"ok":false,"error":"<code>"}; only fixed codes
// cross the pipe, never RPC errors. stdin closing ends the program.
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
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"

	"github.com/gotd/td/session"
	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/auth"
	"github.com/gotd/td/telegram/dcs"
	"github.com/gotd/td/telegram/message"
	"github.com/gotd/td/telegram/message/unpack"
	"github.com/gotd/td/telegram/uploader"
	"github.com/gotd/td/tg"
	"github.com/gotd/td/tgerr"
	"golang.org/x/net/proxy"
)

// version is the helper's own, set when it is built (-X main.version=…):
// the helper downloads the build of its own version.
var version = "dev"

const (
	// Bound the whole QR or phone login, including any 2FA wait.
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
	Phone    string `json:"phone,omitempty"`
	Code     string `json:"code,omitempty"`
	Password string `json:"password,omitempty"`
	Item     string `json:"item,omitempty"`
	Chat     *chat  `json:"chat,omitempty"`
	Query    string `json:"query,omitempty"`
	Size     int64  `json:"size,omitempty"`
	talkAsk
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

func (o *writer) reply(id int64, code string) {
	v := map[string]any{"id": id, "ok": code == ""}
	if code != "" {
		v["error"] = code
	}
	o.send(v)
}

func main() {
	dir := flag.String("dir", "", "the helper's directory for Telegram")
	chats := flag.Bool("chat", false, "be the client behind Out!'s Telegram chats on this Mac alone")
	carried := flag.Bool("talk", false, "serve Out!'s Telegram chats as well, for the helper that runs this")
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
	s := newShelf(*dir, keys, &writer{w: bufio.NewWriter(os.Stdout)}, *chats, *carried)
	if err := s.run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "subnsub-telegram:", errCode(err))
		os.Exit(1)
	}
}

type shelf struct {
	dir    string
	out    *writer
	client *telegram.Client
	disp   tg.UpdateDispatcher

	mu         sync.Mutex
	login      *loginAttempt
	epoch      uint64 // Invalidates status reads begun before login/cancel/logout.
	loggingOut bool
	queue      []*transfer
	sent       sentItems // Accessed by one sender at a time, replaced on logout.
	// take and unsend under way, by item (pack.go).
	packs map[string]context.CancelFunc

	talk *talk // With --chat or --talk only.

	picMu   sync.Mutex
	picUser int64
	picID   int64
	picData string

	listing sync.Mutex // Held while the chats are read, never with mu.
	list    []chat
	listed  time.Time
}

// The items remembered as sent, at most; past it the record starts again.
const sentMax = 10000

func newShelf(dir string, keys appKeys, out *writer, chats, carried bool) *shelf {
	s := &shelf{dir: dir, out: out, disp: tg.NewUpdateDispatcher(), sent: sentItems{}, packs: map[string]context.CancelFunc{}}
	options := telegram.Options{
		SessionStorage: &session.FileStorage{Path: filepath.Join(dir, "session.json")},
		UpdateHandler:  s.disp,
		// What the account's list of devices shows for this session.
		Device: telegram.DeviceConfig{
			DeviceModel:   "subnsub-helper",
			SystemVersion: runtime.GOOS + "/" + runtime.GOARCH,
			AppVersion:    "out Shelf " + version,
		},
	}
	if chats {
		options.Device.DeviceModel, options.Device.AppVersion = "Out!", version
		// Out! gives the Mac's own SOCKS proxy in ALL_PROXY; without one this dials as before.
		options.Resolver = dcs.Plain(dcs.PlainOptions{Dial: proxy.Dial})
	}
	if chats || carried {
		s.talk = newTalk(s, carried)
		s.talk.options(&options)
	}
	s.client = telegram.NewClient(keys.ID, keys.Hash, options)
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
				s.handle(ctx, r)
			}
		}
	})
}

// Admit requests in input order so cancel/stop cannot overtake the request
// they refer to. Only the RPCs run asynchronously. Never hold mu across one.
func (s *shelf) handle(ctx context.Context, r request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loggingOut {
		s.out.reply(r.ID, "busy")
		return
	}
	switch r.Op {
	case "status":
		if a := s.login; a != nil {
			s.out.send(map[string]any{"id": r.ID, "ok": true, "state": a.wait})
			return
		}
		go s.status(ctx, r.ID, s.epoch)
	case "login", "phone", "code", "resend", "password":
		s.loginInput(ctx, r)
	case "cancel":
		s.endLogin()
		s.out.reply(r.ID, "")
	case "logout":
		s.endLogin()
		s.loggingOut = true
		s.stop("")
		go func() {
			// gotd logs out all used DCs and stops persisting the session.
			_, err := s.client.LogOut(ctx)
			if err == nil {
				if e := os.Remove(filepath.Join(s.dir, "session.json")); e != nil && !errors.Is(e, os.ErrNotExist) {
					err = e
				}
			}
			s.forgetChats()
			s.picMu.Lock()
			s.picUser, s.picID, s.picData = 0, 0, ""
			s.picMu.Unlock()
			s.mu.Lock()
			defer s.mu.Unlock()
			s.sent = sentItems{}
			s.loggingOut = false
			s.out.reply(r.ID, errCode(err))
		}()
	case "text", "file":
		if (r.Op == "text" && strings.TrimSpace(r.Text) == "") || (r.Op == "file" && (r.Path == "" || r.Name == "")) {
			s.out.reply(r.ID, "bad-args")
			return
		}
		if _, ok := r.Chat.peer(); !ok {
			s.out.reply(r.ID, "bad-args")
			return
		}
		s.enqueue(ctx, r)
	case "take", "unsend", "look":
		_, ok := r.Chat.peer()
		if !ok || r.Item == "" || s.packs[r.Item] != nil || (r.Op == "take" && (r.Message <= 0 || r.Path == "")) ||
			(r.Op != "take" && len(r.Messages) == 0) || (r.Op == "look" && len(r.Messages) > packLookMax) {
			s.out.reply(r.ID, "bad-args")
			return
		}
		s.pack(ctx, r)
	case "chats":
		go s.chats(ctx, r)
	case "talk":
		if s.talk == nil || !s.talk.carried {
			s.out.reply(r.ID, "bad-args")
			return
		}
		s.talk.turn(ctx, r)
	case "stop":
		if r.Item == "" {
			s.out.reply(r.ID, "bad-args")
			return
		}
		s.stop(r.Item)
		if s.talk != nil {
			s.talk.stop(r.Item)
		}
		s.out.reply(r.ID, "")
	default:
		if s.talk != nil && s.talk.takes(ctx, r) {
			return
		}
		s.out.reply(r.ID, "bad-args")
	}
}

func (s *shelf) status(ctx context.Context, id int64, epoch uint64) {
	st, err := s.client.Auth().Status(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case epoch != s.epoch:
		s.out.reply(id, "cancelled")
	case err != nil:
		s.out.reply(id, errCode(err))
	case st.Authorized && st.User != nil:
		v := profile(st.User)
		v["id"], v["ok"], v["state"] = id, true, "signed-in"
		s.out.send(v)
		go s.picture(ctx, st.User)
		if s.talk != nil && !s.talk.carried {
			s.talk.start(ctx, st.User, 0)
		}
	default:
		s.out.send(map[string]any{"id": id, "ok": true, "state": "signed-out"})
	}
}

type transfer struct {
	r      request
	ids    []int64
	ctx    context.Context
	cancel context.CancelFunc
}

// queue[0] is the only active sender. Duplicates share its result (including
// a cancellation); a queued item can be stopped without waiting for it.
func (s *shelf) enqueue(ctx context.Context, r request) {
	for _, job := range s.queue {
		if r.Item != "" && job.r.key() == r.key() && job.ctx.Err() == nil {
			job.ids = append(job.ids, r.ID)
			return
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	job := &transfer{r: r, ids: []int64{r.ID}, ctx: ctx, cancel: cancel}
	s.queue = append(s.queue, job)
	if len(s.queue) == 1 {
		go s.send(job, s.sent)
	}
}

// An empty item is internal: logout stops everything in this session.
func (s *shelf) stop(item string) {
	for id, cancel := range s.packs {
		if item == "" || id == item {
			cancel()
		}
	}
	for i := len(s.queue) - 1; i >= 0; i-- {
		job := s.queue[i]
		if item != "" && job.r.Item != item {
			continue
		}
		job.cancel()
		if i != 0 {
			s.queue = slices.Delete(s.queue, i, i+1)
			for _, id := range job.ids {
				s.out.reply(id, "cancelled")
			}
		}
	}
}

type receipt struct {
	parts     int
	messageID int // Link to the beginning of a split text, even after retry.
}

type sentItems map[string]receipt

func (sent sentItems) note(item string, rec receipt) {
	if item == "" || rec.parts == 0 {
		return
	}
	if _, exists := sent[item]; !exists && len(sent) >= sentMax {
		clear(sent)
	}
	sent[item] = rec
}

func (s *shelf) send(job *transfer, sent sentItems) {
	r, ctx := job.r, job.ctx
	rec := sent[r.key()]
	err := ctx.Err()
	if err == nil {
		if r.Op == "text" {
			err = s.sendText(ctx, r, &rec)
		} else if rec.parts == 0 {
			rec, err = s.sendFile(ctx, r)
		}
		sent.note(r.key(), rec)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	job.cancel()
	for _, id := range job.ids {
		if err != nil {
			s.out.reply(id, errCode(err))
		} else {
			s.out.send(map[string]any{"id": id, "ok": true, "message_id": rec.messageID})
		}
	}
	s.queue = slices.Delete(s.queue, 0, 1)
	if len(s.queue) != 0 {
		go s.send(s.queue[0], s.sent)
	}
}

// Prefer Telegram's explicit random_id mapping. Short sent messages and
// updateNewMessage are also common. An unrecognized successful response
// must not cause another send just because no deep link was available.
func messageID(updates tg.UpdatesClass) int {
	var list []tg.UpdateClass
	switch v := updates.(type) {
	case *tg.Updates:
		list = v.Updates
	case *tg.UpdatesCombined:
		list = v.Updates
	case *tg.UpdateShort:
		list = []tg.UpdateClass{v.Update}
	}
	for _, u := range list {
		if m, ok := u.(*tg.UpdateMessageID); ok {
			return m.ID
		}
	}
	id, _ := unpack.MessageID(updates, nil)
	return id
}

// sendText sends only the parts not acknowledged yet.
func (s *shelf) sendText(ctx context.Context, r request, rec *receipt) error {
	to, _ := r.Chat.peer()
	parts := pieces(r.Text, messageMax)
	sender := message.NewSender(s.client.API())
	for i := rec.parts; i < len(parts); i++ {
		var updates tg.UpdatesClass
		err := retry(ctx, func() (err error) {
			updates, err = sender.To(to).Text(ctx, parts[i])
			return err
		})
		if err != nil {
			return err
		}
		if rec.messageID == 0 {
			rec.messageID = messageID(updates)
		}
		rec.parts++
	}
	return nil
}

type uploadProgress struct {
	item string
	out  *writer
	mu   sync.Mutex // gotd confirms file parts concurrently and out of order.
	last int
	at   time.Time
}

func (p *uploadProgress) report(percent int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.at.IsZero() && (percent <= p.last || (percent < 100 && time.Since(p.at) < 250*time.Millisecond)) {
		return
	}
	p.last, p.at = percent, time.Now()
	p.out.send(map[string]any{"event": "progress", "item": p.item, "progress": percent})
}

func (p *uploadProgress) Chunk(ctx context.Context, state uploader.ProgressState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if state.Total > 0 && state.Uploaded > 0 {
		// Keep 100 for the message acknowledgment, not just the last part.
		p.report(min(99, int(100*state.Uploaded/state.Total)))
	}
	return nil
}

// Send as a document: a picture keeps every pixel, as the Shelf has it.
func (s *shelf) sendFile(ctx context.Context, r request) (receipt, error) {
	progress := &uploadProgress{item: r.Item, out: s.out}
	progress.report(0)
	up := uploader.NewUploader(s.client.API()).WithProgress(progress)
	var file tg.InputFileClass
	err := retry(ctx, func() (err error) {
		file, err = up.FromPath(ctx, r.Path)
		return err
	})
	if err != nil {
		return receipt{}, err
	}
	kind := mime.TypeByExtension(strings.ToLower(filepath.Ext(r.Name)))
	if kind == "" {
		kind = "application/octet-stream"
	}
	to, _ := r.Chat.peer()
	sender := message.NewSender(s.client.API()).WithUploader(up)
	var updates tg.UpdatesClass
	err = retry(ctx, func() (err error) {
		updates, err = sender.To(to).Media(ctx, message.UploadedDocument(file).Filename(r.Name).MIME(kind).ForceFile(true))
		return err
	})
	if err != nil {
		return receipt{}, err
	}
	progress.report(100)
	return receipt{parts: 1, messageID: messageID(updates)}, nil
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
		if err := ctx.Err(); err != nil {
			return err
		}
		err = do()
		d, flood := tgerr.AsFloodWait(err)
		if i == tries-1 || !flood || d > floodMax {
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
	case tgerr.Is(err, "API_ID_INVALID", "API_ID_PUBLISHED_FLOOD", "CONNECTION_API_ID_INVALID"):
		return "bad-app"
	case errors.Is(err, auth.ErrPasswordInvalid), tgerr.Is(err, "PASSWORD_HASH_INVALID"):
		return "wrong-password"
	case tgerr.Is(err, "PHONE_NUMBER_INVALID", "PHONE_NUMBER_BANNED", "PHONE_NUMBER_UNOCCUPIED", "PHONE_NUMBER_APP_SIGNUP_FORBIDDEN"):
		return "bad-phone"
	case tgerr.Is(err, "PHONE_CODE_INVALID", "PHONE_CODE_EMPTY", "EMAIL_CODE_INVALID", "CODE_INVALID"):
		return "bad-code"
	case tgerr.Is(err, "PHONE_CODE_EXPIRED", "PHONE_CODE_HASH_EMPTY", "EMAIL_CODE_EXPIRED", "CODE_EXPIRED", "EMAIL_VERIFY_EXPIRED"):
		return "code-expired"
	case errors.Is(err, auth.ErrCannotResend), tgerr.Is(err, "SEND_CODE_UNAVAILABLE", "SMS_CODE_CREATE_FAILED", "EMAIL_INSTALL_MISSING"):
		return "no-delivery"
	case tgerr.Is(err, "CHAT_WRITE_FORBIDDEN", "CHAT_ADMIN_REQUIRED", "CHAT_RESTRICTED", "CHAT_GUEST_SEND_FORBIDDEN", "CHAT_ID_INVALID",
		"CHAT_SEND_PLAIN_FORBIDDEN", "CHAT_SEND_MEDIA_FORBIDDEN", "CHAT_SEND_DOCS_FORBIDDEN", "CHANNEL_PRIVATE", "CHANNEL_INVALID",
		"PEER_ID_INVALID", "USER_ID_INVALID", "INPUT_USER_DEACTIVATED", "USER_IS_BLOCKED", "YOU_BLOCKED_USER", "USER_BANNED_IN_CHANNEL",
		"PRIVACY_PREMIUM_REQUIRED", "ALLOW_PAYMENT_REQUIRED", "TOPIC_CLOSED"):
		return "no-chat"
	case tgerr.Is(err, "FILE_TOO_BIG", "FILE_PARTS_INVALID", "FILE_PART_TOO_BIG"):
		return "too-large"
	case tgerr.IsCode(err, 420), tgerr.Is(err, "PHONE_NUMBER_FLOOD", "PHONE_PASSWORD_FLOOD", "PEER_FLOOD", "FLOOD_WAIT", "FLOOD_PREMIUM_WAIT"):
		return "flood"
	case auth.IsUnauthorized(err):
		return "signed-out"
	}
	return "failed"
}
