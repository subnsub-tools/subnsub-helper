package main

// Telegram chats in Out! (user 2026-12-12). With --talk, as the primary helper
// runs it, this one client sends the backups and serves the chats of every Mac,
// on the one sign-in: the helper (telegram_talk.go there) asks "talk" while an
// Out! is here, and until then nothing is listened to or kept. With --chat it is
// the client of the Mac itself, signed in there and speaking to no helper, for
// someone without a primary helper: Out! starts it, with the user's own api_id
// and api_hash in app.json.
// Private chats and groups; channels, which would need Telegram's
// sponsored messages, are left out. Messages stay in memory here and in Out!;
// only pictures and files are kept, in --dir/cache.
//
// PROTOCOL, on top of main.go's. A chat is named by its ID alone (user-…,
// group-… or channel-…); this program holds the access hashes.
//
//	talk    {"on":bool}                    → what "status" says of the account (--talk); off, all is forgotten
//	dialogs {"more":bool}                  → {"dialogs":[…],"more":bool}, pages of the chats, the latest first
//	history {"chat","before","limit"}      → {"messages":[…],"more":bool}, the newest first
//	find    {"query"}                      → {"chats":[…],"messages":[…]}, people, groups and messages
//	findin  {"chat","query","before"}      → {"messages":[…],"more":bool}
//	members {"chat","query"}               → {"members":[…]}, group participants matching query
//	say     {"chat","text","reply","item"} → {"message_id","date"}; item is Telegram's random_id, so
//	share   {"chat","path","name","text","reply","item","photo","w","h","seconds"}   none is sent twice
//	edit    {"chat","message","text"}      delete {"chat","messages":[…],"all":bool}
//	react   {"chat","message","emoji"}     forward {"chat","to","message","item"}
//	read    {"chat","message"}             heard {"chat","message"}
//	unread  {"chat","on":bool}             pin {"chat","on":bool}
//	mute    {"chat","on":bool}             archive {"chat","on":bool}
//	typing  {"chat"}                       online {"on":bool}
//	fetch   {"chat","message","big":bool}  → {"path"}; big is the file itself, with progress events
//	face    {"chat"}                       → {"path"}, the chat's picture
//
//	events: avatar, message, edited, deleted, read, typing, presence, reactions, muted, link, reload

import (
	"context"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/updates"
	"github.com/gotd/td/telegram/updates/hook"
	"github.com/gotd/td/tg"
)

const (
	dialogPage  = 100
	historyMost = 100
	// Messages remembered for replies to them, and files that can be fetched.
	talkRemember = 20000
)

// talkAsk is what only the chats ask for (request).
type talkAsk struct {
	Message  int           `json:"message,omitempty"`
	Messages []int         `json:"messages,omitempty"`
	Before   int           `json:"before,omitempty"`
	Limit    int           `json:"limit,omitempty"`
	Reply    int           `json:"reply,omitempty"`
	More     bool          `json:"more,omitempty"`
	All      bool          `json:"all,omitempty"`
	On       bool          `json:"on,omitempty"`
	Big      bool          `json:"big,omitempty"`
	Photo    bool          `json:"photo,omitempty"`
	W        int           `json:"w,omitempty"`
	H        int           `json:"h,omitempty"`
	Seconds  int           `json:"seconds,omitempty"`
	Thumb    string        `json:"thumb,omitempty"`
	To       string        `json:"to,omitempty"`
	Emoji    string        `json:"emoji,omitempty"`
	Mentions []talkMention `json:"mentions,omitempty"`
}

type talkMention struct {
	User   string `json:"user"`
	At     int    `json:"at"`
	Length int    `json:"length"`
}

type talk struct {
	s       *shelf
	carried bool // By a helper, for the Macs that ask: off until one does.
	disp    tg.UpdateDispatcher
	gaps    atomic.Pointer[updates.Manager] // While it is on.

	mu       sync.Mutex
	wanted   uint64 // Counts the times it was turned on or off.
	off      uint64 // The last of them that turned it off.
	end      context.CancelFunc
	started  bool
	self     int64
	users    map[int64]*tg.User
	groups   map[int64]*tg.Chat
	channels map[int64]*tg.Channel
	// What applies to a chat without a setting of its own.
	quietUsers, quietGroups bool
	cursors                 [2]dialogCursor // The chats, then the archived ones.
	quotes                  map[string]talkQuote
	files                   map[string]talkFiles
	jobs                    map[string]context.CancelFunc

	texts, shares chan func()
	fetching      chan struct{}
}

type dialogCursor struct {
	date, id int
	peer     tg.InputPeerClass
	done     bool
}

func newTalk(s *shelf, carried bool) *talk {
	t := &talk{s: s, carried: carried, disp: tg.NewUpdateDispatcher(), users: map[int64]*tg.User{}, groups: map[int64]*tg.Chat{}, channels: map[int64]*tg.Channel{},
		quotes: map[string]talkQuote{}, files: map[string]talkFiles{}, jobs: map[string]context.CancelFunc{},
		texts: make(chan func(), 256), shares: make(chan func(), 256), fetching: make(chan struct{}, 4)}
	t.listen()
	// What is said arrives in the order it was said; a long file holds up no text.
	for _, line := range []chan func(){t.texts, t.shares} {
		go func() {
			for job := range line {
				job()
			}
		}()
	}
	return t
}

// Handle takes what Telegram says: to the sign-in until the chats are on.
func (t *talk) Handle(ctx context.Context, u tg.UpdatesClass) error {
	if gaps := t.gaps.Load(); gaps != nil {
		return gaps.Handle(ctx, u)
	}
	return t.s.disp.Handle(ctx, u)
}

func (t *talk) HandleAffected(ctx context.Context, channel int64, pts, count int) error {
	if gaps := t.gaps.Load(); gaps != nil {
		return gaps.HandleAffected(ctx, channel, pts, count)
	}
	return nil
}

func (t *talk) options(o *telegram.Options) {
	o.UpdateHandler = t
	// What this client sends and reads comes back as an answer, not an update.
	o.Middlewares = []telegram.Middleware{hook.UpdateHook(t.Handle), hook.AffectedHook(t)}
	o.OnConnectionState = func(state telegram.ConnectionState) {
		t.s.out.send(map[string]any{"event": "link", "on": state == telegram.ConnectionStateReady})
	}
}

// Once the account is known, whether it was signed in before or is now.
// With --talk, turn says which "on" this is: one turned off since starts nothing.
func (t *talk) start(ctx context.Context, u *tg.User, turn uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.started || t.off > turn {
		return
	}
	t.started, t.self = true, u.ID
	t.users[u.ID] = u
	gaps := updates.New(updates.Config{Handler: t.disp, MaxChannelDifferenceConcurrency: 2,
		OnChannelTooLong: func(id int64) { t.reload("channel-" + strconv.FormatInt(id, 10)) },
		OnTooLong:        func() { t.reload("") }})
	t.gaps.Store(gaps)
	ctx, t.end = context.WithCancel(ctx)
	go gaps.Run(ctx, t.api(), u.ID, updates.AuthOptions{Forget: true})
	most := int64(cacheMost)
	if t.carried {
		most = carriedMost // Each Mac keeps what it has shown.
	}
	go func() {
		for {
			t.tidy(most)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Hour):
			}
		}
	}()
}

// turn is the helper's word that an Out! is there, or that none is any more.
func (t *talk) turn(ctx context.Context, r request) {
	t.mu.Lock()
	t.wanted++
	wanted := t.wanted
	if !r.On {
		t.off = wanted
		if t.end != nil {
			t.end()
		}
		t.gaps.Store(nil)
		t.started, t.end = false, nil
		clear(t.users)
		clear(t.groups)
		clear(t.channels)
		clear(t.quotes)
		clear(t.files)
		t.cursors = [2]dialogCursor{}
	}
	t.mu.Unlock()
	if !r.On {
		t.s.out.reply(r.ID, "")
		return
	}
	go func() {
		st, err := t.s.client.Auth().Status(ctx)
		if err != nil {
			t.s.out.reply(r.ID, errCode(err))
			return
		}
		if !st.Authorized || st.User == nil {
			t.s.out.reply(r.ID, "signed-out")
			return
		}
		t.start(ctx, st.User, wanted)
		v := profile(st.User)
		v["id"], v["ok"], v["state"] = r.ID, true, "signed-in"
		t.s.out.send(v)
		go t.s.picture(ctx, st.User)
	}()
}

func (t *talk) api() *tg.Client { return t.s.client.API() }

func (t *talk) reload(chat string) {
	t.s.out.send(map[string]any{"event": "reload", "chat": chat})
}

// takes answers a request of the chats, each on its own; false for any other.
func (t *talk) takes(ctx context.Context, r request) bool {
	if t.carried && !t.on() {
		t.s.out.reply(r.ID, "not-ready")
		return true
	}
	var do func(context.Context, request) (map[string]any, error)
	switch r.Op {
	case "dialogs":
		do = t.dialogs
	case "history":
		do = t.history
	case "find":
		do = t.find
	case "findin":
		do = t.findIn
	case "members":
		do = t.members
	case "edit":
		do = t.edit
	case "delete":
		do = t.delete
	case "react":
		do = t.react
	case "read":
		do = t.read
	case "unread":
		do = t.unread
	case "pin":
		do = t.pin
	case "mute":
		do = t.mute
	case "archive":
		do = t.archive
	case "heard":
		do = t.heard
	case "typing":
		do = t.typing
	case "online":
		do = t.online
	case "fetch":
		do = t.fetch
	case "face":
		do = t.face
	case "say":
		t.texts <- t.sending(ctx, r, t.say)
		return true
	case "forward":
		t.texts <- t.sending(ctx, r, t.forward)
		return true
	case "share":
		t.shares <- t.sending(ctx, r, t.share)
		return true
	default:
		return false
	}
	go t.answer(ctx, r, do)
	return true
}

func (t *talk) on() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.started
}

func (t *talk) answer(ctx context.Context, r request, do func(context.Context, request) (map[string]any, error)) {
	v, err := do(ctx, r)
	if err != nil {
		code := errCode(err)
		if err == errTalkArgs {
			code = "bad-args"
		}
		t.s.out.reply(r.ID, code)
		return
	}
	if v == nil {
		v = map[string]any{}
	}
	v["id"], v["ok"] = r.ID, true
	t.s.out.send(v)
}

// A queued send can be taken back by its item until it is done.
func (t *talk) sending(ctx context.Context, r request, do func(context.Context, request) (map[string]any, error)) func() {
	ctx, cancel := context.WithCancel(ctx)
	t.mu.Lock()
	t.jobs[r.Item] = cancel
	t.mu.Unlock()
	return func() {
		defer func() {
			cancel()
			t.mu.Lock()
			delete(t.jobs, r.Item)
			t.mu.Unlock()
		}()
		t.answer(ctx, r, do)
	}
}

func (t *talk) stop(item string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for id, cancel := range t.jobs {
		if item == "" || id == item {
			cancel()
		}
	}
}

// Who and what

func peerID(p tg.PeerClass) string {
	switch p := p.(type) {
	case *tg.PeerUser:
		return "user-" + strconv.FormatInt(p.UserID, 10)
	case *tg.PeerChat:
		return "group-" + strconv.FormatInt(p.ChatID, 10)
	case *tg.PeerChannel:
		return "channel-" + strconv.FormatInt(p.ChannelID, 10)
	}
	return ""
}

func splitID(id string) (string, int64) {
	kind, num, _ := strings.Cut(id, "-")
	n, err := strconv.ParseInt(num, 10, 64)
	if err != nil || n <= 0 {
		return "", 0
	}
	return kind, n
}

// learn keeps who came with an answer or an update. A "min" user or channel
// is a name without a usable access hash: it never replaces a whole one.
func (t *talk) learn(users []tg.UserClass, chats []tg.ChatClass) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, u := range users {
		if u, ok := u.(*tg.User); ok {
			if had := t.users[u.ID]; !u.Min || had == nil {
				t.users[u.ID] = u
			}
		}
	}
	for _, c := range chats {
		switch c := c.(type) {
		case *tg.Chat:
			t.groups[c.ID] = c
		case *tg.Channel:
			if had := t.channels[c.ID]; !c.Min || had == nil {
				t.channels[c.ID] = c
			}
		case *tg.ChatForbidden:
			delete(t.groups, c.ID)
		case *tg.ChannelForbidden:
			delete(t.channels, c.ID)
		}
	}
}

func (t *talk) learnFrom(e tg.Entities) {
	users, chats := []tg.UserClass{}, []tg.ChatClass{}
	for _, u := range e.Users {
		users = append(users, u)
	}
	for _, c := range e.Chats {
		chats = append(chats, c)
	}
	for _, c := range e.Channels {
		chats = append(chats, c)
	}
	t.learn(users, chats)
}

// Under t.mu.
func (t *talk) inputLocked(id string) (tg.InputPeerClass, bool) {
	switch kind, n := splitID(id); kind {
	case "user":
		if n == t.self {
			return &tg.InputPeerSelf{}, true
		}
		if u := t.users[n]; u != nil && !u.Min {
			return &tg.InputPeerUser{UserID: n, AccessHash: u.AccessHash}, true
		}
	case "group":
		return &tg.InputPeerChat{ChatID: n}, true
	case "channel":
		if c := t.channels[n]; c != nil && !c.Min {
			return &tg.InputPeerChannel{ChannelID: n, AccessHash: c.AccessHash}, true
		}
	}
	return nil, false
}

func (t *talk) input(id string) (tg.InputPeerClass, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.inputLocked(id)
}

// target is the chat a request names.
func (t *talk) target(r request) (tg.InputPeerClass, error) {
	if r.Chat != nil {
		if p, ok := t.input(r.Chat.ID); ok {
			return p, nil
		}
	}
	return nil, errTalkArgs
}

func inputChannel(p tg.InputPeerClass) *tg.InputChannel {
	if p, ok := p.(*tg.InputPeerChannel); ok {
		return &tg.InputChannel{ChannelID: p.ChannelID, AccessHash: p.AccessHash}
	}
	return nil
}

func userTitle(u *tg.User) string {
	name := strings.TrimSpace(u.FirstName + " " + u.LastName)
	if name == "" {
		if user := userName(u.Username, u.Usernames); user != "" {
			name = "@" + user
		}
	}
	return clip(name, 128)
}

// Under t.mu. Empty for a deleted account, which Out! names itself.
func (t *talk) nameLocked(id string) string {
	switch kind, n := splitID(id); kind {
	case "user":
		if u := t.users[n]; u != nil {
			return userTitle(u)
		}
	case "group":
		if c := t.groups[n]; c != nil {
			return clip(c.Title, 128)
		}
	case "channel":
		if c := t.channels[n]; c != nil {
			return clip(c.Title, 128)
		}
	}
	return ""
}

// talkChat is a chat as Out! lists it.
type talkChat struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // saved, person, bot, service or group
	Name      string `json:"name"`
	Username  string `json:"username,omitempty"`
	Photo     string `json:"photo,omitempty"` // Its ID: another picture has another.
	Write     bool   `json:"write"`
	Protected bool   `json:"protected,omitempty"` // Nothing in it may be copied or saved.
	Members   int    `json:"members,omitempty"`
	Online    bool   `json:"online,omitempty"`
	Seen      int    `json:"seen,omitempty"`
	About     string `json:"about,omitempty"` // recently, week or month: the time is not shared.
}

// presence is what Telegram shares of when someone was here, as it is.
func presence(status tg.UserStatusClass) (online bool, seen int, about string) {
	switch st := status.(type) {
	case *tg.UserStatusOnline:
		return int64(st.Expires) > time.Now().Unix(), st.Expires, ""
	case *tg.UserStatusOffline:
		return false, st.WasOnline, ""
	case *tg.UserStatusRecently:
		return false, 0, "recently"
	case *tg.UserStatusLastWeek:
		return false, 0, "week"
	case *tg.UserStatusLastMonth:
		return false, 0, "month"
	}
	return false, 0, ""
}

func gagged(rights ...tg.ChatBannedRights) bool {
	for _, r := range rights {
		if r.ViewMessages || r.SendMessages || r.SendPlain {
			return true
		}
	}
	return false
}

// chat describes a chat this client shows: not a channel, and not a group
// that became a supergroup.
func (t *talk) chat(id string) (talkChat, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.chatLocked(id)
}

func (t *talk) chatLocked(id string) (talkChat, bool) {
	c := talkChat{ID: id, Name: t.nameLocked(id)}
	switch kind, n := splitID(id); kind {
	case "user":
		u := t.users[n]
		if u == nil {
			return c, false
		}
		c.Kind, c.Username = "person", userName(u.Username, u.Usernames)
		c.Write = !u.Deleted && u.SendPaidMessagesStars == 0
		switch {
		case u.ID == t.self:
			c.Kind = "saved"
		case u.ID == serviceUser:
			c.Kind, c.Write = "service", false
		case u.Bot:
			c.Kind = "bot"
		default:
			c.Online, c.Seen, c.About = presence(u.Status)
		}
		if p, ok := u.Photo.(*tg.UserProfilePhoto); ok {
			c.Photo = strconv.FormatInt(p.PhotoID, 10)
		}
	case "group":
		g := t.groups[n]
		if g == nil || g.Deactivated {
			return c, false
		}
		admin := g.Creator || !g.AdminRights.Zero()
		c.Kind, c.Members, c.Protected = "group", g.ParticipantsCount, g.Noforwards
		c.Write = !g.Left && (admin || !gagged(g.DefaultBannedRights))
		if p, ok := g.Photo.(*tg.ChatPhoto); ok {
			c.Photo = strconv.FormatInt(p.PhotoID, 10)
		}
	case "channel":
		g := t.channels[n]
		if g == nil || g.Broadcast || g.Monoforum {
			return c, false
		}
		admin := g.Creator || !g.AdminRights.Zero()
		c.Kind, c.Username, c.Members, c.Protected = "group", userName(g.Username, g.Usernames), g.ParticipantsCount, g.Noforwards
		c.Write = !(g.Left && g.JoinToSend) && (admin || !gagged(g.BannedRights, g.DefaultBannedRights) && g.SendPaidMessagesStars == 0)
		if p, ok := g.Photo.(*tg.ChatPhoto); ok {
			c.Photo = strconv.FormatInt(p.PhotoID, 10)
		}
	default:
		return c, false
	}
	return c, true
}

type talkDialog struct {
	talkChat
	Unread   int          `json:"unread"`
	Mentions int          `json:"mentions,omitempty"`
	Marked   bool         `json:"marked,omitempty"`
	Muted    bool         `json:"muted,omitempty"`
	Pinned   bool         `json:"pinned,omitempty"`
	Archived bool         `json:"archived,omitempty"`
	ReadIn   int          `json:"read_in"`
	ReadOut  int          `json:"read_out"`
	Last     *talkMessage `json:"last,omitempty"`
}

func (t *talk) quiet(n tg.PeerNotifySettings, id string) bool {
	if until, ok := n.GetMuteUntil(); ok {
		return int64(until) > time.Now().Unix()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if strings.HasPrefix(id, "user-") {
		return t.quietUsers
	}
	return t.quietGroups
}

// dialogs is one page of the chats; the archived ones come after the others.
func (t *talk) dialogs(ctx context.Context, r request) (map[string]any, error) {
	if !r.More {
		t.mu.Lock()
		t.cursors = [2]dialogCursor{{peer: &tg.InputPeerEmpty{}}, {peer: &tg.InputPeerEmpty{}}}
		t.mu.Unlock()
		for _, kind := range []tg.InputNotifyPeerClass{&tg.InputNotifyUsers{}, &tg.InputNotifyChats{}} {
			if n, err := t.api().AccountGetNotifySettings(ctx, kind); err == nil {
				until, _ := n.GetMuteUntil()
				quiet := int64(until) > time.Now().Unix()
				t.mu.Lock()
				if _, users := kind.(*tg.InputNotifyUsers); users {
					t.quietUsers = quiet
				} else {
					t.quietGroups = quiet
				}
				t.mu.Unlock()
			}
		}
	}
	t.mu.Lock()
	folder := 0
	if t.cursors[0].done {
		folder = 1
	}
	at := t.cursors[folder]
	t.mu.Unlock()
	list := []talkDialog{}
	if at.peer == nil || at.done {
		return map[string]any{"dialogs": list, "more": false}, nil
	}
	q := &tg.MessagesGetDialogsRequest{OffsetDate: at.date, OffsetID: at.id, OffsetPeer: at.peer, Limit: dialogPage}
	q.SetFolderID(folder)
	var got tg.MessagesDialogsClass
	if err := retry(ctx, func() (err error) { got, err = t.api().MessagesGetDialogs(ctx, q); return err }); err != nil {
		return nil, err
	}
	page, ok := got.AsModified()
	if !ok {
		return map[string]any{"dialogs": list, "more": false}, nil
	}
	t.learn(page.GetUsers(), page.GetChats())
	dialogs := page.GetDialogs()
	last := map[string]tg.MessageClass{}
	for _, m := range page.GetMessages() {
		last[messageKey(messagePeer(m), m.GetID())] = m
	}
	for _, d := range dialogs {
		d, ok := d.(*tg.Dialog)
		if !ok {
			continue
		}
		id := peerID(d.Peer)
		m := last[messageKey(id, d.TopMessage)]
		if date := messageDate(m); date > 0 {
			if p, ok := t.input(id); ok {
				at.date, at.id, at.peer = date, d.TopMessage, p
			}
		}
		c, ok := t.chat(id)
		if !ok {
			continue
		}
		one := talkDialog{talkChat: c, Unread: d.UnreadCount, Mentions: d.UnreadMentionsCount, Marked: d.UnreadMark,
			Muted: t.quiet(d.NotifySettings, id), Pinned: d.Pinned, Archived: folder == 1, ReadIn: d.ReadInboxMaxID, ReadOut: d.ReadOutboxMaxID}
		if said := t.messages(ctx, []tg.MessageClass{m}, false); len(said) == 1 {
			one.Last = &said[0]
		}
		list = append(list, one)
	}
	_, whole := got.(*tg.MessagesDialogs)
	at.done = whole || len(dialogs) < dialogPage/2
	t.mu.Lock()
	t.cursors[folder] = at
	t.mu.Unlock()
	return map[string]any{"dialogs": list, "more": !at.done || folder == 0}, nil
}

func (t *talk) history(ctx context.Context, r request) (map[string]any, error) {
	to, err := t.target(r)
	if err != nil {
		return nil, err
	}
	limit := min(max(r.Limit, 1), historyMost)
	var got tg.MessagesMessagesClass
	err = retry(ctx, func() (err error) {
		got, err = t.api().MessagesGetHistory(ctx, &tg.MessagesGetHistoryRequest{Peer: to, OffsetID: r.Before, Limit: limit})
		return err
	})
	if err != nil {
		return nil, err
	}
	return t.page(ctx, got, limit), nil
}

func (t *talk) page(ctx context.Context, got tg.MessagesMessagesClass, limit int) map[string]any {
	page, ok := got.AsModified()
	if !ok {
		return map[string]any{"messages": []talkMessage{}, "more": false}
	}
	t.learn(page.GetUsers(), page.GetChats())
	return map[string]any{"messages": t.messages(ctx, page.GetMessages(), true), "more": len(page.GetMessages()) >= limit}
}

func (t *talk) members(ctx context.Context, r request) (map[string]any, error) {
	if r.Chat == nil {
		return nil, errTalkArgs
	}
	to, err := t.target(r)
	if err != nil {
		return nil, errTalkArgs
	}
	const limit = 25
	query := strings.TrimSpace(r.Query)
	lower := strings.ToLower(query)
	var users []tg.UserClass
	if ch := inputChannel(to); ch != nil {
		got, err := t.api().ChannelsGetParticipants(ctx, &tg.ChannelsGetParticipantsRequest{
			Channel: ch,
			Filter:  &tg.ChannelParticipantsSearch{Q: query},
			Limit:   limit,
		})
		if err != nil {
			return nil, err
		}
		if p, ok := got.(*tg.ChannelsChannelParticipants); ok {
			t.learn(p.Users, p.Chats)
			users = p.Users
		}
	} else if kind, n := splitID(r.Chat.ID); kind == "group" {
		got, err := t.api().MessagesGetFullChat(ctx, n)
		if err != nil {
			return nil, err
		}
		t.learn(got.Users, got.Chats)
		users = got.Users
	} else {
		return nil, errTalkArgs
	}
	list := []talkChat{}
	seen := map[int64]bool{}
	for _, raw := range users {
		u, ok := raw.(*tg.User)
		if !ok || u.Deleted || seen[u.ID] {
			continue
		}
		seen[u.ID] = true
		c, ok := t.chat("user-" + strconv.FormatInt(u.ID, 10))
		if !ok || c.Kind == "saved" || c.Kind == "service" || c.Name == "" {
			continue
		}
		if lower != "" && !strings.Contains(strings.ToLower(c.Name), lower) && !strings.Contains(strings.ToLower(c.Username), lower) {
			continue
		}
		list = append(list, c)
		if len(list) >= limit {
			break
		}
	}
	return map[string]any{"members": list}, nil
}

func (t *talk) findIn(ctx context.Context, r request) (map[string]any, error) {
	to, err := t.target(r)
	query := strings.TrimSpace(r.Query)
	if err != nil || query == "" {
		return nil, errTalkArgs
	}
	const limit = 50
	got, err := t.api().MessagesSearch(ctx, &tg.MessagesSearchRequest{Peer: to, Q: query, Filter: &tg.InputMessagesFilterEmpty{}, OffsetID: r.Before, Limit: limit})
	if err != nil {
		return nil, err
	}
	return t.page(ctx, got, limit), nil
}

// find looks for people and groups by name, and for words in every chat.
func (t *talk) find(ctx context.Context, r request) (map[string]any, error) {
	query := strings.TrimSpace(r.Query)
	if query == "" {
		return nil, errTalkArgs
	}
	people, err := t.api().ContactsSearch(ctx, &tg.ContactsSearchRequest{Q: query, Limit: 20})
	if err != nil {
		return nil, err
	}
	t.learn(people.Users, people.Chats)
	chats, seen := []talkChat{}, map[string]bool{}
	for _, p := range append(people.MyResults, people.Results...) {
		id := peerID(p)
		if c, ok := t.chat(id); ok && !seen[id] {
			seen[id] = true
			chats = append(chats, c)
		}
	}
	said := []talkMessage{}
	in := []talkChat{}
	got, err := t.api().MessagesSearchGlobal(ctx, &tg.MessagesSearchGlobalRequest{Q: query, Filter: &tg.InputMessagesFilterEmpty{}, OffsetPeer: &tg.InputPeerEmpty{}, Limit: 40})
	if err != nil {
		return nil, err
	}
	if page, ok := got.AsModified(); ok {
		t.learn(page.GetUsers(), page.GetChats())
		clear(seen)
		for _, m := range t.messages(ctx, page.GetMessages(), false) {
			c, ok := t.chat(m.Chat)
			if !ok {
				continue
			}
			if !seen[m.Chat] {
				seen[m.Chat] = true
				in = append(in, c)
			}
			said = append(said, m)
		}
	}
	return map[string]any{"chats": chats, "messages": said, "in": in}, nil
}

// Read receipts are sent for what Out! has shown, and only then.
func (t *talk) read(ctx context.Context, r request) (map[string]any, error) {
	to, err := t.target(r)
	if err != nil || r.Message <= 0 {
		return nil, errTalkArgs
	}
	if c := inputChannel(to); c != nil {
		_, err = t.api().ChannelsReadHistory(ctx, &tg.ChannelsReadHistoryRequest{Channel: c, MaxID: r.Message})
	} else {
		_, err = t.api().MessagesReadHistory(ctx, &tg.MessagesReadHistoryRequest{Peer: to, MaxID: r.Message})
	}
	if err == nil {
		// Telegram tells the others signed in, not the one that read.
		t.s.out.send(map[string]any{"event": "read", "chat": r.Chat.ID, "message": r.Message, "out": false})
		if r.All {
			_, err = t.api().MessagesReadMentions(ctx, &tg.MessagesReadMentionsRequest{Peer: to})
		}
	}
	return nil, err
}

// A voice message played counts as listened to.
func (t *talk) heard(ctx context.Context, r request) (map[string]any, error) {
	to, err := t.target(r)
	if err != nil || r.Message <= 0 {
		return nil, errTalkArgs
	}
	if c := inputChannel(to); c != nil {
		_, err = t.api().ChannelsReadMessageContents(ctx, &tg.ChannelsReadMessageContentsRequest{Channel: c, ID: []int{r.Message}})
	} else {
		_, err = t.api().MessagesReadMessageContents(ctx, []int{r.Message})
	}
	return nil, err
}

func (t *talk) typing(ctx context.Context, r request) (map[string]any, error) {
	to, err := t.target(r)
	if err != nil {
		return nil, err
	}
	_, err = t.api().MessagesSetTyping(ctx, &tg.MessagesSetTypingRequest{Peer: to, Action: &tg.SendMessageTypingAction{}})
	return nil, err
}

func (t *talk) online(ctx context.Context, r request) (map[string]any, error) {
	_, err := t.api().AccountUpdateStatus(ctx, !r.On)
	return nil, err
}

func (t *talk) unread(ctx context.Context, r request) (map[string]any, error) {
	to, err := t.target(r)
	if err != nil {
		return nil, errTalkArgs
	}
	_, err = t.api().MessagesMarkDialogUnread(ctx, &tg.MessagesMarkDialogUnreadRequest{
		Unread: r.On,
		Peer:   &tg.InputDialogPeer{Peer: to},
	})
	if err == nil {
		t.reload("")
	}
	return nil, err
}

func (t *talk) pin(ctx context.Context, r request) (map[string]any, error) {
	to, err := t.target(r)
	if err != nil {
		return nil, errTalkArgs
	}
	_, err = t.api().MessagesToggleDialogPin(ctx, &tg.MessagesToggleDialogPinRequest{
		Pinned: r.On,
		Peer:   &tg.InputDialogPeer{Peer: to},
	})
	if err == nil {
		t.reload("")
	}
	return nil, err
}

func (t *talk) mute(ctx context.Context, r request) (map[string]any, error) {
	to, err := t.target(r)
	if err != nil {
		return nil, errTalkArgs
	}
	var settings tg.InputPeerNotifySettings
	if r.On {
		settings.SetMuteUntil(math.MaxInt32)
	} else {
		settings.SetMuteUntil(0)
	}
	_, err = t.api().AccountUpdateNotifySettings(ctx, &tg.AccountUpdateNotifySettingsRequest{
		Peer:     &tg.InputNotifyPeer{Peer: to},
		Settings: settings,
	})
	if err == nil {
		t.s.out.send(map[string]any{"event": "muted", "chat": r.Chat.ID, "on": r.On})
	}
	return nil, err
}

func (t *talk) archive(ctx context.Context, r request) (map[string]any, error) {
	to, err := t.target(r)
	t.mu.Lock()
	self := t.self
	t.mu.Unlock()
	if err != nil || r.Chat.ID == "user-"+strconv.FormatInt(self, 10) || r.Chat.ID == "user-"+strconv.FormatInt(serviceUser, 10) {
		return nil, errTalkArgs
	}
	folder := 0
	if r.On {
		folder = 1
	}
	_, err = t.api().FoldersEditPeerFolders(ctx, []tg.InputFolderPeer{{Peer: to, FolderID: folder}})
	if err == nil {
		t.reload("")
	}
	return nil, err
}

// What happens

func (t *talk) listen() {
	d := t.disp
	d.OnNewMessage(func(ctx context.Context, e tg.Entities, u *tg.UpdateNewMessage) error {
		t.learnFrom(e)
		t.tell(ctx, "message", u.Message)
		return nil
	})
	d.OnNewChannelMessage(func(ctx context.Context, e tg.Entities, u *tg.UpdateNewChannelMessage) error {
		t.learnFrom(e)
		t.tell(ctx, "message", u.Message)
		return nil
	})
	d.OnEditMessage(func(ctx context.Context, e tg.Entities, u *tg.UpdateEditMessage) error {
		t.learnFrom(e)
		t.tell(ctx, "edited", u.Message)
		return nil
	})
	d.OnEditChannelMessage(func(ctx context.Context, e tg.Entities, u *tg.UpdateEditChannelMessage) error {
		t.learnFrom(e)
		t.tell(ctx, "edited", u.Message)
		return nil
	})
	// Outside supergroups Telegram numbers an account's messages across all its
	// chats, and says only the numbers.
	d.OnDeleteMessages(func(_ context.Context, _ tg.Entities, u *tg.UpdateDeleteMessages) error {
		t.s.out.send(map[string]any{"event": "deleted", "chat": "", "messages": u.Messages})
		return nil
	})
	d.OnDeleteChannelMessages(func(_ context.Context, _ tg.Entities, u *tg.UpdateDeleteChannelMessages) error {
		t.s.out.send(map[string]any{"event": "deleted", "chat": "channel-" + strconv.FormatInt(u.ChannelID, 10), "messages": u.Messages})
		return nil
	})
	seen := func(chat string, upto, unread int, out bool) error {
		v := map[string]any{"event": "read", "chat": chat, "message": upto, "out": out}
		if !out {
			v["unread"] = unread
		}
		t.s.out.send(v)
		return nil
	}
	d.OnReadHistoryInbox(func(_ context.Context, _ tg.Entities, u *tg.UpdateReadHistoryInbox) error {
		return seen(peerID(u.Peer), u.MaxID, u.StillUnreadCount, false)
	})
	d.OnReadHistoryOutbox(func(_ context.Context, _ tg.Entities, u *tg.UpdateReadHistoryOutbox) error {
		return seen(peerID(u.Peer), u.MaxID, 0, true)
	})
	d.OnReadChannelInbox(func(_ context.Context, _ tg.Entities, u *tg.UpdateReadChannelInbox) error {
		return seen("channel-"+strconv.FormatInt(u.ChannelID, 10), u.MaxID, u.StillUnreadCount, false)
	})
	d.OnReadChannelOutbox(func(_ context.Context, _ tg.Entities, u *tg.UpdateReadChannelOutbox) error {
		return seen("channel-"+strconv.FormatInt(u.ChannelID, 10), u.MaxID, 0, true)
	})
	types := func(e tg.Entities, chat, who string, action tg.SendMessageActionClass) error {
		t.learnFrom(e)
		_, stopped := action.(*tg.SendMessageCancelAction)
		t.mu.Lock()
		name := t.nameLocked(who)
		t.mu.Unlock()
		t.s.out.send(map[string]any{"event": "typing", "chat": chat, "from": who, "name": name, "on": !stopped})
		return nil
	}
	d.OnUserTyping(func(_ context.Context, e tg.Entities, u *tg.UpdateUserTyping) error {
		id := "user-" + strconv.FormatInt(u.UserID, 10)
		return types(e, id, id, u.Action)
	})
	d.OnChatUserTyping(func(_ context.Context, e tg.Entities, u *tg.UpdateChatUserTyping) error {
		return types(e, "group-"+strconv.FormatInt(u.ChatID, 10), peerID(u.FromID), u.Action)
	})
	d.OnChannelUserTyping(func(_ context.Context, e tg.Entities, u *tg.UpdateChannelUserTyping) error {
		return types(e, "channel-"+strconv.FormatInt(u.ChannelID, 10), peerID(u.FromID), u.Action)
	})
	d.OnUserStatus(func(_ context.Context, _ tg.Entities, u *tg.UpdateUserStatus) error {
		t.mu.Lock()
		if known := t.users[u.UserID]; known != nil {
			known.Status = u.Status
		}
		t.mu.Unlock()
		online, at, about := presence(u.Status)
		t.s.out.send(map[string]any{"event": "presence", "chat": "user-" + strconv.FormatInt(u.UserID, 10), "online": online, "seen": at, "about": about})
		return nil
	})
	d.OnMessageReactions(func(_ context.Context, e tg.Entities, u *tg.UpdateMessageReactions) error {
		t.learnFrom(e)
		t.s.out.send(map[string]any{"event": "reactions", "chat": peerID(u.Peer), "message": u.MsgID, "reactions": reactions(u.Reactions)})
		return nil
	})
	d.OnNotifySettings(func(_ context.Context, _ tg.Entities, u *tg.UpdateNotifySettings) error {
		if p, ok := u.Peer.(*tg.NotifyPeer); ok {
			id := peerID(p.Peer)
			t.s.out.send(map[string]any{"event": "muted", "chat": id, "on": t.quiet(u.NotifySettings, id)})
		} else {
			t.reload("")
		}
		return nil
	})
	// Rare, and simplest read again: the order, the archive, a group joined or left.
	d.OnDialogPinned(func(context.Context, tg.Entities, *tg.UpdateDialogPinned) error { t.reload(""); return nil })
	d.OnPinnedDialogs(func(context.Context, tg.Entities, *tg.UpdatePinnedDialogs) error { t.reload(""); return nil })
	d.OnFolderPeers(func(context.Context, tg.Entities, *tg.UpdateFolderPeers) error { t.reload(""); return nil })
	d.OnDialogUnreadMark(func(context.Context, tg.Entities, *tg.UpdateDialogUnreadMark) error { t.reload(""); return nil })
	d.OnChannel(func(_ context.Context, e tg.Entities, _ *tg.UpdateChannel) error {
		t.learnFrom(e)
		t.reload("")
		return nil
	})
}

// tell sends a message on with its chat, which Out! may not have listed yet.
func (t *talk) tell(ctx context.Context, event string, m tg.MessageClass) {
	id := messagePeer(m)
	if id == "" {
		return
	}
	c, ok := t.chat(id)
	if !ok {
		t.mu.Lock()
		kind, n := splitID(id)
		unknown := kind == "user" && t.users[n] == nil || kind == "channel" && t.channels[n] == nil || kind == "group" && t.groups[n] == nil
		t.mu.Unlock()
		if unknown {
			t.reload("")
		}
		return
	}
	for _, said := range t.messages(ctx, []tg.MessageClass{m}, false) {
		t.s.out.send(map[string]any{"event": event, "chat": c, "message": said})
		if said.Reply != nil && said.Reply.Name == "" && said.Reply.Text == "" {
			// The message replied to is one this client has not read.
			go func() {
				for _, whole := range t.messages(ctx, []tg.MessageClass{m}, true) {
					t.s.out.send(map[string]any{"event": "edited", "chat": c, "message": whole})
				}
			}()
		}
	}
}
