package main

import (
	"context"
	"encoding/base64"
	"mime"
	"strconv"
	"strings"

	"github.com/gotd/td/telegram/thumbnail"
	"github.com/gotd/td/tg"
)

// talkMessage is a message as Out! shows it.
type talkMessage struct {
	ID        int         `json:"id"`
	Chat      string      `json:"chat"`
	Date      int         `json:"date"`
	Out       bool        `json:"out,omitempty"`
	From      string      `json:"from,omitempty"`
	Name      string      `json:"name,omitempty"`
	Text      string      `json:"text,omitempty"`
	Marks     []talkMark  `json:"marks,omitempty"`
	Reply     *talkQuote  `json:"reply,omitempty"`
	Forwarded string      `json:"forwarded,omitempty"`
	Media     *talkMedia  `json:"media,omitempty"`
	Group     string      `json:"group,omitempty"` // Pictures sent together.
	Edited    bool        `json:"edited,omitempty"`
	Silent    bool        `json:"silent,omitempty"`
	Mentioned bool        `json:"mentioned,omitempty"`
	Unheard   bool        `json:"unheard,omitempty"`
	Protected bool        `json:"protected,omitempty"`
	Service   string      `json:"service,omitempty"` // What happened, in place of words.
	Names     []string    `json:"names,omitempty"`   // To whom.
	Reactions []talkReact `json:"reactions,omitempty"`
}

// talkMark is a stretch of the text, in UTF-16 units as Telegram and Out! count.
type talkMark struct {
	Kind   string `json:"kind"`
	At     int    `json:"at"`
	Length int    `json:"length"`
	URL    string `json:"url,omitempty"`
}

type talkQuote struct {
	ID   int    `json:"id"`
	Name string `json:"name,omitempty"`
	Text string `json:"text,omitempty"`
	Kind string `json:"kind,omitempty"` // The media replied to.
}

type talkReact struct {
	Emoji string `json:"emoji"` // Empty for a custom one.
	Count int    `json:"count"`
	Mine  bool   `json:"mine,omitempty"`
}

// talkMedia is what comes with a message, without the file itself (fetch).
type talkMedia struct {
	Kind    string `json:"kind"` // photo, video, round, gif, sticker, voice, audio, file, link, place, contact, poll, dice, vanishing or other
	Name    string `json:"name,omitempty"`
	Size    int64  `json:"size,omitempty"`
	Mime    string `json:"mime,omitempty"`
	W       int    `json:"w,omitempty"`
	H       int    `json:"h,omitempty"`
	Seconds int    `json:"seconds,omitempty"`
	Blur    string `json:"blur,omitempty"` // A tiny JPEG, base64, until the picture is here.
	Picture bool   `json:"picture,omitempty"`
	Title   string `json:"title,omitempty"`
	Detail  string `json:"detail,omitempty"`
	URL     string `json:"url,omitempty"`
}

func messageKey(chat string, id int) string { return chat + "/" + strconv.Itoa(id) }

func messagePeer(m tg.MessageClass) string {
	switch m := m.(type) {
	case *tg.Message:
		return peerID(m.PeerID)
	case *tg.MessageService:
		return peerID(m.PeerID)
	}
	return ""
}

func messageDate(m tg.MessageClass) int {
	switch m := m.(type) {
	case *tg.Message:
		return m.Date
	case *tg.MessageService:
		return m.Date
	}
	return 0
}

// messages are the ones Out! can show, in the order given. With ask, the
// messages replied to that this client does not know are asked for.
func (t *talk) messages(ctx context.Context, list []tg.MessageClass, ask bool) []talkMessage {
	said := []talkMessage{}
	missing := map[string][]int{}
	for _, m := range list {
		one, ok := t.message(m)
		if !ok {
			continue
		}
		said = append(said, one)
		if one.Reply != nil && one.Reply.Name == "" && one.Reply.Text == "" {
			missing[one.Chat] = append(missing[one.Chat], one.Reply.ID)
		}
	}
	if !ask || len(missing) == 0 {
		return said
	}
	for chat, ids := range missing {
		if found, err := t.byID(ctx, chat, ids); err == nil {
			for _, m := range found {
				t.message(m)
			}
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range said {
		if r := said[i].Reply; r != nil {
			if q, ok := t.quotes[messageKey(said[i].Chat, r.ID)]; ok && r.Text == "" {
				said[i].Reply = &q
			}
		}
	}
	return said
}

func (t *talk) byID(ctx context.Context, chat string, ids []int) ([]tg.MessageClass, error) {
	to, ok := t.input(chat)
	if !ok {
		return nil, errTalkArgs
	}
	ask := []tg.InputMessageClass{}
	for _, id := range ids[:min(len(ids), historyMost)] {
		ask = append(ask, &tg.InputMessageID{ID: id})
	}
	var got tg.MessagesMessagesClass
	var err error
	if c := inputChannel(to); c != nil {
		got, err = t.api().ChannelsGetMessages(ctx, &tg.ChannelsGetMessagesRequest{Channel: c, ID: ask})
	} else {
		got, err = t.api().MessagesGetMessages(ctx, ask)
	}
	if err != nil {
		return nil, err
	}
	page, ok := got.AsModified()
	if !ok {
		return nil, nil
	}
	t.learn(page.GetUsers(), page.GetChats())
	return page.GetMessages(), nil
}

// message describes one, and remembers it for replies and its file.
func (t *talk) message(m tg.MessageClass) (talkMessage, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var v talkMessage
	from := func(id tg.PeerClass, out bool) {
		v.From = peerID(id)
		if v.From == "" {
			v.From = v.Chat
			if out {
				v.From = "user-" + strconv.FormatInt(t.self, 10)
			}
		}
		v.Name = t.nameLocked(v.From)
	}
	switch m := m.(type) {
	case *tg.Message:
		v = talkMessage{ID: m.ID, Chat: peerID(m.PeerID), Date: m.Date, Out: m.Out, Text: m.Message, Marks: marks(m.Entities),
			Silent: m.Silent, Mentioned: m.Mentioned, Unheard: m.MediaUnread, Protected: m.Noforwards, Reactions: reactions(m.Reactions)}
		from(m.FromID, m.Out)
		if _, edited := m.GetEditDate(); edited && !m.EditHide {
			v.Edited = true
		}
		if m.GroupedID != 0 {
			v.Group = strconv.FormatInt(m.GroupedID, 10)
		}
		if f, ok := m.GetFwdFrom(); ok {
			v.Forwarded = t.nameLocked(peerID(f.FromID))
			if v.Forwarded == "" {
				v.Forwarded = clip(f.FromName, 128)
			}
			if v.Forwarded == "" {
				v.Forwarded = "?"
			}
		}
		var files talkFiles
		v.Media, files = media(m.Media)
		key := messageKey(v.Chat, v.ID)
		if files.small != nil || files.whole != nil {
			if len(t.files) >= talkRemember {
				clear(t.files) // fetch asks for the message again.
			}
			t.files[key] = files
		}
		v.Reply = t.replyLocked(v.Chat, m.ReplyTo)
		quote := talkQuote{ID: v.ID, Name: v.Name, Text: clip(strings.TrimSpace(v.Text), 160)}
		if v.Media != nil {
			quote.Kind = v.Media.Kind
		}
		if len(t.quotes) >= talkRemember {
			clear(t.quotes)
		}
		t.quotes[key] = quote
	case *tg.MessageService:
		v = talkMessage{ID: m.ID, Chat: peerID(m.PeerID), Date: m.Date, Out: m.Out, Silent: true}
		from(m.FromID, m.Out)
		t.serviceLocked(&v, m.Action)
		if v.Service == "" {
			return v, false
		}
	default:
		return v, false
	}
	return v, v.Chat != ""
}

// Under t.mu. A reply whose message is not known has its ID alone.
func (t *talk) replyLocked(chat string, r tg.MessageReplyHeaderClass) *talkQuote {
	h, ok := r.(*tg.MessageReplyHeader)
	if !ok || h.ReplyToMsgID == 0 {
		return nil
	}
	// In a topic, every message answers the one that opened it.
	if _, deeper := h.GetReplyToTopID(); h.ForumTopic && !deeper && !h.Quote {
		return nil
	}
	q := talkQuote{ID: h.ReplyToMsgID}
	if h.ReplyToPeerID == nil {
		if known, ok := t.quotes[messageKey(chat, h.ReplyToMsgID)]; ok {
			q = known
		}
	} else {
		q.Name = t.nameLocked(peerID(h.ReplyToPeerID))
	}
	if h.QuoteText != "" {
		q.Text = clip(h.QuoteText, 160)
	}
	return &q
}

// Under t.mu. What happened in a chat; "other" for what Out! has no words for.
func (t *talk) serviceLocked(v *talkMessage, action tg.MessageActionClass) {
	name := func(ids ...int64) {
		for _, id := range ids {
			v.Names = append(v.Names, t.nameLocked("user-"+strconv.FormatInt(id, 10)))
		}
	}
	switch a := action.(type) {
	case *tg.MessageActionEmpty, *tg.MessageActionHistoryClear, *tg.MessageActionChannelMigrateFrom, *tg.MessageActionChatMigrateTo:
	case *tg.MessageActionChatCreate:
		v.Service, v.Text = "created", a.Title
	case *tg.MessageActionChannelCreate:
		v.Service, v.Text = "created", a.Title
	case *tg.MessageActionChatAddUser:
		if len(a.Users) == 1 && v.From == "user-"+strconv.FormatInt(a.Users[0], 10) {
			v.Service = "joined"
			return
		}
		v.Service = "added"
		name(a.Users...)
	case *tg.MessageActionChatJoinedByLink, *tg.MessageActionChatJoinedByRequest:
		v.Service = "joined"
	case *tg.MessageActionChatDeleteUser:
		v.Service = "removed"
		if v.From == "user-"+strconv.FormatInt(a.UserID, 10) {
			v.Service = "left"
			return
		}
		name(a.UserID)
	case *tg.MessageActionChatEditTitle:
		v.Service, v.Text = "renamed", a.Title
	case *tg.MessageActionChatEditPhoto, *tg.MessageActionChatDeletePhoto:
		v.Service = "picture"
	case *tg.MessageActionPinMessage:
		v.Service = "pinned"
	case *tg.MessageActionContactSignUp:
		v.Service = "signed-up"
	case *tg.MessageActionPhoneCall:
		v.Service = "call"
		_, missed := a.Reason.(*tg.PhoneCallDiscardReasonMissed)
		_, busy := a.Reason.(*tg.PhoneCallDiscardReasonBusy)
		if missed || busy {
			v.Service = "missed-call"
		}
		v.Media = &talkMedia{Kind: "call", Seconds: a.Duration}
	default:
		v.Service = "other"
	}
}

func reactions(r tg.MessageReactions) []talkReact {
	list := []talkReact{}
	for _, c := range r.Results {
		one := talkReact{Count: c.Count}
		_, one.Mine = c.GetChosenOrder()
		switch e := c.Reaction.(type) {
		case *tg.ReactionEmoji:
			one.Emoji = e.Emoticon
		case *tg.ReactionPaid:
			one.Emoji = "⭐"
		}
		list = append(list, one)
	}
	return list
}

func marks(list []tg.MessageEntityClass) []talkMark {
	var found []talkMark
	for _, e := range list {
		m := talkMark{At: e.GetOffset(), Length: e.GetLength()}
		switch e := e.(type) {
		case *tg.MessageEntityBold:
			m.Kind = "bold"
		case *tg.MessageEntityItalic:
			m.Kind = "italic"
		case *tg.MessageEntityUnderline:
			m.Kind = "underline"
		case *tg.MessageEntityStrike:
			m.Kind = "strike"
		case *tg.MessageEntitySpoiler:
			m.Kind = "spoiler"
		case *tg.MessageEntityCode:
			m.Kind = "code"
		case *tg.MessageEntityPre:
			m.Kind = "pre"
		case *tg.MessageEntityBlockquote:
			m.Kind = "quote"
		case *tg.MessageEntityURL:
			m.Kind = "url"
		case *tg.MessageEntityEmail:
			m.Kind = "email"
		case *tg.MessageEntityTextURL:
			m.Kind, m.URL = "link", e.URL
		case *tg.MessageEntityMention, *tg.MessageEntityMentionName:
			m.Kind = "mention"
		default:
			continue
		}
		found = append(found, m)
	}
	return found
}

// talkFiles is where a message's picture and its file are at Telegram.
type talkFiles struct{ small, whole *talkFile }

type talkFile struct {
	at   tg.InputFileLocationClass
	dc   int
	size int64
	name string // In the cache.
	data []byte // What came with the message itself.
	ogg  bool   // Opus, which macOS plays in another box (caf.go).
}

func media(m tg.MessageMediaClass) (*talkMedia, talkFiles) {
	switch m := m.(type) {
	case nil, *tg.MessageMediaEmpty:
	case *tg.MessageMediaPhoto:
		if m.TTLSeconds != 0 {
			return &talkMedia{Kind: "vanishing"}, talkFiles{}
		}
		if p, ok := m.Photo.(*tg.Photo); ok {
			v := &talkMedia{Kind: "photo", Mime: "image/jpeg"}
			return v, photo(v, p)
		}
		return &talkMedia{Kind: "vanishing"}, talkFiles{}
	case *tg.MessageMediaDocument:
		if m.TTLSeconds != 0 {
			return &talkMedia{Kind: "vanishing"}, talkFiles{}
		}
		if d, ok := m.Document.(*tg.Document); ok {
			return document(d)
		}
		return &talkMedia{Kind: "vanishing"}, talkFiles{}
	case *tg.MessageMediaWebPage:
		w, ok := m.Webpage.(*tg.WebPage)
		if !ok {
			return nil, talkFiles{}
		}
		v := &talkMedia{Kind: "link", URL: w.URL, Name: clip(w.SiteName, 64), Title: clip(w.Title, 200), Detail: clip(w.Description, 400)}
		if v.Title == "" && v.Detail == "" && v.Name == "" {
			return nil, talkFiles{}
		}
		var files talkFiles
		if p, ok := w.Photo.(*tg.Photo); ok {
			files = photo(v, p)
			files.whole = nil
		}
		return v, files
	case *tg.MessageMediaGeo:
		return place(m.Geo, "", ""), talkFiles{}
	case *tg.MessageMediaGeoLive:
		return place(m.Geo, "", ""), talkFiles{}
	case *tg.MessageMediaVenue:
		return place(m.Geo, m.Title, m.Address), talkFiles{}
	case *tg.MessageMediaContact:
		return &talkMedia{Kind: "contact", Title: clip(strings.TrimSpace(m.FirstName+" "+m.LastName), 128), Detail: clip(m.PhoneNumber, 32)}, talkFiles{}
	case *tg.MessageMediaPoll:
		var answers []string
		for _, a := range m.Poll.Answers {
			if a, ok := a.(*tg.PollAnswer); ok {
				answers = append(answers, clip(a.Text.Text, 100))
			}
		}
		return &talkMedia{Kind: "poll", Title: clip(m.Poll.Question.Text, 300), Detail: strings.Join(answers, "\n")}, talkFiles{}
	case *tg.MessageMediaDice:
		return &talkMedia{Kind: "dice", Title: m.Emoticon, Detail: strconv.Itoa(m.Value)}, talkFiles{}
	default:
		return &talkMedia{Kind: "other"}, talkFiles{}
	}
	return nil, talkFiles{}
}

func place(g tg.GeoPointClass, title, address string) *talkMedia {
	v := &talkMedia{Kind: "place", Title: clip(title, 128), Detail: clip(address, 200)}
	if g, ok := g.(*tg.GeoPoint); ok {
		at := strconv.FormatFloat(g.Lat, 'f', 6, 64) + "," + strconv.FormatFloat(g.Long, 'f', 6, 64)
		v.URL = "https://maps.apple.com/?ll=" + at + "&q=" + at
	}
	return v
}

// sizeOf is one size of a picture: its type, its dimensions and its bytes
// when they came along.
func sizeOf(s tg.PhotoSizeClass) (kind string, w, h int, n int64, data []byte) {
	switch s := s.(type) {
	case *tg.PhotoSize:
		return s.Type, s.W, s.H, int64(s.Size), nil
	case *tg.PhotoSizeProgressive:
		if len(s.Sizes) > 0 {
			n = int64(s.Sizes[len(s.Sizes)-1])
		}
		return s.Type, s.W, s.H, n, nil
	case *tg.PhotoCachedSize:
		return s.Type, s.W, s.H, int64(len(s.Bytes)), s.Bytes
	}
	return "", 0, 0, 0, nil
}

func blur(sizes []tg.PhotoSizeClass) string {
	for _, s := range sizes {
		if s, ok := s.(*tg.PhotoStrippedSize); ok && len(s.Bytes) > 3 && len(s.Bytes) < 4096 {
			if data, err := thumbnail.Expand(s.Bytes); err == nil {
				return base64.StdEncoding.EncodeToString(data)
			}
		}
	}
	return ""
}

// The picture in a chat is the smallest at least this wide or tall.
const pictureSide = 640

func photo(v *talkMedia, p *tg.Photo) talkFiles {
	var files talkFiles
	var small, large int
	for _, s := range p.Sizes {
		kind, w, h, n, data := sizeOf(s)
		side := max(w, h)
		if side == 0 || kind == "" {
			continue
		}
		f := &talkFile{dc: p.DCID, size: n, data: data, name: "p" + strconv.FormatInt(p.ID, 10) + "-" + kind + ".jpg",
			at: &tg.InputPhotoFileLocation{ID: p.ID, AccessHash: p.AccessHash, FileReference: p.FileReference, ThumbSize: kind}}
		if files.small == nil || small < pictureSide && side > small || side >= pictureSide && side < small {
			files.small, small = f, side
		}
		if files.whole == nil || side > large {
			files.whole, large = f, side
			v.W, v.H, v.Size = w, h, n
		}
	}
	v.Blur, v.Picture = blur(p.Sizes), files.small != nil
	return files
}

func document(d *tg.Document) (*talkMedia, talkFiles) {
	v := &talkMedia{Kind: "file", Size: d.Size, Mime: d.MimeType}
	var moving bool
	for _, a := range d.Attributes {
		switch a := a.(type) {
		case *tg.DocumentAttributeFilename:
			v.Name = cleanName(a.FileName)
		case *tg.DocumentAttributeImageSize:
			v.W, v.H = a.W, a.H
		case *tg.DocumentAttributeVideo:
			v.W, v.H, v.Seconds = a.W, a.H, int(a.Duration+0.5)
			if v.Kind == "file" {
				v.Kind = "video"
			}
			if a.RoundMessage {
				v.Kind = "round"
			}
		case *tg.DocumentAttributeAudio:
			v.Kind, v.Seconds, v.Title, v.Detail = "audio", a.Duration, clip(a.Title, 128), clip(a.Performer, 128)
			if a.Voice {
				v.Kind = "voice"
			}
		case *tg.DocumentAttributeSticker:
			v.Kind, v.Title = "sticker", a.Alt
		case *tg.DocumentAttributeAnimated:
			moving = true
		}
	}
	if moving && v.Kind != "sticker" {
		v.Kind = "gif"
	}
	id := strconv.FormatInt(d.ID, 10)
	if v.Name == "" {
		v.Name = v.Kind + extension(d.MimeType)
	}
	at := func(thumb string) tg.InputFileLocationClass {
		return &tg.InputDocumentFileLocation{ID: d.ID, AccessHash: d.AccessHash, FileReference: d.FileReference, ThumbSize: thumb}
	}
	files := talkFiles{whole: &talkFile{at: at(""), dc: d.DCID, size: d.Size, name: "d" + id + "/" + v.Name, ogg: v.Kind == "voice"}}
	var small int
	for _, s := range d.Thumbs {
		kind, w, h, n, data := sizeOf(s)
		if side := max(w, h); kind != "" && side > small {
			small = side
			files.small = &talkFile{at: at(kind), dc: d.DCID, size: n, data: data, name: "d" + id + "-" + kind + ".jpg"}
			if v.W == 0 {
				v.W, v.H = w, h
			}
		}
	}
	// A sticker that does not move is its own picture.
	if v.Kind == "sticker" && d.MimeType == "image/webp" {
		files.small = files.whole
	}
	v.Blur, v.Picture = blur(d.Thumbs), files.small != nil
	return v, files
}

func extension(kind string) string {
	switch kind {
	case "audio/ogg":
		return ".ogg"
	case "video/mp4":
		return ".mp4"
	case "image/jpeg":
		return ".jpg"
	case "image/webp":
		return ".webp"
	}
	if list, err := mime.ExtensionsByType(kind); err == nil && len(list) > 0 {
		return list[0]
	}
	return ""
}

// cleanName is a name someone else chose, as one this Mac can keep.
func cleanName(name string) string {
	name = strings.Map(func(r rune) rune {
		switch {
		case r == '/' || r == ':' || r == '\\':
			return '-'
		case r < 32 || r == 127 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200e || r == 0x200f:
			// Also the marks that turn a name's end around, to hide what it is.
			return -1
		}
		return r
	}, name)
	name = strings.TrimLeft(strings.TrimSpace(name), ".")
	for len(name) > 200 {
		dot := strings.LastIndex(name, ".")
		if dot <= 0 || len(name)-dot > 20 {
			dot = len(name)
		}
		stem := []rune(name[:dot])
		if len(stem) < 2 {
			return "file"
		}
		name = string(stem[:len(stem)-1]) + name[dot:]
	}
	if name == "" {
		return "file"
	}
	return name
}
