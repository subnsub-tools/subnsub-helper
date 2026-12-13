package main

import (
	"context"
	"errors"
	"mime"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/gotd/td/telegram/uploader"
	"github.com/gotd/td/tg"
	"github.com/gotd/td/tgerr"
)

var errTalkArgs = errors.New("bad arguments")

// The most characters Telegram takes under a picture or a file.
const captionMax = 1024

func (t *talk) mentionEntities(part string, startUTF16 int, mentions []talkMention) []tg.MessageEntityClass {
	if len(mentions) == 0 {
		return nil
	}
	partLen := len(utf16.Encode([]rune(part)))
	if partLen == 0 {
		return nil
	}
	var out []tg.MessageEntityClass
	for _, m := range mentions {
		rel := m.At - startUTF16
		if rel < 0 || m.Length <= 0 || rel+m.Length > partLen {
			continue
		}
		kind, n := splitID(m.User)
		if kind != "user" {
			continue
		}
		t.mu.Lock()
		u := t.users[n]
		var hash int64
		ok := u != nil && !u.Min
		if ok {
			hash = u.AccessHash
		}
		t.mu.Unlock()
		if !ok {
			continue
		}
		out = append(out, &tg.InputMessageEntityMentionName{
			Offset: rel,
			Length: m.Length,
			UserID: &tg.InputUser{UserID: n, AccessHash: hash},
		})
	}
	return out
}

func replyTo(id int) tg.InputReplyToClass {
	if id <= 0 {
		return nil
	}
	return &tg.InputReplyToMessage{ReplyToMsgID: id}
}

// once sends with the random_id Out! chose: sent again after an answer that
// never came, Telegram says it has it, and that is a success.
func once(ctx context.Context, send func() (tg.UpdatesClass, error)) (map[string]any, error) {
	var got tg.UpdatesClass
	err := retry(ctx, func() (err error) { got, err = send(); return err })
	if tgerr.Is(err, "RANDOM_ID_DUPLICATE") {
		return map[string]any{"message_id": 0, "date": time.Now().Unix()}, nil
	}
	if err != nil {
		return nil, err
	}
	v := map[string]any{"message_id": messageID(got), "date": time.Now().Unix()}
	if short, ok := got.(*tg.UpdateShortSentMessage); ok {
		v["date"], v["marks"] = short.Date, marks(short.Entities)
	}
	return v, nil
}

func (t *talk) say(ctx context.Context, r request) (map[string]any, error) {
	to, err := t.target(r)
	item, bad := strconv.ParseInt(r.Item, 10, 64)
	parts := pieces(r.Text, messageMax)
	if err != nil || bad != nil || len(parts) == 0 {
		return nil, errTalkArgs
	}
	var first map[string]any
	offset := 0
	for i, part := range parts {
		q := &tg.MessagesSendMessageRequest{Peer: to, Message: part, RandomID: item + int64(i), ClearDraft: i == 0}
		if reply := replyTo(r.Reply); reply != nil && i == 0 {
			q.SetReplyTo(reply)
		}
		if ents := t.mentionEntities(part, offset, r.Mentions); len(ents) > 0 {
			q.SetEntities(ents)
		}
		offset += len(utf16.Encode([]rune(part)))
		var got tg.UpdatesClass
		v, err := once(ctx, func() (_ tg.UpdatesClass, err error) { got, err = t.api().MessagesSendMessage(ctx, q); return got, err })
		if err != nil {
			return nil, err
		}
		if short, ok := got.(*tg.UpdateShortSentMessage); ok {
			t.said(ctx, r.Chat.ID, part, q, short)
		}
		if first == nil {
			first = v
		}
	}
	first["parts"] = len(parts)
	return first, nil
}

// said passes on a text to a person as any other message: Telegram answers with
// its number alone, and the other Macs looking on were not told of it.
func (t *talk) said(ctx context.Context, chat, text string, q *tg.MessagesSendMessageRequest, got *tg.UpdateShortSentMessage) {
	_, n := splitID(chat)
	t.mu.Lock()
	m := &tg.Message{Out: true, ID: got.ID, FromID: &tg.PeerUser{UserID: t.self}, PeerID: &tg.PeerUser{UserID: n}, Message: text, Date: got.Date, Entities: got.Entities}
	t.mu.Unlock()
	if reply, ok := q.GetReplyTo(); ok {
		if reply, ok := reply.(*tg.InputReplyToMessage); ok {
			m.SetReplyTo(&tg.MessageReplyHeader{ReplyToMsgID: reply.ReplyToMsgID})
		}
	}
	if got.Media != nil {
		m.SetMedia(got.Media)
	}
	t.tell(ctx, "message", m)
}

// share sends a picture as Telegram's own apps do, made smaller by Telegram,
// or a file as it is.
func (t *talk) share(ctx context.Context, r request) (map[string]any, error) {
	to, err := t.target(r)
	item, bad := strconv.ParseInt(r.Item, 10, 64)
	if err != nil || bad != nil || r.Path == "" || r.Name == "" || len(pieces(r.Text, captionMax)) > 1 {
		return nil, errTalkArgs
	}
	progress := &uploadProgress{item: r.Item, out: t.s.out}
	progress.report(0)
	up := uploader.NewUploader(t.api()).WithProgress(progress)
	var file tg.InputFileClass
	if err := retry(ctx, func() (err error) { file, err = up.FromPath(ctx, r.Path); return err }); err != nil {
		return nil, err
	}
	var what tg.InputMediaClass = &tg.InputMediaUploadedPhoto{File: file}
	if !r.Photo {
		kind := mime.TypeByExtension(strings.ToLower(filepath.Ext(r.Name)))
		if kind == "" {
			kind = "application/octet-stream"
		}
		doc := &tg.InputMediaUploadedDocument{File: file, MimeType: kind, Attributes: []tg.DocumentAttributeClass{&tg.DocumentAttributeFilename{FileName: r.Name}}}
		if strings.HasPrefix(kind, "video/") && r.W > 0 && r.H > 0 {
			doc.Attributes = append(doc.Attributes, &tg.DocumentAttributeVideo{W: r.W, H: r.H, Duration: float64(r.Seconds), SupportsStreaming: true})
			if r.Thumb != "" {
				if thumb, err := uploader.NewUploader(t.api()).FromPath(ctx, r.Thumb); err == nil {
					doc.SetThumb(thumb)
				}
			}
		} else {
			doc.ForceFile = true
		}
		what = doc
	}
	caption := strings.TrimSpace(r.Text)
	q := &tg.MessagesSendMediaRequest{Peer: to, Media: what, Message: caption, RandomID: item}
	if reply := replyTo(r.Reply); reply != nil {
		q.SetReplyTo(reply)
	}
	if ents := t.mentionEntities(caption, 0, r.Mentions); len(ents) > 0 {
		q.SetEntities(ents)
	}
	v, err := once(ctx, func() (tg.UpdatesClass, error) { return t.api().MessagesSendMedia(ctx, q) })
	if err == nil {
		progress.report(100)
	}
	return v, err
}

func (t *talk) edit(ctx context.Context, r request) (map[string]any, error) {
	to, err := t.target(r)
	text := strings.TrimSpace(r.Text)
	if err != nil || r.Message <= 0 || text == "" || len(pieces(text, messageMax)) > 1 {
		return nil, errTalkArgs
	}
	q := &tg.MessagesEditMessageRequest{Peer: to, ID: r.Message}
	q.SetMessage(text)
	if ents := t.mentionEntities(text, 0, r.Mentions); len(ents) > 0 {
		q.SetEntities(ents)
	}
	_, err = t.api().MessagesEditMessage(ctx, q)
	if tgerr.Is(err, "MESSAGE_NOT_MODIFIED") {
		err = nil
	}
	return nil, err
}

// delete takes messages away for this account, or for everyone with all. In a
// supergroup there is only for everyone.
func (t *talk) delete(ctx context.Context, r request) (map[string]any, error) {
	to, err := t.target(r)
	if err != nil || len(r.Messages) == 0 || len(r.Messages) > historyMost {
		return nil, errTalkArgs
	}
	chat := ""
	if c := inputChannel(to); c != nil {
		chat = r.Chat.ID
		_, err = t.api().ChannelsDeleteMessages(ctx, &tg.ChannelsDeleteMessagesRequest{Channel: c, ID: r.Messages})
	} else {
		_, err = t.api().MessagesDeleteMessages(ctx, &tg.MessagesDeleteMessagesRequest{Revoke: r.All, ID: r.Messages})
	}
	if err == nil {
		// Telegram tells the others signed in, not the one that asked.
		t.s.out.send(map[string]any{"event": "deleted", "chat": chat, "messages": r.Messages})
	}
	return nil, err
}

func (t *talk) react(ctx context.Context, r request) (map[string]any, error) {
	to, err := t.target(r)
	if err != nil || r.Message <= 0 {
		return nil, errTalkArgs
	}
	q := &tg.MessagesSendReactionRequest{Peer: to, MsgID: r.Message}
	if emoji := strings.TrimSpace(r.Emoji); emoji != "" {
		q.AddToRecent = true
		q.SetReaction([]tg.ReactionClass{&tg.ReactionEmoji{Emoticon: emoji}})
	} else {
		q.SetReaction([]tg.ReactionClass{})
	}
	_, err = t.api().MessagesSendReaction(ctx, q)
	if tgerr.Is(err, "MESSAGE_NOT_MODIFIED") {
		err = nil
	}
	return nil, err
}

func (t *talk) forward(ctx context.Context, r request) (map[string]any, error) {
	from, err := t.target(r)
	to, ok := t.input(r.To)
	item, bad := strconv.ParseInt(r.Item, 10, 64)
	if err != nil || !ok || bad != nil || r.Message <= 0 {
		return nil, errTalkArgs
	}
	q := &tg.MessagesForwardMessagesRequest{
		FromPeer: from,
		ID:       []int{r.Message},
		RandomID: []int64{item},
		ToPeer:   to,
	}
	return once(ctx, func() (tg.UpdatesClass, error) { return t.api().MessagesForwardMessages(ctx, q) })
}
