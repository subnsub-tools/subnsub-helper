package main

import (
	"context"
	"errors"
	"os"

	"github.com/gotd/td/telegram/downloader"
	"github.com/gotd/td/tg"
)

// What the backups of History need besides sending (helper/go/history_backup.go):
// which messages are still there, a file sent before brought back by its
// message, and a message taken away.

var errPackMissing = errors.New("no such message, or no file in it")

// A download or a deletion is stopped by its item, as a send is.
func (s *shelf) pack(ctx context.Context, r request) {
	ctx, cancel := context.WithCancel(ctx)
	s.packs[r.Item] = cancel
	go func() {
		defer cancel()
		var err error
		v := map[string]any{"id": r.ID, "ok": true}
		switch r.Op {
		case "take":
			v["size"], err = s.take(ctx, r)
		case "look":
			v["found"], err = s.look(ctx, r)
		default:
			err = s.unsend(ctx, r)
		}
		s.mu.Lock()
		delete(s.packs, r.Item)
		s.mu.Unlock()
		switch {
		case errors.Is(err, errPackMissing):
			s.out.reply(r.ID, "missing")
		case err != nil:
			s.out.reply(r.ID, errCode(err))
		default:
			s.out.send(v)
		}
	}()
}

// Messages asked about at once: Telegram takes no more.
const packLookMax = 100

// messages asks for these of the chat, by their numbers.
func (s *shelf) messages(ctx context.Context, r request, ids ...int) (tg.MessagesMessagesClass, error) {
	to, _ := r.Chat.peer()
	ask := make([]tg.InputMessageClass, 0, len(ids))
	for _, id := range ids {
		ask = append(ask, &tg.InputMessageID{ID: id})
	}
	var got tg.MessagesMessagesClass
	err := retry(ctx, func() (err error) {
		if c := inputChannel(to); c != nil {
			got, err = s.client.API().ChannelsGetMessages(ctx, &tg.ChannelsGetMessagesRequest{Channel: c, ID: ask})
		} else {
			got, err = s.client.API().MessagesGetMessages(ctx, ask)
		}
		return err
	})
	return got, err
}

// packFound is a message that is there. Size: of the file in it, -1 for none.
type packFound struct {
	Message int   `json:"message"`
	Size    int64 `json:"size"`
}

// look says which of the messages are still there.
func (s *shelf) look(ctx context.Context, r request) ([]packFound, error) {
	got, err := s.messages(ctx, r, r.Messages...)
	if err != nil {
		return nil, err
	}
	if _, ok := got.AsModified(); !ok {
		// Not an answer about them: nothing is said, rather than that they are gone.
		return nil, errors.New("no messages in the answer")
	}
	found := []packFound{}
	for _, id := range r.Messages {
		if packMessage(got, id) == nil {
			continue
		}
		f := packFound{Message: id, Size: -1}
		if doc := packDocument(got, id); doc != nil {
			f.Size = doc.Size
		}
		found = append(found, f)
	}
	return found, nil
}

// take writes the file a message holds to r.Path, and says how long it is.
func (s *shelf) take(ctx context.Context, r request) (int64, error) {
	got, err := s.messages(ctx, r, r.Message)
	if err != nil {
		return 0, err
	}
	doc := packDocument(got, r.Message)
	if doc == nil {
		return 0, errPackMissing
	}
	f, err := os.OpenFile(r.Path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	out := &counting{WriterAt: f, total: doc.Size, say: &uploadProgress{item: r.Item, out: s.out}}
	out.say.report(0)
	at := &tg.InputDocumentFileLocation{ID: doc.ID, AccessHash: doc.AccessHash, FileReference: doc.FileReference}
	err = retry(ctx, func() error {
		dc, err := s.client.FileDC(ctx, doc.DCID)
		if err != nil {
			return err
		}
		out.done.Store(0)
		_, err = downloader.NewDownloader().Download(tg.NewClient(dc), at).WithThreads(4).Parallel(ctx, out)
		return err
	})
	if err != nil {
		return 0, err
	}
	return doc.Size, f.Close()
}

// packMessage is the message asked for; nil for one that was deleted. In a
// chat that is not a channel the numbers are the account's own, so only that
// message counts.
func packMessage(got tg.MessagesMessagesClass, id int) *tg.Message {
	page, ok := got.AsModified()
	if !ok {
		return nil
	}
	for _, m := range page.GetMessages() {
		if msg, ok := m.(*tg.Message); ok && msg.ID == id {
			return msg
		}
	}
	return nil
}

// packDocument is the file in the message asked for.
func packDocument(got tg.MessagesMessagesClass, id int) *tg.Document {
	msg := packMessage(got, id)
	if msg == nil {
		return nil
	}
	media, ok := msg.Media.(*tg.MessageMediaDocument)
	if !ok {
		return nil
	}
	doc, _ := media.Document.(*tg.Document)
	return doc
}

// unsend deletes messages for everyone in the chat. One deleted already is no
// error to Telegram. With a size, the one message named is deleted only while
// it holds a file as long as that: a number that came from another machine
// takes nothing else with it.
func (s *shelf) unsend(ctx context.Context, r request) error {
	to, _ := r.Chat.peer()
	if r.Size > 0 {
		if len(r.Messages) != 1 {
			return errPackMissing
		}
		got, err := s.messages(ctx, r, r.Messages[0])
		if err != nil {
			return err
		}
		if doc := packDocument(got, r.Messages[0]); doc == nil || doc.Size != r.Size {
			return errPackMissing
		}
	}
	return retry(ctx, func() (err error) {
		if c := inputChannel(to); c != nil {
			_, err = s.client.API().ChannelsDeleteMessages(ctx, &tg.ChannelsDeleteMessagesRequest{Channel: c, ID: r.Messages})
		} else {
			_, err = s.client.API().MessagesDeleteMessages(ctx, &tg.MessagesDeleteMessagesRequest{Revoke: true, ID: r.Messages})
		}
		return err
	})
}
