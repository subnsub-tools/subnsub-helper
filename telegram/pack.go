package main

import (
	"context"
	"errors"
	"os"

	"github.com/gotd/td/telegram/downloader"
	"github.com/gotd/td/tg"
)

// What the backups of History need besides sending (helper/go/history_backup.go):
// a file sent before brought back by its message, and a message taken away.

var errPackMissing = errors.New("no such message, or no file in it")

// A download or a deletion is stopped by its item, as a send is.
func (s *shelf) pack(ctx context.Context, r request) {
	ctx, cancel := context.WithCancel(ctx)
	s.packs[r.Item] = cancel
	go func() {
		defer cancel()
		var err error
		v := map[string]any{"id": r.ID, "ok": true}
		if r.Op == "take" {
			v["size"], err = s.take(ctx, r)
		} else {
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

// take writes the file a message holds to r.Path, and says how long it is.
func (s *shelf) take(ctx context.Context, r request) (int64, error) {
	to, _ := r.Chat.peer()
	ask := []tg.InputMessageClass{&tg.InputMessageID{ID: r.Message}}
	var got tg.MessagesMessagesClass
	err := retry(ctx, func() (err error) {
		if c := inputChannel(to); c != nil {
			got, err = s.client.API().ChannelsGetMessages(ctx, &tg.ChannelsGetMessagesRequest{Channel: c, ID: ask})
		} else {
			got, err = s.client.API().MessagesGetMessages(ctx, ask)
		}
		return err
	})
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

// packDocument is the file in the message asked for. In a chat that is not a
// channel the numbers are the account's own, so only that message counts.
func packDocument(got tg.MessagesMessagesClass, id int) *tg.Document {
	page, ok := got.AsModified()
	if !ok {
		return nil
	}
	for _, m := range page.GetMessages() {
		msg, ok := m.(*tg.Message)
		if !ok || msg.ID != id {
			continue
		}
		media, ok := msg.Media.(*tg.MessageMediaDocument)
		if !ok {
			return nil
		}
		doc, _ := media.Document.(*tg.Document)
		return doc
	}
	return nil
}

// unsend deletes messages for everyone in the chat. One deleted already is no
// error to Telegram.
func (s *shelf) unsend(ctx context.Context, r request) error {
	to, _ := r.Chat.peer()
	return retry(ctx, func() (err error) {
		if c := inputChannel(to); c != nil {
			_, err = s.client.API().ChannelsDeleteMessages(ctx, &tg.ChannelsDeleteMessagesRequest{Channel: c, ID: r.Messages})
		} else {
			_, err = s.client.API().MessagesDeleteMessages(ctx, &tg.MessagesDeleteMessagesRequest{Revoke: true, ID: r.Messages})
		}
		return err
	})
}
