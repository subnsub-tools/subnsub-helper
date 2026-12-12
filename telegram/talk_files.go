package main

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/gotd/td/telegram/downloader"
	"github.com/gotd/td/tg"
	"github.com/gotd/td/tgerr"
)

// Pictures and files fetched are kept up to this much, the latest used ones.
const cacheMost = 1 << 30

// With --talk a Mac takes a copy at once.
const carriedMost = 256 << 20

const inUse = 30 * time.Minute

func (t *talk) cache() string { return filepath.Join(t.s.dir, "cache") }

func (t *talk) fetch(ctx context.Context, r request) (map[string]any, error) {
	if r.Chat == nil || r.Message <= 0 {
		return nil, errTalkArgs
	}
	if r.Item != "" {
		// Out! can stop a long one.
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		t.mu.Lock()
		t.jobs[r.Item] = cancel
		t.mu.Unlock()
		defer func() {
			cancel()
			t.mu.Lock()
			delete(t.jobs, r.Item)
			t.mu.Unlock()
		}()
	}
	key := messageKey(r.Chat.ID, r.Message)
	find := func() *talkFile {
		t.mu.Lock()
		defer t.mu.Unlock()
		if r.Big {
			return t.files[key].whole
		}
		return t.files[key].small
	}
	// A place at Telegram is good for a while; the message knows the new one.
	again := func() error {
		found, err := t.byID(ctx, r.Chat.ID, []int{r.Message})
		for _, m := range found {
			t.message(m)
		}
		return err
	}
	f := find()
	if f == nil {
		if err := again(); err != nil {
			return nil, err
		}
		if f = find(); f == nil {
			return nil, errTalkArgs
		}
	}
	path, err := t.keep(ctx, f, r)
	if tgerr.Is(err, "FILE_REFERENCE_EXPIRED", "FILE_REFERENCE_EMPTY", "FILE_REFERENCE_INVALID") {
		if err = again(); err == nil {
			if f = find(); f != nil {
				path, err = t.keep(ctx, f, r)
			}
		}
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"path": path}, nil
}

func (t *talk) face(ctx context.Context, r request) (map[string]any, error) {
	to, err := t.target(r)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	var id int64
	var dc int
	switch kind, n := splitID(r.Chat.ID); kind {
	case "user":
		if p, ok := t.users[n].Photo.(*tg.UserProfilePhoto); ok {
			id, dc = p.PhotoID, p.DCID
		}
	case "group":
		if g := t.groups[n]; g != nil {
			if p, ok := g.Photo.(*tg.ChatPhoto); ok {
				id, dc = p.PhotoID, p.DCID
			}
		}
	case "channel":
		if p, ok := t.channels[n].Photo.(*tg.ChatPhoto); ok {
			id, dc = p.PhotoID, p.DCID
		}
	}
	t.mu.Unlock()
	if id == 0 {
		return nil, errTalkArgs
	}
	path, err := t.keep(ctx, &talkFile{at: &tg.InputPeerPhotoFileLocation{Peer: to, PhotoID: id}, dc: dc, name: "f" + strconv.FormatInt(id, 10) + ".jpg"}, request{})
	if err != nil {
		return nil, err
	}
	return map[string]any{"path": path}, nil
}

// counting says how far a file is, for the item Out! named.
type counting struct {
	io.WriterAt
	total int64
	done  atomic.Int64
	say   *uploadProgress
}

func (c *counting) WriteAt(p []byte, at int64) (int, error) {
	n, err := c.WriterAt.WriteAt(p, at)
	if c.say != nil && c.total > 0 {
		c.say.report(int(min(99, 100*c.done.Add(int64(n))/c.total)))
	}
	return n, err
}

// keep puts a file in the cache, unless it is there, and says where.
func (t *talk) keep(ctx context.Context, f *talkFile, r request) (string, error) {
	path := filepath.Join(t.cache(), filepath.FromSlash(f.name))
	ready := path
	if f.ogg {
		ready = path + ".caf"
	}
	if _, err := os.Stat(ready); err == nil {
		now := time.Now()
		os.Chtimes(ready, now, now)
		return ready, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	select {
	case t.fetching <- struct{}{}:
		defer func() { <-t.fetching }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".part-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if f.data != nil {
		_, err = tmp.Write(f.data)
	} else {
		to := &counting{WriterAt: tmp, total: f.size}
		if r.Item != "" {
			to.say = &uploadProgress{item: r.Item, out: t.s.out}
			to.say.report(0)
		}
		err = retry(ctx, func() error {
			dc, err := t.s.client.FileDC(ctx, f.dc)
			if err != nil {
				return err
			}
			to.done.Store(0)
			_, err = downloader.NewDownloader().Download(tg.NewClient(dc), f.at).WithThreads(4).Parallel(ctx, to)
			return err
		})
	}
	if err == nil {
		err = tmp.Close()
	}
	if err != nil {
		return "", err
	}
	if f.ogg {
		if err := oggToCAF(tmp.Name(), ready); err == nil {
			return ready, nil
		}
		// Not what it says it is: the file itself, and Out! says it cannot play it.
	}
	return path, os.Rename(tmp.Name(), path)
}

// tidy runs as the chats begin and now and then after: what was used longest
// ago goes first, and nothing that may be on its way to a Mac.
func (t *talk) tidy(most int64) {
	type kept struct {
		path string
		size int64
		used time.Time
	}
	var all []kept
	var sum int64
	filepath.WalkDir(t.cache(), func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			all = append(all, kept{path, info.Size(), info.ModTime()})
			sum += info.Size()
		}
		return nil
	})
	slices.SortFunc(all, func(a, b kept) int { return a.used.Compare(b.used) })
	for _, k := range all {
		if sum <= most || time.Since(k.used) < inUse {
			return
		}
		if os.Remove(k.path) == nil {
			sum -= k.size
			os.Remove(filepath.Dir(k.path)) // Goes only when it is empty.
		}
	}
}
