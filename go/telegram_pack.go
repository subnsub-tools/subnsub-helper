package main

// telegram_pack.go — what the backup of History (history_backup.go) asks of
// the Telegram program: where a backup goes now, a file sent there, one
// brought back by its message, and a message deleted.

import (
	"context"
	"errors"
	"strings"
	"time"
)

// tgPlace is an account and one of its chats.
type tgPlace struct {
	Account string `json:"account"`
	Chat    string `json:"chat,omitempty"` // None: Saved Messages.
	Hash    string `json:"hash,omitempty"`
}

func (p tgPlace) request(op string) map[string]any {
	req := map[string]any{"op": op}
	if p.Chat != "" {
		req["chat"] = map[string]any{"id": p.Chat, "hash": p.Hash}
	}
	return req
}

// tgPackPlace is where backups go now, with the Shelf items sent there
// already and the message each is in.
func tgPackPlace() (tgPlace, map[string]int, string) {
	var at tgPlace
	if !primaryIsPrimary() {
		return at, nil, "not-primary"
	}
	tgEnsure()
	tgRun.Lock()
	defer tgRun.Unlock()
	app := tgReadApp()
	if app == nil {
		return at, nil, "telegram-off"
	}
	if tgRun.stopping || app.Pending != "" {
		return at, nil, "not-ready"
	}
	profile := app.profile(app.Active)
	if profile == nil || !profile.Valid || tgRun.st.State == "signed-out" {
		return at, nil, "signed-out"
	}
	if tgRun.st.State != "on" || tgRun.proc == nil || tgRun.proc.owner != app.Active {
		return at, nil, "not-ready"
	}
	if profile.Settings.Paused {
		return at, nil, "paused"
	}
	at.Account = app.Active
	if chat := profile.chat().ID; chat != tgSelf {
		at.Chat, at.Hash = chat, profile.Chat.Hash
	}
	sent, err := tgSentLocked(app.Active)
	if err != nil {
		return at, nil, "failed"
	}
	items := map[string]int{}
	for k, mid := range sent {
		chat, item, named := strings.Cut(k, "/")
		if !named {
			chat, item = "", k
		}
		if chat == at.Chat && mid > 0 {
			items[item] = mid
		}
	}
	return at, items, ""
}

// tgPackAsk has the Telegram program do one of those things as the account,
// and waits for it, limit at the most. id is what its progress and a stop go
// by. Ended with ctx.
func tgPackAsk(ctx context.Context, account, id string, req map[string]any, limit time.Duration) (map[string]any, string) {
	tgRun.Lock()
	app, p := tgReadApp(), tgRun.proc
	code := ""
	switch {
	case !primaryIsPrimary():
		code = "not-primary"
	case app == nil:
		code = "telegram-off"
	case app.Active != account:
		code = "other-account"
	case tgRun.stopping || app.Pending != "" || p == nil || tgRun.st.State != "on" || p.owner != account:
		code = "not-ready"
	case tgRun.sending[id] != nil:
		code = "busy"
	case ctx.Err() != nil:
		code = "cancelled"
	}
	if code != "" {
		tgRun.Unlock()
		return nil, code
	}
	req["item"] = id
	wait := p.submit(req)
	if wait == nil {
		tgRun.Unlock()
		return nil, "busy"
	}
	f := &tgFlight{proc: p, account: account, item: id, manual: true, done: make(chan struct{})}
	if tgRun.sending == nil {
		tgRun.sending = map[string]*tgFlight{}
	}
	tgRun.sending[id] = f
	tgRun.Unlock()
	go func() {
		select {
		case <-ctx.Done():
			tgRun.Lock()
			f.stop()
			tgRun.Unlock()
		case <-f.done:
		}
	}()
	sctx, cancel := context.WithTimeout(context.Background(), limit)
	m, err := wait(sctx)
	cancel()
	if errors.Is(err, context.DeadlineExceeded) {
		p.cmd.Process.Kill()
		<-p.done
	}
	tgRun.Lock()
	defer tgRun.Unlock()
	delete(tgRun.sending, id)
	close(f.done)
	if err != nil {
		if f.stopped {
			return nil, "cancelled"
		}
		return nil, "unreachable"
	}
	if m["ok"] != true {
		code := tgCode(m["error"])
		if code == "signed-out" && tgRun.proc == p {
			tgSignedOutLocked()
		}
		return nil, code
	}
	return m, ""
}

// tgPackProgress is how far what goes by id is, in percent.
func tgPackProgress(id string) int {
	tgRun.Lock()
	defer tgRun.Unlock()
	if f := tgRun.sending[id]; f != nil {
		return f.progress
	}
	return 0
}

// tgPackAccounts are the accounts Telegram is set up with, on or off.
func tgPackAccounts() (known map[string]bool, active string) {
	tgRun.Lock()
	defer tgRun.Unlock()
	known = map[string]bool{}
	if app := tgReadKept(); app != nil {
		for _, p := range app.Profiles {
			known[p.Account] = true
		}
		active = app.Active
	}
	return known, active
}

// tgPackWait is how long a file of this size may take on its way: a slow road
// included, at 256 KiB a second.
func tgPackWait(size int64) time.Duration {
	return tgSendWait + time.Duration(size/(256<<10))*time.Second
}
