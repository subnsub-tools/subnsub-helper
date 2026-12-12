package main

import (
	"context"
	"encoding/json"
	"regexp"
	"time"
)

// Where an account's backups go: Saved Messages, or the one chat the owner
// picked from that account's own list. The primary asks its client for the
// list and keeps the choice with the account, for every Mac.

const (
	tgSelf      = "self"
	tgChatsWait = 45 * time.Second // A long list comes in several requests.
)

var tgChatRE = regexp.MustCompile(`^(user|group|channel)-[1-9][0-9]{0,18}$`)

type tgChat struct {
	ID       string `json:"id"`
	Name     string `json:"name,omitempty"`
	Username string `json:"username,omitempty"`
	Kind     string `json:"kind,omitempty"`
}

// Never serialize a peer as the answer to a Mac: the hash stays here.
type tgPeer struct {
	tgChat
	Hash string `json:"hash,omitempty"`
}

func (p *tgProfile) chat() tgChat {
	if p.Chat == nil {
		return tgChat{ID: tgSelf}
	}
	return p.Chat.tgChat
}

func tgChats(ctx context.Context, a tgAsk) ([]tgChat, string) {
	if len(a.Query) > 256 {
		return nil, "bad-args"
	}
	tgRun.Lock()
	app, p := tgReadApp(), tgRun.proc
	if tgRun.stopping || app == nil || app.Pending != "" || a.Account == "" || a.Account != app.Active {
		tgRun.Unlock()
		return nil, "stale"
	}
	if p == nil || tgRun.st.State != "on" || p.owner != a.Account {
		tgRun.Unlock()
		return nil, "not-ready"
	}
	wait := p.submit(map[string]any{"op": "chats", "query": a.Query})
	tgRun.Unlock()
	if wait == nil {
		return nil, "busy"
	}
	cctx, cancel := context.WithTimeout(ctx, tgChatsWait)
	defer cancel()
	m, err := wait(cctx)
	if err != nil {
		return nil, "unreachable"
	}
	if m["ok"] != true {
		return nil, tgCode(m["error"])
	}
	var peers []tgPeer
	if b, err := json.Marshal(m["chats"]); err != nil || json.Unmarshal(b, &peers) != nil {
		return nil, "failed"
	}
	tgRun.Lock()
	defer tgRun.Unlock()
	if tgRun.proc != p {
		return nil, "stale"
	}
	if p.chats == nil {
		p.chats = map[string]tgPeer{}
	}
	chats := []tgChat{}
	for _, peer := range peers {
		if tgChatRE.MatchString(peer.ID) {
			p.chats[peer.ID] = peer
			chats = append(chats, peer.tgChat)
		}
	}
	// The chosen chat may have been renamed since.
	if app = tgReadApp(); app != nil {
		if cur := app.profile(a.Account); cur != nil && cur.Chat != nil {
			if peer, ok := p.chats[cur.Chat.ID]; ok && peer != *cur.Chat {
				cur.Chat = &peer
				if app.save() != nil {
					return nil, "failed"
				}
			}
		}
	}
	return chats, ""
}

// With tgRun held, for the account that is in use. A new boundary makes every
// Mac look again before it sends, and what is on its way to the old chat
// stops: it waits with that chat's other items until it is chosen again.
func tgChoose(app *tgApp, a tgAsk) string {
	p := app.profile(a.Account)
	switch a.Chat {
	case "":
		return "unknown-op" // A helper on the way from before the choice dropped it.
	case p.chat().ID:
		return ""
	case tgSelf:
		p.Chat = nil
	default:
		if tgRun.proc == nil {
			return "not-ready"
		}
		peer, ok := tgRun.proc.chats[a.Chat]
		if !ok {
			return "stale" // Listed by a client that has ended since.
		}
		p.Chat = &peer
	}
	app.resetSince()
	if app.save() != nil {
		return "failed"
	}
	for _, f := range tgRun.sending {
		f.stop()
	}
	return ""
}
