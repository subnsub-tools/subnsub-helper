package main

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/gotd/td/telegram/message/peer"
	"github.com/gotd/td/telegram/query/dialogs"
	"github.com/gotd/td/tg"
)

const (
	// Dialogs read at most, the most recent first, and chats in one answer.
	chatsLoad  = 1000
	chatsShown = 60
	// One list serves the letters typed into a search.
	chatsFresh = time.Minute
	// Telegram's own service notifications: a user nobody can write to.
	serviceUser = 777000
)

// A chat the owner may choose instead of Saved Messages. The access hash is
// Telegram's, for this account alone; it travels as a string, since the
// helper reads numbers as floats.
type chat struct {
	ID       string `json:"id"` // user-…, group-… or channel-…, with Telegram's ID
	Name     string `json:"name,omitempty"`
	Username string `json:"username,omitempty"`
	Kind     string `json:"kind,omitempty"` // person, bot, group or channel
	Hash     string `json:"hash,omitempty"`
}

// No chat named is Saved Messages. A name that cannot be read is an error,
// never Saved Messages.
func (c *chat) peer() (tg.InputPeerClass, bool) {
	if c == nil {
		return &tg.InputPeerSelf{}, true
	}
	kind, num, _ := strings.Cut(c.ID, "-")
	id, err := strconv.ParseInt(num, 10, 64)
	if err != nil || id <= 0 {
		return nil, false
	}
	if kind == "group" {
		return &tg.InputPeerChat{ChatID: id}, true
	}
	hash, err := strconv.ParseInt(c.Hash, 10, 64)
	if err != nil {
		return nil, false
	}
	switch kind {
	case "user":
		return &tg.InputPeerUser{UserID: id, AccessHash: hash}, true
	case "channel":
		return &tg.InputPeerChannel{ChannelID: id, AccessHash: hash}, true
	}
	return nil, false
}

// An item is sent once to each chat.
func (r request) key() string {
	if r.Chat == nil || r.Item == "" {
		return r.Item
	}
	return r.Chat.ID + "/" + r.Item
}

func muted(rights ...tg.ChatBannedRights) bool {
	for _, r := range rights {
		if r.ViewMessages || r.SendMessages || r.SendMedia || r.SendDocs {
			return true
		}
	}
	return false
}

// chatOf is the dialog as a choice, if this account can send files there:
// not itself (Saved Messages is always offered), not a channel it only
// reads, and not where each message costs Stars.
func chatOf(p tg.InputPeerClass, ent peer.Entities) (chat, bool) {
	hash := func(h int64) string { return strconv.FormatInt(h, 10) }
	id := func(kind string, n int64) string { return kind + "-" + strconv.FormatInt(n, 10) }
	var c chat
	switch p := p.(type) {
	case *tg.InputPeerUser:
		u, ok := ent.User(p.UserID)
		if !ok || u.Self || u.Deleted || u.ID == serviceUser || u.SendPaidMessagesStars > 0 {
			return chat{}, false
		}
		c = chat{ID: id("user", u.ID), Name: strings.TrimSpace(u.FirstName + " " + u.LastName),
			Username: userName(u.Username, u.Usernames), Kind: "person", Hash: hash(p.AccessHash)}
		if u.Bot {
			c.Kind = "bot"
		}
	case *tg.InputPeerChat:
		g, ok := ent.Chat(p.ChatID)
		if !ok || g.Left || g.Deactivated || !g.Creator && g.AdminRights.Zero() && muted(g.DefaultBannedRights) {
			return chat{}, false
		}
		c = chat{ID: id("group", g.ID), Name: g.Title, Kind: "group"}
	case *tg.InputPeerChannel:
		g, ok := ent.Channel(p.ChannelID)
		if !ok || g.Left || g.Monoforum {
			return chat{}, false
		}
		c = chat{ID: id("channel", g.ID), Name: g.Title, Username: userName(g.Username, g.Usernames), Kind: "group", Hash: hash(p.AccessHash)}
		admin := g.Creator || !g.AdminRights.Zero()
		if g.Broadcast {
			c.Kind = "channel"
			if !g.Creator && !g.AdminRights.PostMessages {
				return chat{}, false
			}
		} else if !admin && (muted(g.BannedRights, g.DefaultBannedRights) || g.SendPaidMessagesStars > 0) {
			return chat{}, false
		}
	default:
		return chat{}, false
	}
	c.Name = clip(strings.TrimSpace(c.Name), 64)
	if c.Name == "" && c.Username == "" {
		return chat{}, false
	}
	return c, true
}

// An account or channel with several usernames has them in the list alone.
func userName(one string, more []tg.Username) string {
	for _, u := range more {
		if one == "" && u.Active {
			one = u.Username
		}
	}
	return clip(strings.TrimPrefix(one, "@"), 64)
}

func clip(s string, most int) string {
	if r := []rune(s); len(r) > most {
		return string(r[:most])
	}
	return s
}

func matching(list []chat, query string) []chat {
	query = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(query), "@"))
	found := []chat{}
	for _, c := range list {
		if len(found) == chatsShown {
			break
		}
		if strings.Contains(strings.ToLower(c.Name), query) || strings.Contains(strings.ToLower(c.Username), query) {
			found = append(found, c)
		}
	}
	return found
}

// Telegram sends each dialog's last message along; only the chats' names
// and rights are looked at, and nothing is written to disk.
func (s *shelf) loadChats(ctx context.Context) ([]chat, error) {
	it := dialogs.NewQueryBuilder(s.client.API()).GetDialogs().BatchSize(100).Iter()
	list, seen := []chat{}, map[string]bool{}
	for n := 0; n < chatsLoad && it.Next(ctx); n++ {
		e := it.Value()
		if c, ok := chatOf(e.Peer, e.Entities); ok && !seen[c.ID] {
			seen[c.ID] = true
			list = append(list, c)
		}
	}
	return list, it.Err()
}

func (s *shelf) chats(ctx context.Context, r request) {
	s.listing.Lock()
	defer s.listing.Unlock()
	if s.list == nil || time.Since(s.listed) > chatsFresh {
		list, err := s.loadChats(ctx)
		if err != nil {
			s.out.reply(r.ID, errCode(err))
			return
		}
		s.list, s.listed = list, time.Now()
	}
	s.out.send(map[string]any{"id": r.ID, "ok": true, "chats": matching(s.list, r.Query)})
}

// Another account may sign in to this process next.
func (s *shelf) forgetChats() {
	s.listing.Lock()
	defer s.listing.Unlock()
	s.list = nil
}
