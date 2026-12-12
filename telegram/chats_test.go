package main

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/gotd/td/telegram/message/peer"
	"github.com/gotd/td/tg"
)

func TestChatChoices(t *testing.T) {
	quiet := tg.ChatBannedRights{SendMessages: true}
	owner := tg.ChatAdminRights{}
	owner.SetFlags()
	poster := tg.ChatAdminRights{PostMessages: true}
	poster.SetFlags()
	ent := peer.NewEntities(map[int64]*tg.User{
		1: {ID: 1, FirstName: "Ada", LastName: "L.", Username: "ada"},
		2: {ID: 2, Self: true, FirstName: "Me"},
		3: {ID: 3, Bot: true, Usernames: []tg.Username{{Username: "old"}, {Username: "files_bot", Active: true}}},
		4: {ID: 4, Deleted: true},
		5: {ID: 5, FirstName: "Paid", SendPaidMessagesStars: 10},
	}, map[int64]*tg.Chat{
		1: {ID: 1, Title: "Family"},
		2: {ID: 2, Title: "Moved", Deactivated: true},
		3: {ID: 3, Title: "Quiet", DefaultBannedRights: quiet},
		4: {ID: 4, Title: "Mine, quiet", Creator: true, DefaultBannedRights: quiet},
	}, map[int64]*tg.Channel{
		1: {ID: 1, Title: "News", Broadcast: true, AdminRights: owner},
		2: {ID: 2, Title: "My channel", Broadcast: true, AdminRights: poster},
		3: {ID: 3, Title: "Team", Megagroup: true, Username: "team"},
		4: {ID: 4, Title: "Muted", Megagroup: true, BannedRights: quiet},
		5: {ID: 5, Title: "Left", Megagroup: true, Left: true},
	})
	var got []chat
	for _, p := range []tg.InputPeerClass{
		&tg.InputPeerUser{UserID: 1, AccessHash: -9007199254740993}, &tg.InputPeerUser{UserID: 2}, &tg.InputPeerSelf{},
		&tg.InputPeerUser{UserID: 3}, &tg.InputPeerUser{UserID: 4}, &tg.InputPeerUser{UserID: 5}, &tg.InputPeerUser{UserID: 6},
		&tg.InputPeerChat{ChatID: 1}, &tg.InputPeerChat{ChatID: 2}, &tg.InputPeerChat{ChatID: 3}, &tg.InputPeerChat{ChatID: 4},
		&tg.InputPeerChannel{ChannelID: 1}, &tg.InputPeerChannel{ChannelID: 2, AccessHash: 8}, &tg.InputPeerChannel{ChannelID: 3},
		&tg.InputPeerChannel{ChannelID: 4}, &tg.InputPeerChannel{ChannelID: 5}, &tg.InputPeerEmpty{},
	} {
		if c, ok := chatOf(p, ent); ok {
			got = append(got, c)
		}
	}
	want := []chat{
		{ID: "user-1", Name: "Ada L.", Username: "ada", Kind: "person", Hash: "-9007199254740993"},
		{ID: "user-3", Username: "files_bot", Kind: "bot", Hash: "0"},
		{ID: "group-1", Name: "Family", Kind: "group"},
		{ID: "group-4", Name: "Mine, quiet", Kind: "group"},
		{ID: "channel-2", Name: "My channel", Kind: "channel", Hash: "8"},
		{ID: "channel-3", Name: "Team", Username: "team", Kind: "group", Hash: "0"},
	}
	if len(got) != len(want) {
		t.Fatalf("choices %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got %+v, want %+v", got[i], want[i])
		}
		if _, ok := got[i].peer(); !ok {
			t.Errorf("%s cannot be sent to", got[i].ID)
		}
	}
	if n := len(matching(got, "@TEAM")); n != 1 || len(matching(got, "")) != len(got) || matching(got, "nobody") == nil {
		t.Fatalf("search: %d", n)
	}
}

func TestChatPeer(t *testing.T) {
	var saved *chat
	if p, ok := saved.peer(); !ok || p.TypeID() != (&tg.InputPeerSelf{}).TypeID() {
		t.Fatal("no chat is not Saved Messages")
	}
	if p, ok := (&chat{ID: "user-1", Hash: "-9007199254740993"}).peer(); !ok || p.(*tg.InputPeerUser).AccessHash != -9007199254740993 {
		t.Fatal("access hash not kept whole")
	}
	for _, id := range []string{"", "self", "user-", "user-0", "user--1", "other-1", "channel-1"} {
		if _, ok := (&chat{ID: id}).peer(); ok {
			t.Errorf("%q accepted", id)
		}
	}
	var buf bytes.Buffer
	s := &shelf{out: &writer{w: bufio.NewWriter(&buf)}}
	s.handle(context.Background(), request{ID: 1, Op: "text", Text: "hi", Item: "a", Chat: &chat{ID: "user-1"}})
	if len(s.queue) != 0 || !strings.Contains(buf.String(), "bad-args") {
		t.Fatal("a chat that cannot be read was queued")
	}
	r := request{Item: "a"}
	plain := r.key()
	r.Chat = &chat{ID: "user-1"}
	if plain != "a" || r.key() == plain {
		t.Fatal("one receipt for two chats")
	}
}
