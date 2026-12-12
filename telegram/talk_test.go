package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gotd/td/tg"
)

func testTalk(t *testing.T) (*talk, *bytes.Buffer) {
	t.Helper()
	var out bytes.Buffer
	s := newShelf(t.TempDir(), appKeys{ID: 1, Hash: strings.Repeat("a", 32)}, &writer{w: bufio.NewWriter(&out)}, true, false)
	s.talk.self = 1
	ada := &tg.User{ID: 2, AccessHash: 22, FirstName: "Ada", LastName: "L.", Status: &tg.UserStatusRecently{}}
	team := &tg.Channel{ID: 3, AccessHash: 33, Title: "Team", Megagroup: true, Noforwards: true}
	news := &tg.Channel{ID: 4, AccessHash: 44, Title: "News", Broadcast: true}
	s.talk.learn([]tg.UserClass{&tg.User{ID: 1, Self: true, FirstName: "Me"}, ada}, []tg.ChatClass{team, news, &tg.Chat{ID: 5, Title: "Family"}})
	return s.talk, &out
}

func TestTalkChats(t *testing.T) {
	k, _ := testTalk(t)
	for id, want := range map[string]string{"user-1": "saved", "user-2": "person", "channel-3": "group", "group-5": "group"} {
		if c, ok := k.chat(id); !ok || c.Kind != want || !c.Write {
			t.Errorf("%s: %+v, %v", id, c, ok)
		}
	}
	for _, id := range []string{"channel-4", "user-9", "group-9", "channel-9", "user--2", "x", ""} {
		if c, ok := k.chat(id); ok {
			t.Errorf("%s is shown: %+v", id, c)
		}
	}
	if c, _ := k.chat("user-2"); c.Online || c.Seen != 0 || c.About != "recently" {
		t.Errorf("a hidden time: %+v", c)
	}
	if c, _ := k.chat("channel-3"); !c.Protected {
		t.Error("a protected group is not")
	}
	// A name without a usable hash does not replace a whole one.
	k.learn([]tg.UserClass{&tg.User{ID: 2, Min: true, FirstName: "A"}, &tg.User{ID: 6, Min: true, FirstName: "Bo"}}, nil)
	if p, ok := k.input("user-2"); !ok || p.(*tg.InputPeerUser).AccessHash != 22 {
		t.Error("the hash was lost")
	}
	if _, ok := k.input("user-6"); ok {
		t.Error("a min user can be written to")
	}
	k.learn(nil, []tg.ChatClass{&tg.Chat{ID: 5, Title: "Family", DefaultBannedRights: tg.ChatBannedRights{SendPlain: true}}})
	if c, _ := k.chat("group-5"); c.Write {
		t.Error("a group that takes no text can be written to")
	}
	if (&talk{}).quiet(tg.PeerNotifySettings{}, "user-2") {
		t.Error("muted without a setting")
	}
	var until tg.PeerNotifySettings
	until.SetMuteUntil(int(time.Now().Add(time.Hour).Unix()))
	if !k.quiet(until, "group-5") {
		t.Error("not muted")
	}
}

func TestTalkMessages(t *testing.T) {
	k, _ := testTalk(t)
	sizes := []tg.PhotoSizeClass{&tg.PhotoStrippedSize{Type: "i", Bytes: []byte{1, 16, 16, 0x28, 0xa2, 0x8a, 0x00}},
		&tg.PhotoSize{Type: "m", W: 320, H: 200, Size: 10}, &tg.PhotoSize{Type: "x", W: 800, H: 500, Size: 50}, &tg.PhotoSizeProgressive{Type: "y", W: 1280, H: 800, Sizes: []int{1, 90}}}
	first := &tg.Message{ID: 10, PeerID: &tg.PeerUser{UserID: 2}, Date: 5, Message: "look", Media: &tg.MessageMediaPhoto{Photo: &tg.Photo{ID: 7, Sizes: sizes}}}
	answer := &tg.Message{ID: 11, Out: true, PeerID: &tg.PeerUser{UserID: 2}, Date: 6, Message: "**", ReplyTo: &tg.MessageReplyHeader{ReplyToMsgID: 10},
		Entities: []tg.MessageEntityClass{&tg.MessageEntityBold{Offset: 0, Length: 2}, &tg.MessageEntityHashtag{Length: 1}}}
	got := k.messages(context.Background(), []tg.MessageClass{first, answer, &tg.MessageEmpty{ID: 12}}, true)
	if len(got) != 2 || got[0].From != "user-2" || got[0].Name != "Ada L." || got[1].From != "user-1" {
		t.Fatalf("who said it: %+v", got)
	}
	m := got[0].Media
	if m == nil || m.Kind != "photo" || m.W != 1280 || m.Size != 90 || m.Blur == "" || !m.Picture {
		t.Fatalf("the photo: %+v", m)
	}
	f := k.files["user-2/10"]
	if f.small.name != "p7-x.jpg" || f.whole.name != "p7-y.jpg" {
		t.Fatalf("its sizes: %+v %+v", f.small, f.whole)
	}
	if r := got[1].Reply; r == nil || r.ID != 10 || r.Name != "Ada L." || r.Text != "look" || r.Kind != "photo" || len(got[1].Marks) != 1 {
		t.Fatalf("the reply: %+v", got[1])
	}
	// What disappears is not kept, nor shown.
	gone := &tg.Message{ID: 13, PeerID: &tg.PeerUser{UserID: 2}, Media: &tg.MessageMediaPhoto{TTLSeconds: 10, Photo: &tg.Photo{ID: 8, Sizes: sizes}}}
	if v, _ := k.message(gone); v.Media.Kind != "vanishing" || k.files["user-2/13"].small != nil || k.files["user-2/13"].whole != nil {
		t.Fatalf("a photo to be seen once: %+v", v.Media)
	}
	voice := &tg.Message{ID: 14, MediaUnread: true, PeerID: &tg.PeerUser{UserID: 2}, Media: &tg.MessageMediaDocument{Document: &tg.Document{ID: 9, MimeType: "audio/ogg",
		Attributes: []tg.DocumentAttributeClass{&tg.DocumentAttributeAudio{Voice: true, Duration: 4}}}}}
	if v, _ := k.message(voice); v.Media.Kind != "voice" || v.Media.Seconds != 4 || !v.Unheard || !k.files["user-2/14"].whole.ogg {
		t.Fatalf("a voice message: %+v", v.Media)
	}
	left := &tg.MessageService{ID: 15, PeerID: &tg.PeerChat{ChatID: 5}, FromID: &tg.PeerUser{UserID: 2}, Action: &tg.MessageActionChatDeleteUser{UserID: 2}}
	if v, ok := k.message(left); !ok || v.Service != "left" || v.Name != "Ada L." || len(v.Names) != 0 {
		t.Fatalf("who left: %+v", v)
	}
	if _, ok := k.message(&tg.MessageService{ID: 16, PeerID: &tg.PeerChat{ChatID: 5}, Action: &tg.MessageActionHistoryClear{}}); ok {
		t.Fatal("an empty event is shown")
	}
}

func TestTalkEvents(t *testing.T) {
	k, out := testTalk(t)
	say := func(p tg.PeerClass) {
		k.disp.Handle(context.Background(), &tg.Updates{Updates: []tg.UpdateClass{&tg.UpdateNewChannelMessage{Message: &tg.Message{ID: 20, PeerID: p, FromID: &tg.PeerUser{UserID: 2}, Message: "hi"}}}})
	}
	last := func() (v struct {
		Event   string
		Chat    json.RawMessage
		Message json.RawMessage
	}) {
		json.Unmarshal(bytes.TrimSpace(out.Bytes()), &v)
		out.Reset()
		return
	}
	say(&tg.PeerChannel{ChannelID: 3})
	if v := last(); v.Event != "message" || !strings.Contains(string(v.Chat), `"Team"`) || !strings.Contains(string(v.Message), `"hi"`) {
		t.Fatalf("a message: %s %s", v.Chat, v.Message)
	}
	say(&tg.PeerChannel{ChannelID: 4})
	if out.Len() != 0 {
		t.Fatalf("a channel's message was told: %s", out)
	}
	say(&tg.PeerChannel{ChannelID: 99})
	if v := last(); v.Event != "reload" {
		t.Fatalf("a chat not known: %+v", v)
	}
	k.disp.Handle(context.Background(), &tg.UpdateShort{Update: &tg.UpdateReadHistoryInbox{Peer: &tg.PeerUser{UserID: 2}, MaxID: 10, StillUnreadCount: 3}})
	if s := out.String(); !strings.Contains(s, `"unread":3`) || !strings.Contains(s, `"user-2"`) {
		t.Fatalf("read elsewhere: %s", s)
	}
}

// A text to a person comes back as any other message, for the Macs that did not say it.
func TestTalkSaid(t *testing.T) {
	k, out := testTalk(t)
	q := &tg.MessagesSendMessageRequest{Message: "yes"}
	q.SetReplyTo(&tg.InputReplyToMessage{ReplyToMsgID: 10})
	k.quotes["user-2/10"] = talkQuote{ID: 10, Name: "Ada L.", Text: "look"}
	k.said(context.Background(), "user-2", "yes", q, &tg.UpdateShortSentMessage{ID: 30, Date: 9})
	if s := out.String(); !strings.Contains(s, `"event":"message"`) || !strings.Contains(s, `"id":30`) || !strings.Contains(s, `"out":true`) || !strings.Contains(s, `"Ada L."`) {
		t.Fatal(s)
	}
}

// Run by the helper, the client listens to no chat until it is told to.
func TestTalkCarried(t *testing.T) {
	var out bytes.Buffer
	s := newShelf(t.TempDir(), appKeys{ID: 1, Hash: strings.Repeat("a", 32)}, &writer{w: bufio.NewWriter(&out)}, false, true)
	k := s.talk
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hi := &tg.Updates{Users: []tg.UserClass{&tg.User{ID: 2, AccessHash: 22, FirstName: "Ada"}},
		Updates: []tg.UpdateClass{&tg.UpdateNewMessage{Message: &tg.Message{ID: 20, PeerID: &tg.PeerUser{UserID: 2}, Message: "hi"}}}}
	if k.Handle(ctx, hi); out.Len() != 0 || len(k.users) != 0 {
		t.Fatalf("heard before anyone asked: %s", out.String())
	}
	s.handle(ctx, request{ID: 1, Op: "dialogs"})
	if !strings.Contains(out.String(), `"not-ready"`) {
		t.Fatal(out.String())
	}
	out.Reset()
	k.learn([]tg.UserClass{&tg.User{ID: 2, AccessHash: 22}}, nil)
	s.handle(ctx, request{ID: 2, Op: "talk"})
	if !strings.Contains(out.String(), `"ok":true`) || len(k.users) != 0 || k.on() || k.gaps.Load() != nil {
		t.Fatalf("off: %s", out.String())
	}
	// The one that asked left before Telegram answered.
	k.start(ctx, &tg.User{ID: 1, Self: true}, 0)
	if k.on() {
		t.Fatal("on after it was turned off")
	}
	// Neither a client of the backups alone nor Out!'s own is turned on from outside.
	plain := newShelf(t.TempDir(), appKeys{ID: 1, Hash: strings.Repeat("a", 32)}, s.out, true, false)
	out.Reset()
	plain.handle(ctx, request{ID: 3, Op: "talk", talkAsk: talkAsk{On: true}})
	if !strings.Contains(out.String(), `"bad-args"`) {
		t.Fatal(out.String())
	}
}

func TestCleanName(t *testing.T) {
	for in, want := range map[string]string{"a/b:c.txt": "a-b-c.txt", "../../x": "-..-x", ".hidden": "hidden", "": "file", "photo‮gpj.exe": "photogpj.exe", "a\x00b": "ab"} {
		if got := cleanName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := cleanName(strings.Repeat("é", 300) + ".pdf"); len(got) > 200 || !strings.HasSuffix(got, ".pdf") {
		t.Errorf("a long name: %d bytes", len(got))
	}
}

func TestTidy(t *testing.T) {
	k, _ := testTalk(t)
	for i, name := range []string{"d1/old.bin", "new.jpg"} {
		path := filepath.Join(k.cache(), name)
		os.MkdirAll(filepath.Dir(path), 0o700)
		os.WriteFile(path, make([]byte, 100), 0o600)
		at := time.Now().Add(time.Duration(i-2) * time.Hour)
		os.Chtimes(path, at, at)
	}
	k.tidy(150)
	if _, err := os.Stat(filepath.Join(k.cache(), "d1")); !os.IsNotExist(err) {
		t.Error("the oldest file or its folder stayed")
	}
	if _, err := os.Stat(filepath.Join(k.cache(), "new.jpg")); err != nil {
		t.Error("the newest went")
	}
}

func TestRemux(t *testing.T) {
	page := func(granule uint64, packets ...[]byte) []byte {
		b := append([]byte("OggS\x00\x00"), binary.LittleEndian.AppendUint64(nil, granule)...)
		b = append(b, make([]byte, 12)...)
		var lacing, body []byte
		for _, p := range packets {
			for n := len(p); ; n -= 255 {
				lacing = append(lacing, byte(min(n, 255)))
				if n < 255 {
					break
				}
			}
			body = append(body, p...)
		}
		return append(append(append(b, byte(len(lacing))), lacing...), body...)
	}
	head := append([]byte("OpusHead\x01\x01"), 0x38, 0x01, 0x80, 0xbb, 0, 0, 0, 0, 0)
	long := append([]byte{3 << 3}, bytes.Repeat([]byte{9}, 300)...) // 60 ms, across two laces
	ogg := append(append(page(0, head), page(0, []byte("OpusTags"))...), page(5000, long, []byte{3 << 3, 1})...)
	caf, err := remux(ogg)
	if err != nil {
		t.Fatal(err)
	}
	if string(caf[:4]) != "caff" || string(caf[8:12]) != "desc" || binary.BigEndian.Uint32(caf[20+20:]) != 2880 {
		t.Fatalf("the description: %x", caf[:60])
	}
	at := bytes.Index(caf, []byte("pakt")) + 12
	if n, valid := binary.BigEndian.Uint64(caf[at:]), binary.BigEndian.Uint64(caf[at+8:]); n != 2 || valid != 5000-312 {
		t.Fatalf("%d packets, %d samples", n, valid)
	}
	if table := caf[at+24 : at+27]; !bytes.Equal(table, []byte{0x82, 0x2d, 2}) {
		t.Fatalf("the sizes: %x", table)
	}
	for _, bad := range [][]byte{nil, []byte("OggS"), ogg[:len(ogg)-1], page(1, []byte("a"), []byte("b"), []byte("c"))} {
		if _, err := remux(bad); err == nil {
			t.Error("not Opus, and no error")
		}
	}
}
