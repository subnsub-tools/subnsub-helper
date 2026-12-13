package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The stand-in client with the chats: what it fetched is in its cache, and it
// says what it was asked in TG_FAKE_LOG.talk.
const tgTalkFake = `#!/bin/sh
test "$1" = --dir && test "$3" = --talk || exit 1
account=$(cat "$2/session.json") || exit 1
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  op=$(printf '%s' "$line" | sed -n 's/.*"op":"\([a-z]*\)".*/\1/p')
  printf '%s\n' "$line" >> "$TG_FAKE_LOG.talk"
  case "$op" in
    status|talk) printf '{"id":%s,"ok":true,"state":"signed-in","name":"Test","account":"%s"}\n' "$id" "$account" ;;
    dialogs) printf '{"event":"avatar","account":"9"}\n{"event":"message","chat":{"id":"user-2"}}\n{"id":%s,"ok":true,"dialogs":[],"more":false}\n' "$id" ;;
    find) printf '{"event":"avatar","account":"%s","photo":"7","avatar":"c2hhcnA="}\n{"id":%s,"ok":true,"chats":[],"messages":[]}\n' "$account" "$id" ;;
    fetch)
      mkdir -p "$2/cache/d1"
      if test "$account" = 123; then printf 'a picture'; else printf 'other pic'; fi > "$2/cache/d1/a.jpg"
      printf '{"id":%s,"ok":true,"path":"%s/cache/d1/a.jpg"}\n' "$id" "$2" ;;
    heard) printf '{"id":%s,"ok":false,"error":"signed-out"}\n' "$id" ;;
    face) printf '{"id":%s,"ok":true,"path":"/etc/passwd"}\n' "$id" ;;
    share)
      file=$(printf '%s' "$line" | sed -n 's/.*"path":"\([^"]*\)".*/\1/p')
      printf '{"id":%s,"ok":true,"message_id":5,"got":"%s"}\n' "$id" "$(cat "$file")" ;;
    *) printf '{"id":%s,"ok":true}\n' "$id" ;;
  esac
done
`

func tgTalkTest(t *testing.T) (log string) {
	t.Helper()
	tgTestPrimary(t)
	tgTestDo(t, tgAsk{Do: "add"})
	tgTestLogin(t) // 456
	fake := filepath.Join(t.TempDir(), "fake-talk")
	if err := os.WriteFile(fake, []byte(tgTalkFake), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(tgBinEnv, fake)
	was := putSeen.Swap(true)
	t.Cleanup(func() { putSeen.Store(was) })
	tgTestDo(t, tgAsk{Do: "switch", Account: "123"})
	tgWaitState(t, "on")
	return os.Getenv("TG_FAKE_LOG") + ".talk"
}

type tgTalkEnd struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

// tgTalkDial is an Out! on put.sock: it asks, and reads the first answer.
func tgTalkDial(t *testing.T, ask string) (*tgTalkEnd, map[string]any) {
	t.Helper()
	c, s := net.Pipe()
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(15 * time.Second))
	go servePutLocal(s)
	e := &tgTalkEnd{t, c, bufio.NewReader(c)}
	e.say(ask)
	return e, e.read()
}

func (e *tgTalkEnd) say(line string) {
	e.t.Helper()
	if _, err := e.c.Write([]byte(line + "\n")); err != nil {
		e.t.Fatal(err)
	}
}

func (e *tgTalkEnd) read() map[string]any {
	e.t.Helper()
	for {
		b, err := e.r.ReadBytes('\n')
		var m map[string]any
		if err != nil || json.Unmarshal(b, &m) != nil {
			e.t.Fatalf("%s, %v", b, err)
		}
		if m["event"] != "here" {
			return m
		}
	}
}

// tgTalkAll is one Out!'s whole round, on the primary or through it.
func tgTalkAll(t *testing.T, log string) {
	t.Helper()
	before := tgSnapshot()
	one, hello := tgTalkDial(t, `{"op":"telegram-chat"}`)
	two, again := tgTalkDial(t, `{"op":"telegram-chat-v2","account":"123"}`)
	other, third := tgTalkDial(t, `{"op":"telegram-chat-v2","account":"456"}`)
	if hello["ok"] != true || again["ok"] != true || third["ok"] != true {
		t.Fatal(hello, again, third)
	}
	// Events reach both Macs looking at 123, never the Mac looking at 456.
	one.say(`{"id":7,"op":"dialogs"}`)
	if m := one.read(); m["event"] != "message" {
		t.Fatal(m)
	}
	if m := one.read(); m["id"] != 7.0 || m["ok"] != true {
		t.Fatal(m)
	}
	if m := two.read(); m["event"] != "message" {
		t.Fatal(m)
	}
	other.say(`{"id":6,"op":"find","query":"x"}`)
	if m := other.read(); m["event"] != "avatar" || m["account"] != "456" || m["avatar"] != "c2hhcnA=" {
		t.Fatal("chat account avatar event missing", m)
	}
	if m := other.read(); m["id"] != 6.0 || m["ok"] != true {
		t.Fatal(m)
	}
	two.say(`{"id":7,"op":"status"}`)
	if m := two.read(); m["id"] != 7.0 || m["state"] != "signed-in" || m["account"] != "123" {
		t.Fatal(m)
	}
	other.say(`{"id":7,"op":"status"}`)
	if m := other.read(); m["id"] != 7.0 || m["account"] != "456" || m["avatar"] != "c2hhcnA=" {
		t.Fatal("unrelated event, wrong account or unpersisted avatar", m)
	}
	var savedAvatar string
	for _, a := range tgSnapshot().Accounts {
		if a.Account == "456" {
			savedAvatar = a.Avatar
		}
	}
	if savedAvatar != "c2hhcnA=" {
		t.Fatalf("chat account avatar not persisted in snapshot: %q", savedAvatar)
	}
	// What is not the chats' is refused, as is a file of the primary's own.
	for i, line := range []string{`{"id":1,"op":"logout"}`, `{"id":2,"op":"talk","on":false}`, `{"id":3,"op":"text","text":"x"}`,
		`{"id":4,"op":"share","path":"/etc/passwd"}`, `{"id":5,"op":"stop","item":"` + tgItemA + `"}`, `{"id":6,"op":"share","path":"../out-x"}`} {
		one.say(line)
		if m := one.read(); m["id"] != float64(i+1) || m["error"] != "bad-args" {
			t.Fatal(line, m)
		}
	}
	one.say(`{"id":8,"op":"face","chat":{"id":"user-2"}}`)
	if m := one.read(); m["error"] != "failed" || m["path"] != nil {
		t.Fatal("a path outside the cache:", m)
	}
	one.say(`{"id":9,"op":"fetch","chat":{"id":"user-2"},"message":3}`)
	m := one.read()
	if m["path"] != "d1/a.jpg" {
		t.Fatal(m)
	}
	file, m := tgTalkDial(t, `{"op":"telegram-chat-file","path":"d1/a.jpg"}`)
	b := make([]byte, 9)
	if _, err := io.ReadFull(file.r, b); err != nil || m["size"] != 9.0 || string(b) != "a picture" {
		t.Fatalf("%v %q %v", m, b, err)
	}
	other.say(`{"id":8,"op":"fetch","chat":{"id":"user-2"},"message":3}`)
	if m := other.read(); m["path"] != "d1/a.jpg" {
		t.Fatal(m)
	}
	file, m = tgTalkDial(t, `{"op":"telegram-chat-file-v2","account":"456","path":"d1/a.jpg"}`)
	if _, err := io.ReadFull(file.r, b); err != nil || string(b) != "other pic" {
		t.Fatalf("same name, different account: %v %q %v", m, b, err)
	}
	upload, m := tgTalkDial(t, `{"op":"telegram-chat-put-v2","account":"456","size":3}`)
	if m["send"] != true {
		t.Fatal(m)
	}
	upload.c.Write([]byte("456"))
	path, _ := upload.read()["path"].(string)
	other.say(`{"id":9,"op":"share","path":"` + path + `","name":"b.txt","item":"78"}`)
	if m := other.read(); m["got"] != "456" {
		t.Fatal("upload went to the wrong account", m)
	}
	other.say(`{"id":10,"op":"heard","chat":{"id":"user-2"},"message":3}`)
	if _, err := other.r.ReadBytes('\n'); err != io.EOF {
		t.Fatal("the expired account stayed connected", err)
	}
	if _, m := tgTalkDial(t, `{"op":"telegram-chat-v2","account":"456"}`); m["error"] != "signed-out" {
		t.Fatal(m)
	}
	if after := tgSnapshot(); after.State != "on" || after.Account != "123" || after.Since != before.Since || after.Settings.Auto != before.Settings.Auto {
		t.Fatal("the chats changed the backups", after)
	}
	for _, path := range []string{"../session.json", "/etc/passwd", "d1", "none", ""} {
		if _, m := tgTalkDial(t, `{"op":"telegram-chat-file","path":"`+path+`"}`); m["ok"] != false || m["error"] != "bad-args" {
			t.Fatal(path, m)
		}
	}
	put, m := tgTalkDial(t, `{"op":"telegram-chat-put","size":5}`)
	if m["send"] != true {
		t.Fatal(m)
	}
	put.c.Write([]byte("hello"))
	m = put.read()
	token, _ := m["path"].(string)
	if !tgTalkToken.MatchString(token) {
		t.Fatal(m)
	}
	// One taken back on its way ends nothing but itself.
	short, _ := tgTalkDial(t, `{"op":"telegram-chat-put","size":50}`)
	short.c.Write([]byte("hello"))
	short.c.Close()
	time.Sleep(300 * time.Millisecond)
	one.say(`{"id":10,"op":"share","path":"` + token + `","name":"a.txt","item":"77"}`)
	if m := one.read(); m["got"] != "hello" {
		t.Fatal(m)
	}
	tgRun.Lock()
	dir := tgRun.proc.dir
	tgRun.Unlock()
	if left, _ := os.ReadDir(filepath.Join(dir, "outbox")); len(left) != 0 {
		t.Fatal("the file sent was kept", left)
	}
	// Here as long as one of them is.
	one.say(`{"id":11,"op":"online","on":true}`)
	one.read()
	two.say(`{"id":12,"op":"online","on":false}`)
	two.read()
	one.c.Close()
	wait := func(what string) {
		t.Helper()
		for i := 0; ; i++ {
			b, _ := os.ReadFile(log)
			var said []string
			for _, l := range strings.Split(string(b), "\n") {
				if strings.Contains(l, `"op":"online"`) || strings.Contains(l, `"op":"talk"`) && strings.Contains(l, "false") {
					said = append(said, l[strings.Index(l, `"on"`):strings.Index(l, `"on"`)+9]+l[strings.Index(l, `"op"`):])
				}
			}
			if strings.Contains(strings.Join(said, " "), what) {
				return
			}
			if i > 200 {
				t.Fatalf("not %q in %q", what, said)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	wait(`"on":true"op":"online"} "on":true"op":"online"} "on":fals"op":"online"}`)
	two.c.Close()
	wait(`"on":fals"op":"talk"}`)
}

func TestTelegramTalkOnThePrimary(t *testing.T) {
	log := tgTalkTest(t)
	defer tgTalkLinger.set(tgTalkLinger.get())
	tgTalkLinger.set(10 * time.Millisecond)
	tgTalkAll(t, log)
}

func TestTelegramTalkWithoutActiveBackup(t *testing.T) {
	tgTalkTest(t)
	tgTestDo(t, tgAsk{Do: "logout", Account: "123"})
	tgWaitState(t, "signed-out")
	other, m := tgTalkDial(t, `{"op":"telegram-chat-v2","account":"456"}`)
	if m["ok"] != true || tgSnapshot().Account != "" {
		t.Fatal(m)
	}
	tgTestDo(t, tgAsk{Do: "switch", Account: "456"})
	tgWaitState(t, "on")
	if _, err := other.r.ReadBytes('\n'); err != io.EOF {
		t.Fatal("two clients would use one directory", err)
	}
	if _, m := tgTalkDial(t, `{"op":"telegram-chat-v2","account":"456"}`); m["ok"] != true {
		t.Fatal(m)
	}
}

// A member reaches the same through the tunnel: the socket of one machine, the
// door of the other.
func TestTelegramTalkFromAMember(t *testing.T) {
	log := tgTalkTest(t)
	defer tgTalkLinger.set(tgTalkLinger.get())
	tgTalkLinger.set(10 * time.Millisecond)
	h := newDirectHandler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.hostServe(w, r, "member") }))
	defer srv.Close()
	at := srv.Listener.Addr().String()
	tunnel := func() *hostTunnel {
		at := at
		return &hostTunnel{refs: 1 << 20, lost: make(chan struct{}), hc: &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", at)
			},
		}}}
	}
	cur := tunnel()
	was := tgTalkRoadHere
	defer func() { tgTalkRoadHere = was }()
	tgTalkRoadHere = func() (tgTalkRoad, func(), string) { return cur, func() {}, "" }
	tgTalkAll(t, log)

	// The tunnel given up, as after a sleep: its stream ends, for the next one to begin.
	one, m := tgTalkDial(t, `{"op":"telegram-chat"}`)
	if m["ok"] != true {
		t.Fatal(m)
	}
	cur.silent()
	if _, err := one.r.ReadBytes('\n'); err != io.EOF {
		t.Fatal("the stream outlived its tunnel", err)
	}
	// A primary that stops speaking, or is from before this.
	defer tgTalkQuiet.set(tgTalkQuiet.get())
	tgTalkQuiet.set(400 * time.Millisecond)
	cur = tunnel()
	one, _ = tgTalkDial(t, `{"op":"telegram-chat"}`)
	if _, err := one.r.ReadBytes('\n'); err != io.EOF {
		t.Fatal("silence was waited out", err)
	}
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.refuse(w, http.StatusBadRequest, "bad-args") }))
	defer old.Close()
	at = old.Listener.Addr().String()
	cur = tunnel()
	if _, m := tgTalkDial(t, `{"op":"telegram-chat"}`); m["error"] != "unknown-op" {
		t.Fatal(m)
	}
}

// Ended on the phone: every stream ends, and the state says why.
func TestTelegramTalkSignedOutElsewhere(t *testing.T) {
	tgTalkTest(t)
	one, _ := tgTalkDial(t, `{"op":"telegram-chat"}`)
	two, _ := tgTalkDial(t, `{"op":"telegram-chat"}`)
	one.say(`{"id":1,"op":"heard","chat":{"id":"user-2"},"message":3}`)
	for _, e := range []*tgTalkEnd{one, two} {
		if b, err := e.r.ReadBytes('\n'); err != io.EOF {
			t.Fatalf("%s %v", b, err)
		}
	}
	if _, m := tgTalkDial(t, `{"op":"telegram-chat"}`); m["error"] != "signed-out" {
		t.Fatal(m)
	}
}

func TestTelegramTalkRefused(t *testing.T) {
	tgTestPrimary(t)
	was := putSeen.Swap(true)
	defer putSeen.Store(was)
	tgControl(context.Background(), tgAsk{Do: "status"})
	tgWaitState(t, "on")
	for _, op := range []string{tgTalkOp, tgTalkFileOp, tgTalkPutOp} {
		if _, m := tgTalkDial(t, `{"op":"`+op+`-v2"}`); m["error"] != "bad-args" {
			t.Fatal("no account", op, m)
		}
	}
	if _, m := tgTalkDial(t, `{"op":"telegram-chat-v2","account":"999"}`); m["error"] != "signed-out" {
		t.Fatal("unknown account", m)
	}
	if st, code := tgControl(context.Background(), tgAsk{Do: "logout", Account: "123"}); code != "" {
		t.Fatal(st, code)
	}
	tgWaitState(t, "signed-out")
	for _, op := range []string{tgTalkOp, tgTalkFileOp} {
		if _, m := tgTalkDial(t, `{"op":"`+op+`","path":"x"}`); m["error"] != "signed-out" {
			t.Fatal(op, m)
		}
	}
	if _, m := tgTalkDial(t, `{"op":"telegram-chat-put","size":0}`); m["error"] != "too-large" {
		t.Fatal(m)
	}
	// Nobody but a member's key reaches the door.
	w := httptest.NewRecorder()
	newDirectHandler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, tgTalkFilePath, strings.NewReader(`{"path":"d1/a.jpg"}`)))
	if w.Code == http.StatusOK {
		t.Fatal("public endpoint")
	}
}
