package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	tgItemA = "aaaaaaaa-0000-4000-8000-000000000000"
	tgItemB = "bbbbbbbb-0000-4000-8000-000000000000"
	tgCopy  = "cccccccc-0000-4000-8000-000000000000"
)

// Stand-in client: session.json holds a fake user ID. Only the initial
// directory is signed in; a phone login authorizes another identity.
const tgFake = `#!/bin/sh
test "$1" = --dir && test -f "$2/app.json" || exit 1
session="$2/session.json"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  op=$(printf '%s' "$line" | sed -n 's/.*"op":"\([a-z]*\)".*/\1/p')
  item=$(printf '%s' "$line" | sed -n 's/.*"item":"\([^"]*\)".*/\1/p')
  path=$(printf '%s' "$line" | sed -n 's/.*"path":"\([^"]*\)".*/\1/p')
  message=$(printf '%s' "$line" | sed -n 's/.*"messages*":\[*\([0-9]*\).*/\1/p')
  if test -n "$TG_FAKE_KEEP" && test "$op" = file; then
    # Kept as the chat keeps it, under the message's number.
    kept=$((${kept:-100} + 1))
    cp "$path" "$TG_FAKE_KEEP/$kept"
    printf '{"id":%s,"ok":true,"message_id":%s}\n' "$id" "$kept"
    continue
  fi
  case "$op" in
    take)
      if test -f "$TG_FAKE_KEEP/$message"; then
        cat "$TG_FAKE_KEEP/$message" > "$path"
        printf '{"id":%s,"ok":true}\n' "$id"
      else
        printf '{"id":%s,"ok":false,"error":"missing"}\n' "$id"
      fi ;;
    unsend)
      size=$(printf '%s' "$line" | sed -n 's/.*"size":\([0-9]*\).*/\1/p')
      if test -n "$size" && test "$size" != "$(cat "$TG_FAKE_KEEP/$message" 2>/dev/null | wc -c | tr -d ' ')"; then
        printf '{"id":%s,"ok":false,"error":"missing"}\n' "$id"
      else
        rm -f "$TG_FAKE_KEEP/$message"; printf '{"id":%s,"ok":true}\n' "$id"
      fi ;;
    look)
      found=
      for m in $(printf '%s' "$line" | sed -n 's/.*"messages":\[\([0-9,]*\)\].*/\1/p' | tr ',' ' '); do
        if test -f "$TG_FAKE_KEEP/$m"; then
          found="$found${found:+,}{\"message\":$m,\"size\":$(wc -c < "$TG_FAKE_KEEP/$m" | tr -d ' ')}"
        fi
      done
      printf '{"id":%s,"ok":true,"found":[%s]}\n' "$id" "$found" ;;
    status)
      if test -s "$session"; then
        printf '{"id":%s,"ok":true,"state":"signed-in","name":"Test","account":"%s","username":"@test","phone":"+1 *** 22"}\n' "$id" "$(cat "$session")"
      else
        printf '{"id":%s,"ok":true,"state":"signed-out"}\n' "$id"
      fi ;;
    login) printf '{"id":%s,"ok":true}\n{"event":"qr","url":"tg://login?token=x","expires":5}\n' "$id" ;;
    phone|resend) printf '{"event":"code","delivery":"sms","resend_at":9}\n{"id":%s,"ok":true}\n' "$id" ;;
    code)
      echo 456 > "$session"
      printf '{"event":"signed-in","account":"456","name":"Second"}\n{"id":%s,"ok":true}\n' "$id" ;;
    text|file)
      printf '%s\n' "$line" >> "$TG_FAKE_LOG"
      case "$line" in
        *'"text":"hold"'*) pending=$id; held=$item; printf '{"event":"progress","item":"%s","progress":47}\n' "$item" ;;
        *'"item":"cccc'*) printf '{"id":%s,"ok":true,"message_id":99}\n' "$id" ;;
        *) printf '{"id":%s,"ok":true,"message_id":42}\n' "$id" ;;
      esac ;;
    stop)
      if test "$item" = "$held"; then
        printf '{"id":%s,"ok":false,"error":"cancelled"}\n' "$pending"
      fi
      printf '{"id":%s,"ok":true}\n' "$id" ;;
    chats) printf '{"id":%s,"ok":true,"chats":[{"id":"channel-5","name":"Team","kind":"group","hash":"-9007199254740993"},{"id":"group-x"}]}\n' "$id" ;;
    logout) cat "$session" >> "$TG_FAKE_LOG.logout"; printf '{"id":%s,"ok":true}\n' "$id" ;;
    *) printf '{"id":%s,"ok":false,"error":"bad-args"}\n' "$id" ;;
  esac
done
`

// tgTestHome gives the test a home with a config directory, the fake client,
// and keys for it; the helper's Telegram state is put back afterwards.
func tgTestHome(t *testing.T) (fake, log string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in client is a shell script")
	}
	home := t.TempDir()
	setHome(t, home)
	if err := os.MkdirAll(tgDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	fake = filepath.Join(home, "fake-telegram")
	if err := os.WriteFile(fake, []byte(tgFake), 0o700); err != nil {
		t.Fatal(err)
	}
	log = filepath.Join(home, "sent.log")
	t.Setenv("TG_FAKE_LOG", log)
	t.Setenv(tgBinEnv, fake)
	if err := tgWrite(filepath.Join(tgDir(), tgAppFile), []byte(`{"api_id":12345,"api_hash":"0123456789abcdef0123456789abcdef","since":75}`)); err != nil {
		t.Fatal(err)
	}
	if err := tgWrite(filepath.Join(tgDir(), tgSessionFile), []byte("123\n")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tgLife.Lock()
		defer tgLife.Unlock()
		tgRun.Lock()
		tgDrainLocked()
		tgRun.stopping = false
		tgRun.lastSince = 0
		tgRun.said, tgRun.saidUntil = "", time.Time{}
		tgRun.st = tgState{}
		tgRun.Unlock()
	})
	return fake, log
}

func tgWaitState(t *testing.T, want string) tgState {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := tgSnapshot()
		if st.State == want {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("state %+v, want %s", st, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestTelegramClientAsksAndEvents(t *testing.T) {
	fake, _ := tgTestHome(t)
	tgRun.Lock()
	tgRun.turn++
	turn := tgRun.turn
	tgRun.Unlock()
	p, err := tgStart(fake, tgDir(), turn)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m, err := p.ask(ctx, map[string]any{"op": "status"})
	if err != nil || m["state"] != "signed-in" || m["name"] != "Test" {
		t.Fatalf("status: %v, %v", m, err)
	}
	if m, err := p.ask(ctx, map[string]any{"op": "login"}); err != nil || m["ok"] != true {
		t.Fatalf("login: %v, %v", m, err)
	}
	st := tgWaitState(t, "qr")
	if st.QR != "tg://login?token=x" || st.Expires != 5 {
		t.Fatalf("the QR event: %+v", st)
	}
	// An event of an earlier turn changes nothing.
	tgEvent(turn-1, "signed-in", map[string]any{"name": "Old"})
	if tgSnapshot().State != "qr" {
		t.Fatalf("an old turn's event was taken: %+v", tgSnapshot())
	}
	p.stop()
	if _, err := p.ask(ctx, map[string]any{"op": "status"}); err != errTgGone {
		t.Fatalf("an ask of a client that has ended: %v", err)
	}
}

func TestTelegramSendsEachItemOnce(t *testing.T) {
	_, log := tgTestHome(t)
	ctx := context.Background()
	ask := putAsk{Op: tgSendOp, ID: tgItemA, tgAsk: tgAsk{Account: "123", Since: 75, Kind: "text"}}
	if _, code := tgSend(ctx, ask, []byte("hi")); code != "not-primary" {
		t.Fatalf("not the primary: %q", code)
	}
	if err := os.WriteFile(primaryPath(primarySignFile), []byte(strings.Repeat("ab", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	tgEnsure()
	if st := tgWaitState(t, "on"); st.Name != "Test" || st.Account != "123" || st.Since != 75 || !st.Settings.Auto || st.Adding {
		t.Fatalf("legacy sign-in: %+v", st)
	}
	for _, c := range []struct{ id, kind, text, want string }{
		{tgItemA, "text", "hi", ""},
		{tgItemA, "text", "hi", ""}, // sent already: not again
		{tgItemB, "text", "", "bad-args"},
		{tgItemB, "text", "\xff", "bad-args"},
		{tgItemB, "photo", "x", "bad-args"},
		{tgItemB, "file", "", "not-hosted"},
	} {
		ask.ID, ask.Kind = c.id, c.kind
		if mid, code := tgSend(ctx, ask, []byte(c.text)); code != c.want || code == "" && mid != 42 {
			t.Errorf("%s %s %q: %d %q, want %q", c.id, c.kind, c.text, mid, code, c.want)
		}
	}
	b, _ := os.ReadFile(log)
	if lines := strings.Split(strings.TrimSpace(string(b)), "\n"); len(lines) != 1 || !strings.Contains(lines[0], `"text":"hi"`) {
		t.Fatalf("the client was given %q", b)
	}
	if st, code := tgControl(ctx, tgAsk{Do: "disable"}); code != "" || st.State != "off" {
		t.Fatalf("turned off: %+v", st)
	}
	if _, err := os.Stat(tgDir()); !os.IsNotExist(err) {
		t.Fatalf("%s is still there: %v", tgDir(), err)
	}
	if _, code := tgSend(ctx, ask, []byte("hi")); code != "off" {
		t.Fatalf("sent while off: %q", code)
	}
}

func TestTelegramControlRefusals(t *testing.T) {
	tgTestHome(t)
	if _, code := tgControl(context.Background(), tgAsk{Do: "status"}); code != "not-primary" {
		t.Fatalf("not the primary: %q", code)
	}
	if err := os.WriteFile(primaryPath(primarySignFile), []byte(strings.Repeat("ab", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, a := range []tgAsk{
		{Do: "enable", AppID: 0, AppHash: "0123456789abcdef0123456789abcdef"},
		{Do: "enable", AppID: 5, AppHash: "not-a-hash"},
		{Do: "password"},
		{Do: "anything"},
	} {
		if _, code := tgControl(context.Background(), a); code != "bad-args" {
			t.Errorf("%+v: %q", a, code)
		}
	}
}

func tgTestPrimary(t *testing.T) string {
	t.Helper()
	_, log := tgTestHome(t)
	if err := tgWrite(primaryPath(primarySignFile), []byte(strings.Repeat("ab", 32))); err != nil {
		t.Fatal(err)
	}
	if err := tgWrite(filepath.Join(tgDir(), tgSentFile), []byte(`["`+tgItemA+`"]`)); err != nil {
		t.Fatal(err)
	}
	tgEnsure()
	tgWaitState(t, "on")
	return log
}

func tgTestDo(t *testing.T, a tgAsk) tgState {
	t.Helper()
	st, code := tgControl(context.Background(), a)
	if code != "" {
		t.Fatalf("%s: %s", a.Do, code)
	}
	return st
}

func tgTestLogin(t *testing.T) tgState {
	t.Helper()
	if !tgWaitState(t, "signed-out").Adding {
		t.Fatal("login methods unavailable")
	}
	tgTestDo(t, tgAsk{Do: "login"})
	tgWaitState(t, "qr")
	tgTestDo(t, tgAsk{Do: "login"})
	st := tgTestDo(t, tgAsk{Do: "phone", Phone: "+123"})
	if st.State != "code" || st.Delivery != "sms" || st.ResendAt != 9 || !st.Adding {
		t.Fatalf("code: %+v", st)
	}
	tgTestDo(t, tgAsk{Do: "resend"})
	tgTestDo(t, tgAsk{Do: "code", Code: "456"})
	return tgWaitState(t, "on")
}

func TestTelegramAccountTurnsAndReceipts(t *testing.T) {
	log := tgTestPrimary(t)
	ctx := context.Background()
	lookup := tgAsk{Do: "lookup", Account: "123", Items: []string{tgItemA, tgItemB}}
	st := tgTestDo(t, lookup)
	if st.Sent == nil || len(*st.Sent) != 1 || (*st.Sent)[tgItemA] != 0 || st.Accounts[0].Username != "test" {
		t.Fatalf("legacy receipts: %+v", st)
	}
	old := putAsk{ID: tgItemB, tgAsk: tgAsk{Account: st.Account, Since: st.Since, Kind: "text", Manual: true}}
	if !tgTestDo(t, tgAsk{Do: "add"}).Adding {
		t.Fatal("pending directory missing while starting")
	}
	tgWaitState(t, "signed-out")
	tgTestDo(t, tgAsk{Do: "login"})
	tgWaitState(t, "qr")
	tgRun.Lock()
	turn := tgRun.turn
	tgRun.Unlock()
	tgEvent(turn, "requesting-code", nil)
	if st := tgSnapshot(); st.State != "requesting-code" || st.QR != "" || st.Expires != 0 {
		t.Fatalf("stale QR during phone sign-in: %+v", st)
	}
	if _, code := tgControl(ctx, tgAsk{Do: "phone", Phone: "+123"}); code != "busy" {
		t.Fatalf("second code request while waiting: %s", code)
	}
	tgTestDo(t, tgAsk{Do: "cancel"})
	tgEvent(turn, "signed-in", map[string]any{"account": "999"})
	if st = tgWaitState(t, "on"); st.Account != "123" || st.Since != 75 || st.Adding || len(st.Accounts) != 1 {
		t.Fatalf("cancel: %+v", st)
	}
	tgTestDo(t, tgAsk{Do: "add"})
	if _, code := tgSend(ctx, old, []byte("stale")); code != "stale" {
		t.Fatalf("send during add: %s", code)
	}
	st = tgTestLogin(t)
	if st.Account != "456" || st.Adding || st.Settings.Auto || st.Since <= 75 || len(st.Accounts) != 2 {
		t.Fatalf("new login: %+v", st)
	}
	if _, code := tgSend(ctx, old, []byte("stale")); code != "stale" {
		t.Fatalf("old account accepted: %s", code)
	}
	ask := putAsk{ID: tgItemA, tgAsk: tgAsk{Account: st.Account, Since: st.Since, Kind: "text"}}
	if _, code := tgSend(ctx, ask, []byte("auto")); code != "stale" {
		t.Fatalf("new account accepted automatic: %s", code)
	}
	ask.Manual = true
	if mid, code := tgSend(ctx, ask, []byte("first")); code != "" || mid != 42 {
		t.Fatalf("new account inherited legacy receipt: %d, %s", mid, code)
	}
	ask.ResendID = tgCopy
	for range 2 {
		if mid, code := tgSend(ctx, ask, []byte("again")); code != "" || mid != 99 {
			t.Fatalf("intentional copy: %d, %s", mid, code)
		}
	}
	tgTestDo(t, tgAsk{Do: "switch", Account: "123"})
	if first := tgWaitState(t, "on"); first.Account != "123" || first.Since <= st.Since || !first.Settings.Auto {
		t.Fatalf("switch: %+v", first)
	}
	if _, code := tgSend(ctx, old, []byte("stale")); code != "stale" {
		t.Fatalf("old generation accepted: %s", code)
	}
	tgTestDo(t, tgAsk{Do: "switch", Account: "456"})
	ask.Since = tgWaitState(t, "on").Since
	if mid, code := tgSend(ctx, ask, []byte("retry")); code != "" || mid != 99 {
		t.Fatalf("resend not durable: %d, %s", mid, code)
	}
	lookup.Account = "456"
	st = tgTestDo(t, lookup)
	if (*st.Sent)[tgItemA] != 42 {
		t.Fatal("resend replaced original receipt")
	}
	b, _ := os.ReadFile(log)
	if strings.Count(string(b), "\n") != 2 {
		t.Fatalf("sent %q", b)
	}
	settings := st.Settings
	settings.Paused, settings.Limit, settings.Excluded = true, 100, []string{"Mac_123"}
	configure := tgAsk{Do: "settings", Account: "456", Settings: &settings}
	tgTestDo(t, configure)
	if _, code := tgSend(ctx, ask, []byte("paused")); code != "stale" {
		t.Fatalf("manual while paused: %s", code)
	}
	settings.Paused = false
	if resumed := tgTestDo(t, configure); resumed.Since <= st.Since {
		t.Fatal("resume did not change generation")
	} else {
		settings.Auto = true
		enabled := tgTestDo(t, configure)
		if enabled.Since <= resumed.Since {
			t.Fatal("reenabling did not change generation")
		}
		settings.Screenshots = false
		filtered := tgTestDo(t, configure)
		settings.Screenshots = true
		if tgTestDo(t, configure).Since <= filtered.Since {
			t.Fatal("enabling screenshots would collect old captures")
		}
	}
	st = tgTestDo(t, tgAsk{Do: "enable", AppID: 54321, AppHash: strings.Repeat("a", 32)})
	if st.AppID != 54321 || !st.Adding || st.Account != "" || len(st.Accounts) != 2 || st.Accounts[0].Valid || st.Accounts[1].Valid {
		t.Fatalf("replacement: %+v", st)
	}
	b, _ = os.ReadFile(log + ".logout")
	if !strings.Contains(string(b), "123\n") || !strings.Contains(string(b), "456\n") {
		t.Fatal("not all sessions revoked")
	}
	st = tgTestLogin(t)
	if !st.Settings.Auto || st.Settings.Limit != 100 || len(st.Settings.Excluded) != 1 || (*tgTestDo(t, lookup).Sent)[tgItemA] != 42 {
		t.Fatalf("credentials lost settings or receipts: %+v", st)
	}
	st = tgTestDo(t, tgAsk{Do: "logout", Account: "456"})
	if st.Account != "" || st.Accounts[1].Valid || st.Adding {
		t.Fatalf("logout: %+v", st)
	}
	st = tgTestDo(t, tgAsk{Do: "remove", Account: "456"})
	if len(st.Accounts) != 1 || st.Accounts[0].Account != "123" {
		t.Fatalf("remove: %+v", st)
	}
}

func TestTelegramChosenChat(t *testing.T) {
	log := tgTestPrimary(t)
	ctx := context.Background()
	st := tgTestDo(t, tgAsk{Do: "status"})
	if st.Chat == nil || st.Chat.ID != tgSelf {
		t.Fatalf("default chat: %+v", st.Chat)
	}
	choose := tgAsk{Do: "chat", Account: "123", Chat: "channel-5"}
	if _, code := tgControl(ctx, choose); code != "stale" {
		t.Fatalf("a chat never listed: %s", code)
	}
	listed := tgTestDo(t, tgAsk{Do: "chats", Account: "123", Query: "te"})
	if b, _ := json.Marshal(listed); listed.Chats == nil || len(*listed.Chats) != 1 || strings.Contains(string(b), "hash") {
		t.Fatalf("chats: %s", b)
	}
	if _, code := tgControl(ctx, tgAsk{Do: "chat", Account: "123"}); code != "unknown-op" {
		t.Fatalf("no chat named: %s", code)
	}
	team := tgTestDo(t, choose)
	if team.Chat.ID != "channel-5" || team.Chat.Name != "Team" || team.Since <= st.Since {
		t.Fatalf("chosen: %+v", team)
	}
	ask := putAsk{ID: tgItemA, tgAsk: tgAsk{Account: "123", Since: team.Since, Kind: "text", Manual: true}}
	if _, code := tgSend(ctx, ask, []byte("old out")); code != "unknown-op" {
		t.Fatalf("sent to a chat the Mac did not name: %s", code)
	}
	ask.Chat = tgSelf
	if _, code := tgSend(ctx, ask, []byte("wrong chat")); code != "stale" {
		t.Fatalf("wrong chat: %s", code)
	}
	// tgItemA has a receipt in Saved Messages; the new chat starts empty.
	lookup := tgAsk{Do: "lookup", Account: "123", Items: []string{tgItemA}}
	if sent := *tgTestDo(t, lookup).Sent; len(sent) != 0 {
		t.Fatalf("receipts of another chat: %v", sent)
	}
	ask.Chat = "channel-5"
	for range 2 {
		if mid, code := tgSend(ctx, ask, []byte("team")); code != "" || mid != 42 {
			t.Fatalf("chosen chat: %d %s", mid, code)
		}
	}
	b, _ := os.ReadFile(log)
	if strings.Count(string(b), "\n") != 1 || !strings.Contains(string(b), `"chat":{"hash":"-9007199254740993","id":"channel-5"}`) {
		t.Fatalf("the client was given %q", b)
	}
	if sent := *tgTestDo(t, lookup).Sent; sent[tgItemA] != 42 {
		t.Fatalf("receipt: %v", sent)
	}
	// Read again from disk, and back to the first chat's own receipts.
	tgRun.Lock()
	tgRun.proc.receipts = nil
	tgRun.Unlock()
	if sent := *tgTestDo(t, lookup).Sent; sent[tgItemA] != 42 {
		t.Fatalf("receipt on disk: %v", sent)
	}
	choose.Chat = tgSelf
	if back := tgTestDo(t, choose); back.Chat.ID != tgSelf || back.Since <= team.Since {
		t.Fatalf("back: %+v", back)
	}
	lookup.Chat = "channel-5"
	if _, code := tgControl(ctx, lookup); code != "stale" {
		t.Fatalf("lookup for a chat no longer chosen: %s", code)
	}
	lookup.Chat = tgSelf
	if sent := *tgTestDo(t, lookup).Sent; len(sent) != 1 || sent[tgItemA] != 0 {
		t.Fatalf("Saved Messages lost its receipts: %v", sent)
	}
}

func TestTelegramPicture(t *testing.T) {
	tgTestPrimary(t)
	tgRun.Lock()
	turn := tgRun.turn
	tgRun.Unlock()
	shown := func() string { return tgTestDo(t, tgAsk{Do: "status"}).Accounts[0].Avatar }
	signIn := func(photo, avatar string) {
		tgEvent(turn, "signed-in", map[string]any{"account": "123", "name": "Test", "photo": photo, "avatar": avatar})
	}
	big := func(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }
	signIn("7", "dGlueQ==")
	if shown() != "dGlueQ==" {
		t.Fatal("no placeholder")
	}
	for _, m := range []map[string]any{
		{"account": "456", "photo": "7", "avatar": "c2hhcnA="},
		{"account": "123", "photo": "7", "avatar": "?"},
		{"account": "123", "photo": "7", "avatar": big(tgAvatarMax + 1)},
	} {
		tgEvent(turn, "avatar", m)
	}
	if shown() != "dGlueQ==" {
		t.Fatal("another account's, a broken or a large picture was taken")
	}
	tgEvent(turn, "avatar", map[string]any{"account": "123", "photo": "7", "avatar": "c2hhcnA="})
	signIn("7", "dGlueQ==")
	if shown() != "c2hhcnA=" {
		t.Fatal("the placeholder replaced the photo it stands for")
	}
	signIn("8", "dGlueTI=")
	if shown() != "dGlueTI=" {
		t.Fatal("a new photo is not shown")
	}

	// What does not fit in an answer is dropped, the account in use last.
	tgRun.Lock()
	app := tgReadApp()
	app.Profiles[0].Avatar = big(tgAvatarMax)
	for _, id := range []string{"21", "22", "23", "24", "25"} {
		app.Profiles = append(app.Profiles, tgProfile{tgAccount: tgAccount{Account: id, Avatar: big(tgAvatarMax)}, Dir: "session-" + id})
	}
	err := app.save()
	tgRun.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	b := tgDispatch(context.Background(), putAsk{Op: tgOp, tgAsk: tgAsk{Do: "status"}}, nil)
	var answer tgState
	if json.Unmarshal(b, &answer) != nil || len(b) >= tgReplyMax || len(answer.Accounts) != 6 ||
		answer.Accounts[0].Avatar == "" || answer.Accounts[1].Avatar == "" || answer.Accounts[5].Avatar != "" {
		t.Fatalf("an answer of %d bytes", len(b))
	}
}

func TestTelegramReauthRequiresSelectedAccount(t *testing.T) {
	tgTestPrimary(t)
	tgRun.Lock()
	tgSignedOutLocked()
	tgRun.Unlock()
	st := tgTestDo(t, tgAsk{Do: "status"})
	if st.State != "signed-out" || st.Account != "123" || st.Accounts[0].Valid {
		t.Fatalf("expired account lost: %+v", st)
	}
	tgTestDo(t, tgAsk{Do: "add", Account: "123"})
	tgWaitState(t, "signed-out")
	tgTestDo(t, tgAsk{Do: "phone", Phone: "+123"})
	// The fake phone belongs to 456, not the selected profile.
	st = tgTestDo(t, tgAsk{Do: "code", Code: "456"})
	if st.State != "failed" || st.Error != "wrong-account" || st.Account != "123" || len(st.Accounts) != 1 {
		t.Fatalf("wrong reauthentication identity: %+v", st)
	}
	tgTestDo(t, tgAsk{Do: "cancel"})
	st = tgWaitState(t, "signed-out")
	if st.Adding || st.Account != "123" || st.Accounts[0].Valid {
		t.Fatalf("cancel resumed a revoked session: %+v", st)
	}
}

// Signing in to an account that is signed in already ends the new session
// alone and selects the account, whichever one was in use.
func TestTelegramSignedInAlready(t *testing.T) {
	log := tgTestPrimary(t)
	tgTestDo(t, tgAsk{Do: "add"})
	first := tgTestLogin(t)
	tgRun.Lock()
	dir := tgReadApp().profile("456").Dir
	tgRun.Unlock()
	for _, active := range []string{"456", "123"} {
		tgTestDo(t, tgAsk{Do: "switch", Account: active})
		before := tgWaitState(t, "on")
		if before.Account != active || before.Error != "" {
			t.Fatalf("before, with %s: %+v", active, before)
		}
		os.Remove(log + ".logout")
		tgTestDo(t, tgAsk{Do: "add"})
		st := tgTestLogin(t)
		if st.Account != "456" || st.Adding || len(st.Accounts) != 2 || !st.Accounts[0].Valid || !st.Accounts[1].Valid {
			t.Fatalf("signed in again, with %s in use: %+v", active, st)
		}
		if (st.Since == before.Since) != (active == "456") || st.Since < first.Since {
			t.Fatalf("activation, with %s in use: %d after %d", active, st.Since, before.Since)
		}
		deadline := time.Now().Add(5 * time.Second)
		for tgSnapshot().Error != "already-signed-in" {
			if time.Now().After(deadline) {
				t.Fatalf("nothing said: %+v", tgSnapshot())
			}
			time.Sleep(20 * time.Millisecond)
		}
		tgRun.Lock()
		app := tgReadApp()
		tgRun.Unlock()
		if app.Pending != "" || app.profile("456").Dir != dir {
			t.Fatalf("the first session was replaced: %+v", app)
		}
		if b, _ := os.ReadFile(log + ".logout"); string(b) != "456\n" {
			t.Fatalf("sessions ended: %q", b)
		}
		if dirs, _ := filepath.Glob(filepath.Join(tgDir(), "session-*")); len(dirs) != 2 {
			t.Fatalf("session folders: %v", dirs)
		}
	}
	if st := tgTestDo(t, tgAsk{Do: "switch", Account: "123"}); st.Error != "" {
		t.Fatalf("still said after the next change: %+v", st)
	}
	// Cancelled before the helper got to it: nothing is selected.
	tgWaitState(t, "on")
	if _, code := tgChange(context.Background(), tgAsk{Do: "switch", Account: "456", pending: "session-1"}); code != "stale" {
		t.Fatalf("a sign-in cancelled meanwhile: %q", code)
	}
	if st := tgWaitState(t, "on"); st.Account != "123" {
		t.Fatalf("selected after a cancel: %+v", st)
	}
}

func TestTelegramProgressStopAndIdentity(t *testing.T) {
	tgTestPrimary(t)
	ctx := context.Background()
	ask := putAsk{ID: tgItemB, tgAsk: tgAsk{Account: "123", Since: 75, Kind: "text", Manual: true, ResendID: tgCopy}}
	done := make(chan string, 1)
	go func() { _, code := tgSend(ctx, ask, []byte("hold")); done <- code }()
	deadline := time.Now().Add(5 * time.Second)
	for tgSnapshot().Progress[tgItemB] != 47 {
		if time.Now().After(deadline) {
			t.Fatal("no progress for original item")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, code := tgSend(ctx, ask, []byte("second")); code != "busy" {
		t.Fatalf("duplicate in flight: %q", code)
	}
	tgTestDo(t, tgAsk{Do: "stop", Account: "123", Item: tgItemB})
	select {
	case code := <-done:
		if code != "cancelled" || len(tgSnapshot().Progress) != 0 {
			t.Fatalf("stop: %s", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stop missed intentional resend")
	}
	tgRun.Lock()
	turn := tgRun.turn
	tgRun.Unlock()
	tgEvent(turn, "signed-in", map[string]any{"account": "999"})
	if _, code := tgSend(ctx, ask, []byte("bad identity")); code != "stale" {
		t.Fatalf("session mismatch: %q", code)
	}
}

// The api_id and api_hash go to a Mac that asks for them, over both hops, and
// nothing else of app.json with them.
func TestTelegramGivesItsApp(t *testing.T) {
	tgTestHome(t)
	defer putSeen.Store(putSeen.Swap(true))
	ask := putAsk{Op: tgOp, tgAsk: tgAsk{Do: "app"}}
	if b := tgDispatch(context.Background(), ask, nil); string(b) != `{"error":"not-primary","ok":false}` {
		t.Fatalf("not the primary: %s", b)
	}
	if err := tgWrite(primaryPath(primarySignFile), []byte(strings.Repeat("ab", 32))); err != nil {
		t.Fatal(err)
	}
	want := `{"api_hash":"0123456789abcdef0123456789abcdef","api_id":12345,"ok":true}`
	c, s := net.Pipe()
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	go servePutLocal(s)
	if _, err := c.Write([]byte(`{"op":"telegram-v2","do":"app"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if b, err := bufio.NewReader(c).ReadString('\n'); err != nil || strings.TrimSpace(b) != want {
		t.Fatalf("socket: %s %v", b, err)
	}
	h := newDirectHandler()
	body := `{"op":"telegram-v2","do":"app"}` + "\n"
	w := httptest.NewRecorder()
	h.hostServe(w, httptest.NewRequest(http.MethodPost, tgPath, strings.NewReader(body)), "member")
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != want || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("tunnel: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, tgPath, strings.NewReader(body)))
	if w.Code == 200 || strings.Contains(w.Body.String(), "0123456789abcdef") {
		t.Fatal("public endpoint")
	}
	if err := os.Remove(filepath.Join(tgDir(), tgAppFile)); err != nil {
		t.Fatal(err)
	}
	if b := tgDispatch(context.Background(), ask, nil); string(b) != `{"error":"off","ok":false}` {
		t.Fatalf("nothing entered: %s", b)
	}
}

func TestTelegramV2BothHops(t *testing.T) {
	tgTestPrimary(t)
	defer putSeen.Store(putSeen.Swap(true))
	socket := func(line string) map[string]any {
		c, s := net.Pipe()
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		go servePutLocal(s)
		if _, err := c.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
		b, err := bufio.NewReader(c).ReadBytes('\n')
		var m map[string]any
		if err != nil || json.Unmarshal(b, &m) != nil || len(b) > tgReplyMax || strings.Contains(string(b), "api_hash") {
			t.Fatal("invalid socket reply")
		}
		return m
	}
	for _, line := range []string{`{"op":"telegram","do":"disable"}`, `{"op":"telegram-send","kind":"file"}`} {
		if m := socket(line); m["ok"] != false || m["error"] != "unknown-op" {
			t.Fatalf("legacy request: %v", m)
		}
	}
	if m := socket(`{"op":"telegram-v2","do":"status"}`); m["ok"] != true || m["adding"] != false || m["account"] != "123" {
		t.Fatalf("status: %v", m)
	}
	for _, args := range []string{`"account":"123"`, `"since":75`, `"account":"123","since":74`} {
		m := socket(`{"op":"telegram-send-v2","id":"` + tgItemB + `","kind":"file",` + args + `}`)
		if m["ok"] != false || m["error"] != "stale" {
			t.Fatalf("accepted missing or stale binding: %v", m)
		}
	}
	items := make([]string, 100)
	for i := range items {
		items[i] = tgItemA
	}
	line, _ := json.Marshal(putAsk{Op: tgOp, tgAsk: tgAsk{Do: "lookup", Account: "123", Items: items}})
	if m := socket(string(line)); m["ok"] != true || m["sent"] == nil {
		t.Fatalf("lookup: %v", m)
	}
	if _, code := tgLookup(context.Background(), tgAsk{Account: "123", Items: append(items, tgItemA)}); code != "bad-args" {
		t.Fatal("oversize lookup accepted")
	}
	h := newDirectHandler()
	for _, path := range []string{"/v1/host/telegram", "/v1/host/telegram/send"} {
		w := httptest.NewRecorder()
		h.hostServe(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"do":"disable"}`)), "member")
		if w.Code == 200 {
			t.Fatal("accepted old tunnel op")
		}
	}
	t.Setenv("MON_HOST", "1")
	file := hostItem{ID: tgItemB, Token: strings.Repeat("a", 32), Name: "sample", Size: 2, From: "other"}
	if os.MkdirAll(hostDir(), 0o700) != nil || tgWrite(filepath.Join(hostDir(), file.Token), []byte("hi")) != nil || hostSaveLocked([]hostItem{file}) != nil {
		t.Fatal("host setup")
	}
	body := `{"op":"telegram-send-v2","id":"` + tgItemB + `","kind":"file","account":"123","since":75}` + "\n"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, tgSendPath, strings.NewReader(body)))
	if w.Code == 200 {
		t.Fatal("public endpoint")
	}
	w = httptest.NewRecorder()
	h.hostServe(w, httptest.NewRequest(http.MethodPost, tgSendPath, strings.NewReader(body)), "member")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"message_id":42`) {
		t.Fatalf("hosted send: %s", w.Body.String())
	}
}
