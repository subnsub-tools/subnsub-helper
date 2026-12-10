package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// tgFake stands in for subnsub-telegram: signed in, a QR code on login, and
// each item it is given written to $TG_FAKE_LOG.
const tgFake = `#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  op=$(printf '%s' "$line" | sed -n 's/.*"op":"\([a-z]*\)".*/\1/p')
  case "$op" in
    status) printf '{"id":%s,"ok":true,"state":"signed-in","name":"Test"}\n' "$id" ;;
    login) printf '{"id":%s,"ok":true}\n{"event":"qr","url":"tg://login?token=x","expires":5}\n' "$id" ;;
    text|file) printf '%s\n' "$line" >> "$TG_FAKE_LOG"; printf '{"id":%s,"ok":true}\n' "$id" ;;
    logout) printf '{"id":%s,"ok":true}\n' "$id" ;;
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
	if err := tgWrite(filepath.Join(tgDir(), tgAppFile), []byte(`{"api_id":12345,"api_hash":"0123456789abcdef0123456789abcdef"}`)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tgRun.Lock()
		p := tgRun.proc
		tgRun.proc = nil
		tgRun.turn++
		tgRun.supervised = false
		tgRun.stopping = false
		tgRun.st = tgState{}
		tgRun.Unlock()
		if p != nil {
			p.stop()
		}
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
	p, err := tgStart(fake, turn)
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
	fake, log := tgTestHome(t)
	t.Setenv(tgBinEnv, fake)
	ctx := context.Background()
	if code := tgSend(ctx, "item-0001", "text", []byte("hi")); code != "not-primary" {
		t.Fatalf("not the primary: %q", code)
	}
	if err := os.WriteFile(primaryPath(primarySignFile), []byte(strings.Repeat("ab", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	tgEnsure()
	if st := tgWaitState(t, "on"); st.Name != "Test" {
		t.Fatalf("signed in as %q", st.Name)
	}
	for _, c := range []struct{ id, kind, text, want string }{
		{"item-0001", "text", "hi", ""},
		{"item-0001", "text", "hi", ""}, // sent already: not again
		{"item-0002", "text", "", "bad-args"},
		{"item-0003", "text", "\xff", "bad-args"},
		{"item-0004", "photo", "x", "bad-args"},
		{"item-0005", "file", "", "not-hosted"},
	} {
		if code := tgSend(ctx, c.id, c.kind, []byte(c.text)); code != c.want {
			t.Errorf("%s %s %q: %q, want %q", c.id, c.kind, c.text, code, c.want)
		}
	}
	b, _ := os.ReadFile(log)
	if lines := strings.Split(strings.TrimSpace(string(b)), "\n"); len(lines) != 1 || !strings.Contains(lines[0], `"text":"hi"`) {
		t.Fatalf("the client was given %q", b)
	}
	if st := tgDisable(ctx); st.State != "off" {
		t.Fatalf("turned off: %+v", st)
	}
	if _, err := os.Stat(tgDir()); !os.IsNotExist(err) {
		t.Fatalf("%s is still there: %v", tgDir(), err)
	}
	if code := tgSend(ctx, "item-0006", "text", []byte("hi")); code != "off" {
		t.Fatalf("sent while off: %q", code)
	}
}

func TestTelegramControlRefusals(t *testing.T) {
	fake, _ := tgTestHome(t)
	t.Setenv(tgBinEnv, fake)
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
