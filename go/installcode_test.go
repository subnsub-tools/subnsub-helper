package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// A box the page's own sealing made (WebCrypto: HKDF-SHA256, AES-256-GCM),
// with a fixed code and nonce. It pins that the two sides agree on how the
// name and the key come from the code and on what is bound in.
const (
	vecCode  = "k7qd2m9xtp4hzra8wn3c6fjvb"
	vecID    = "c01ea6007daf77182da01e47d3d6486a"
	vecBox   = "AQIDBAUGBwgJCgsM7RNXB1TXlmAggE6puxe+a+m7kVQP9FbIEdMKAthsoltZ9svKfRe8EbjyO0SQsddBXkdU3Hnl3mIQdF4iX/zWGzFENSobSVG5jziQVkwWlXu46GrssiwZ7GC7lHsfYgxuE6qhhz2oJiNp0z0nyyuZNPz3y/bGGdPW/YPtQRjNrpveSUqrAUq3apo1uPjouetfneuSsKpF03cUU1UTLn1BGugxPDyMu91cB5RDEVaObahJ3HNUnZGqYT0U8Tpadjs8SNlVqBcLJUfZjqClfzzuPRFM8w2+7/XqZM7aUrWg7ZaMPzQoFtkCOW+8Co61KqMFSQ=="
	vecPub   = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	vecJoin  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
	vecToken = "tok_0123456789abcdefghijklmn"
)

// Seals a line as the page does, for the cases no fixed box covers.
func sealInstallLine(t *testing.T, code string, plain []byte) (id, box string) {
	t.Helper()
	id, key, err := installCodeKeys(code)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{7}, gcm.NonceSize())
	ct := gcm.Seal(nil, nonce, plain, []byte(installCodeSalt+":"+id))
	return id, base64.StdEncoding.EncodeToString(append(nonce, ct...))
}

func TestInstallCodeNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"k7qd2.m9xtp.4hzra.8wn3c.6fjvb":   vecCode,
		"K7QD2.M9XTP.4HZRA.8WN3C.6FJVB":   vecCode,
		" k7qd2-m9xtp-4hzra-8wn3c-6fjvb ": vecCode,
		"k7qd2m9xtp4hzra8wn3c6fjvb":       vecCode,
		// the letters the alphabet leaves out, read as the digits they look like
		"OIl00.00000.00000.00000.00000": "0110000000000000000000000",
	} {
		got, err := normalizeInstallCode(in)
		if err != nil || got != want {
			t.Errorf("normalizeInstallCode(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "k7qd2.m9xtp.4hzra.8wn3c", "k7qd2.m9xtp.4hzra.8wn3c.6fjvbx",
		"u7qd2.m9xtp.4hzra.8wn3c.6fjvb", "k7qd2.m9xtp.4hzra.8wn3c.6fjv_",
		"k7qd2.m9xtp.4hzra.8wn3c.6fjv\u00e9",
	} {
		if got, err := normalizeInstallCode(in); err == nil {
			t.Errorf("normalizeInstallCode(%q) = %q, want an error", in, got)
		}
	}
}

func TestInstallCodeOpensThePagesBox(t *testing.T) {
	id, key, err := installCodeKeys(vecCode)
	if err != nil {
		t.Fatal(err)
	}
	if id != vecID {
		t.Fatalf("id = %s, want %s", id, vecID)
	}
	line, err := openInstallBox(id, key, vecBox)
	if err != nil {
		t.Fatal(err)
	}
	if line.Env["MON_PUBKEY"] != vecPub || line.Env["MON_JOIN"] != vecJoin || len(line.Env) != 2 {
		t.Errorf("env = %v", line.Env)
	}
	want := []string{vecToken, "--console=off", "--relay-store", "--name", "tokyo-box"}
	if strings.Join(line.Args, "\n") != strings.Join(want, "\n") {
		t.Errorf("args = %q, want %q", line.Args, want)
	}

	var sh bytes.Buffer
	if err := writeInstallLine(&sh, line, false); err != nil {
		t.Fatal(err)
	}
	wantSh := "env MON_PUBKEY=" + vecPub + "\nenv MON_JOIN=" + vecJoin + "\narg " + strings.Join(want, "\narg ") + "\n"
	if sh.String() != wantSh {
		t.Errorf("lines:\n%s\nwant:\n%s", sh.String(), wantSh)
	}
	var js bytes.Buffer
	if err := writeInstallLine(&js, line, true); err != nil {
		t.Fatal(err)
	}
	var back installCodeLine
	if err := json.Unmarshal(js.Bytes(), &back); err != nil || back.Env["MON_JOIN"] != vecJoin || len(back.Args) != 5 {
		t.Errorf("json = %s (%v)", js.String(), err)
	}
	for _, c := range js.Bytes() {
		if c > 0x7e {
			t.Fatalf("json is not ASCII: %s", js.String())
		}
	}
}

func TestInstallCodeRefusesAChangedBox(t *testing.T) {
	id, key, _ := installCodeKeys(vecCode)
	raw, _ := base64.StdEncoding.DecodeString(vecBox)

	// one bit of the ciphertext
	bad := append([]byte(nil), raw...)
	bad[20] ^= 1
	if _, err := openInstallBox(id, key, base64.StdEncoding.EncodeToString(bad)); !errors.Is(err, errInstallCodeOpen) {
		t.Errorf("a changed box: %v", err)
	}
	// the right box under another name: the name is bound in
	if _, err := openInstallBox(strings.Repeat("0", 32), key, vecBox); !errors.Is(err, errInstallCodeOpen) {
		t.Errorf("a box under another name: %v", err)
	}
	// another code's key
	_, other, _ := installCodeKeys("00000" + vecCode[5:])
	if _, err := openInstallBox(id, other, vecBox); !errors.Is(err, errInstallCodeOpen) {
		t.Errorf("another code: %v", err)
	}
	for _, box := range []string{"", "!!!", "AAAA", base64.StdEncoding.EncodeToString(raw[:20])} {
		if _, err := openInstallBox(id, key, box); !errors.Is(err, errInstallCodeOpen) {
			t.Errorf("box %q: %v", box, err)
		}
	}
}

func TestInstallCodeHoldsALineToItsShape(t *testing.T) {
	open := func(plain string) error {
		id, box := sealInstallLine(t, vecCode, []byte(plain))
		_, key, _ := installCodeKeys(vecCode)
		_, err := openInstallBox(id, key, box)
		return err
	}
	if err := open(`{"v":1,"env":{},"args":["` + vecToken + `"]}`); err != nil {
		t.Errorf("a plain line: %v", err)
	}
	if err := open(`{"v":1,"args":["--direct","--allow","nodekey:` + strings.Repeat("ab", 32) + `"]}`); err != nil {
		t.Errorf("a line with no env: %v", err)
	}
	for name, plain := range map[string]string{
		"a later format":       `{"v":2,"env":{},"args":[]}`,
		"no format":            `{"env":{},"args":[]}`,
		"not a line":           `["x"]`,
		"no arguments":         `{"v":1,"env":{"MON_JOIN":"x"},"args":[]}`,
		"an unknown variable":  `{"v":1,"env":{"PATH":"/tmp"},"args":["x"]}`,
		"a relay of its own":   `{"v":1,"env":{"MON_RELAY":"https://example.com"},"args":["x"]}`,
		"a space in a value":   `{"v":1,"env":{},"args":["a b"]}`,
		"a newline in a value": `{"v":1,"env":{},"args":["a\nenv MON_PUBKEY=x"]}`,
		"an escape":            `{"v":1,"env":{},"args":["\u001b[2J"]}`,
		"not ASCII":            `{"v":1,"env":{},"args":["\u00e9"]}`,
		"an empty argument":    `{"v":1,"env":{},"args":[""]}`,
		"an empty variable":    `{"v":1,"env":{"MON_JOIN":""},"args":["x"]}`,
		"a long value":         `{"v":1,"env":{},"args":["` + strings.Repeat("a", installCodeMaxValue+1) + `"]}`,
		"too many arguments":   `{"v":1,"env":{},"args":[` + strings.TrimSuffix(strings.Repeat(`"a",`, installCodeMaxArgs+1), ",") + `]}`,
	} {
		if err := open(plain); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}

func TestInstallCodeFetch(t *testing.T) {
	var (
		mu     sync.Mutex
		asked  []string
		answer = func(w http.ResponseWriter, r *http.Request) {}
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Path+"?"+r.URL.RawQuery+" "+r.Header.Get("User-Agent"))
		fn := answer
		mu.Unlock()
		fn(w, r)
	}))
	// what the next askings are answered with, the count starting over
	serve := func(fn func(w http.ResponseWriter, r *http.Request)) {
		mu.Lock()
		asked, answer = nil, fn
		mu.Unlock()
	}
	askings := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), asked...)
	}
	defer srv.Close()
	oldClient, oldPause := installCodeClient, installCodePause
	defer func() { installCodeClient, installCodePause = oldClient, oldPause }()
	client := srv.Client()
	client.Timeout = 5 * time.Second
	client.CheckRedirect = oldClient.CheckRedirect
	installCodeClient, installCodePause = client, time.Millisecond

	serve(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true,"box":"` + vecBox + `"}`))
	})
	box, err := fetchInstallBox(srv.URL, vecID)
	if err != nil || box != vecBox {
		t.Fatalf("fetch = %q, %v", box, err)
	}
	if got := askings(); len(got) != 1 || got[0] != "/api/install-code?id="+vecID+" subnsub-helper" {
		t.Errorf("asked %q", got)
	}

	// none under that name: said at once, not asked again
	serve(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		w.Write([]byte(`{"ok":false,"error":"gone"}`))
	})
	if _, err := fetchInstallBox(srv.URL, vecID); !errors.Is(err, errInstallCodeGone) || len(askings()) != 1 {
		t.Errorf("gone: %v after %d askings", err, len(askings()))
	}

	// the site in trouble: asked three times, then given up
	serve(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
	if _, err := fetchInstallBox(srv.URL, vecID); err == nil || errors.Is(err, errInstallCodeGone) || len(askings()) != 3 {
		t.Errorf("503: %v after %d askings", err, len(askings()))
	}

	// refused (too many askings from this address): once
	serve(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(429) })
	if _, err := fetchInstallBox(srv.URL, vecID); err == nil || len(askings()) != 1 {
		t.Errorf("429: %v after %d askings", err, len(askings()))
	}

	// sent elsewhere: not followed
	serve(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "https://example.com/", 302) })
	if _, err := fetchInstallBox(srv.URL, vecID); err == nil || len(askings()) != 1 {
		t.Errorf("redirect: %v after %d askings", err, len(askings()))
	}

	// an answer that is not a box
	serve(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`<html>`)) })
	if _, err := fetchInstallBox(srv.URL, vecID); err == nil {
		t.Error("an answer that is not JSON was taken")
	}
}

func TestInstallCodeSite(t *testing.T) {
	t.Setenv(siteEnv, "")
	if s, err := installCodeSite(); err != nil || s != defaultSite {
		t.Errorf("default: %q, %v", s, err)
	}
	t.Setenv(siteEnv, "https://tools.example.com/")
	if s, err := installCodeSite(); err != nil || s != "https://tools.example.com" {
		t.Errorf("named: %q, %v", s, err)
	}
	t.Setenv(siteEnv, "http://tools.example.com")
	if _, err := installCodeSite(); err == nil {
		t.Error("a site without TLS was taken")
	}
}
