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
	"os"
	"path/filepath"
	"runtime"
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
	// format 2 holds the line without its token, and so may hold no argument at all
	for _, plain := range []string{`{"v":2,"env":{},"args":[]}`, `{"v":2,"env":{"MON_JOIN":"x"},"args":["--console=off"]}`} {
		if err := open(plain); err != nil {
			t.Errorf("%s: %v", plain, err)
		}
	}
	if err := open(`{"v":2,"env":{},"args":[` + strings.TrimSuffix(strings.Repeat(`"a",`, installCodeMaxArgs), ",") + `]}`); err == nil {
		t.Error("format 2 with no room left for its token: opened")
	}
	for name, plain := range map[string]string{
		"a later format":       `{"v":3,"env":{},"args":[]}`,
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
	if got := askings(); len(got) != 1 || got[0] != "/api/install-code?id="+vecID+" subnsub" {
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

// What the page leaves with the site for a command that can be taken back
// (monitor.js icSeal, checked against the same values in
// infra/install-code-unit.mjs), and the mark a computer has under it.
func TestInstallCodeAuthAndMark(t *testing.T) {
	auth, err := installCodeAuth(vecCode)
	if err != nil || auth != "4ec27c155f0c7746f487fa20aa2d777c9687b19de50070f208bf4e50299986a4" {
		t.Fatalf("auth = %q, %v", auth, err)
	}
	old := installHostID
	defer func() { installHostID = old }()
	installHostID = func() string { return "host-1" }
	if m := installUseMark(vecID); m != "ad870913169d65e3c42d3f96b12ce04c" || m != installUseMark(vecID) {
		t.Errorf("mark = %q", m)
	}
	if installUseMark(vecID) == installUseMark(strings.Repeat("0", 32)) {
		t.Error("the same mark under another command")
	}
	// no install id to read: one of this system's own making, kept, so that
	// the command run again is the same computer
	installHostID = func() string { return "" }
	oldPath := installFallbackPath
	defer func() { installFallbackPath = oldPath }()
	kept := filepath.Join(t.TempDir(), "id")
	installFallbackPath = func() string { return kept }
	a, b := installUseMark(vecID), installUseMark(vecID)
	if len(a) != 32 || a != b {
		t.Errorf("marks with no install id: %q %q", a, b)
	}
	// Windows has no such bits: a file there is as private as its folder
	if fi, err := os.Stat(kept); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the kept id: %v, %v", fi, err)
	}
	// what is kept there and is not an id is not used, and not written over
	os.WriteFile(kept, []byte("not an id\n"), 0o600)
	c, d := installUseMark(vecID), installUseMark(vecID)
	if len(c) != 32 || c == a || c == d {
		t.Errorf("marks beside a file that is no id: %q %q", c, d)
	}
	if got, _ := os.ReadFile(kept); string(got) != "not an id\n" {
		t.Errorf("the file was written over: %q", got)
	}
}

func TestInstallCodeToken(t *testing.T) {
	var (
		mu     sync.Mutex
		bodies []string
		answer = func(w http.ResponseWriter, r *http.Request) {}
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b bytes.Buffer
		b.ReadFrom(r.Body)
		mu.Lock()
		bodies = append(bodies, r.Method+" "+r.URL.Path+" "+b.String())
		fn := answer
		mu.Unlock()
		fn(w, r)
	}))
	defer srv.Close()
	serve := func(fn func(w http.ResponseWriter, r *http.Request)) {
		mu.Lock()
		bodies, answer = nil, fn
		mu.Unlock()
	}
	asked := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), bodies...)
	}
	oldClient, oldPause, oldHost := installCodeClient, installCodePause, installHostID
	defer func() { installCodeClient, installCodePause, installHostID = oldClient, oldPause, oldHost }()
	client := srv.Client()
	client.Timeout = 5 * time.Second
	client.CheckRedirect = oldClient.CheckRedirect
	installCodeClient, installCodePause = client, time.Millisecond
	installHostID = func() string { return "host-1" }
	auth, _ := installCodeAuth(vecCode)

	serve(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true,"token":"` + vecToken + `"}`))
	})
	tok, err := installCodeToken(srv.URL, vecID, auth)
	if err != nil || tok != vecToken {
		t.Fatalf("token = %q, %v", tok, err)
	}
	var sent map[string]string
	got := asked()
	if len(got) != 1 || !strings.HasPrefix(got[0], "POST /api/install-code ") || json.Unmarshal([]byte(strings.TrimPrefix(got[0], "POST /api/install-code ")), &sent) != nil {
		t.Fatalf("asked %q", got)
	}
	if sent["id"] != vecID || sent["auth"] != auth || sent["m"] != "ad870913169d65e3c42d3f96b12ce04c" || sent["os"] == "" || len(sent) != 4 {
		t.Errorf("sent %v", sent)
	}

	for name, c := range map[string]struct {
		status int
		body   string
		want   error
		times  int
	}{
		"taken back":      {404, `{"ok":false,"error":"revoked"}`, errInstallCodeRevoked, 1},
		"past its day":    {404, `{"ok":false,"error":"gone"}`, errInstallCodeGone, 1},
		"as many as made": {409, `{"ok":false,"error":"used-up"}`, errInstallCodeUsedUp, 1},
		"not the code's":  {403, `{"ok":false,"error":"forbidden"}`, nil, 1},
		"no passkey":      {403, `{"ok":false,"error":"twofa-required"}`, nil, 1},
		"too often":       {429, `{"ok":false,"error":"rate-limited"}`, nil, 1},
		"in trouble":      {503, `{"ok":false,"error":"unavailable"}`, nil, 3},
		"not a token":     {200, `{"ok":true,"token":"a b"}`, nil, 1},
		"no token":        {200, `{"ok":true}`, nil, 1},
		"not JSON":        {200, `<html>`, nil, 1},
	} {
		serve(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(c.status); w.Write([]byte(c.body)) })
		tok, err := installCodeToken(srv.URL, vecID, auth)
		if err == nil || tok != "" || (c.want != nil && !errors.Is(err, c.want)) || len(asked()) != c.times {
			t.Errorf("%s: %q, %v after %d askings", name, tok, err, len(asked()))
		}
	}

	// a box taken back is said so where the box is asked for, too
	serve(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		w.Write([]byte(`{"ok":false,"error":"revoked"}`))
	})
	if _, err := fetchInstallBox(srv.URL, vecID); !errors.Is(err, errInstallCodeRevoked) || len(asked()) != 1 {
		t.Errorf("revoked box: %v after %d askings", err, len(asked()))
	}
}

// The whole of `install-code` for a format 2 box: the box, then the token,
// and the line printed token first, as the installers read it.
func TestInstallCodeRunFormat2(t *testing.T) {
	id, box := sealInstallLine(t, vecCode, []byte(`{"v":2,"env":{"MON_JOIN":"`+vecJoin+`"},"args":["--console=off"]}`))
	status := 200
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Query().Get("id") == id {
			w.Write([]byte(`{"ok":true,"box":"` + box + `"}`))
			return
		}
		if r.Method == "POST" && status == 200 {
			w.Write([]byte(`{"ok":true,"token":"` + vecToken + `"}`))
			return
		}
		w.WriteHeader(status)
		w.Write([]byte(`{"ok":false,"error":"used-up"}`))
	}))
	defer srv.Close()
	oldClient, oldPause := installCodeClient, installCodePause
	defer func() { installCodeClient, installCodePause = oldClient, oldPause }()
	client := srv.Client()
	client.CheckRedirect = oldClient.CheckRedirect
	installCodeClient, installCodePause = client, time.Millisecond
	t.Setenv(siteEnv, srv.URL)

	run := func(args ...string) (int, string) {
		old := os.Stdout
		r, w, _ := os.Pipe()
		os.Stdout = w
		rc := runInstallCode(args)
		w.Close()
		os.Stdout = old
		var b bytes.Buffer
		b.ReadFrom(r)
		return rc, b.String()
	}
	if rc, out := run(vecCode); rc != 0 || out != "env MON_JOIN="+vecJoin+"\narg "+vecToken+"\narg --console=off\n" {
		t.Errorf("shell: %d %q", rc, out)
	}
	if rc, out := run("--json", vecCode); rc != 0 || out != `{"v":1,"env":{"MON_JOIN":"`+vecJoin+`"},"args":["`+vecToken+`","--console=off"]}`+"\n" {
		t.Errorf("json: %d %q", rc, out)
	}
	// as many computers as it was made for: nothing printed, and the installers are told it is gone
	status = 409
	if rc, out := run(vecCode); rc != installCodeExitGone || out != "" {
		t.Errorf("used up: %d %q", rc, out)
	}
}
