package main

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The browser's half of seal.go, as monitor-direct.js sealOpen does it: the
// key the data key is wrapped under, from the BROWSER's private key and the
// machine's public one.
func sealTestOpen(t *testing.T, browser *ecdh.PrivateKey, agent string, x *sealBox, into any) {
	t.Helper()
	mine := econKeyPrefix + hex.EncodeToString(browser.PublicKey().Bytes())
	pub, ok := econParsePublic(x.K)
	if !ok {
		t.Fatalf("machine key: %q", x.K)
	}
	shared, err := browser.ECDH(pub)
	if err != nil {
		t.Fatalf("ecdh: %v", err)
	}
	k, err := hkdf.Key(sha256.New, shared, []byte(sealSalt), agent+"\n"+x.K+"\n"+mine, 32)
	if err != nil {
		t.Fatalf("hkdf: %v", err)
	}
	kek, _ := sealGCM(k)
	wrap, ok := x.W[sealFingerprint(mine)]
	if !ok {
		t.Fatalf("no wrap for this browser among %d", len(x.W))
	}
	raw, _ := base64.StdEncoding.DecodeString(wrap)
	dk, err := kek.Open(nil, raw[:econNonceSz], raw[econNonceSz:], []byte("w\n"+x.Kid))
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	aead, _ := sealGCM(dk)
	raw, _ = base64.StdEncoding.DecodeString(x.C)
	plain, err := aead.Open(nil, raw[:econNonceSz], raw[econNonceSz:], []byte("b\n"+agent))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := json.Unmarshal(plain, into); err != nil {
		t.Fatalf("json: %v", err)
	}
}

func sealTestHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("MON_STORE", "")
	sealMu.Lock()
	sealWraps = map[string]string{}
	sealMu.Unlock()
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		t.Fatal(err)
	}
}

func sealTestBrowser(t *testing.T, seed byte) (*ecdh.PrivateKey, string) {
	t.Helper()
	k, err := ecdh.X25519().NewPrivateKey([]byte(strings.Repeat(string([]byte{seed}), 32)))
	if err != nil {
		t.Fatal(err)
	}
	return k, econKeyPrefix + hex.EncodeToString(k.PublicKey().Bytes())
}

func TestASealedBoxOpensForEachAllowedBrowserAndNobodyElse(t *testing.T) {
	sealTestHome(t)
	a, apub := sealTestBrowser(t, 0x22)
	b, bpub := sealTestBrowser(t, 0x33)
	c, _ := sealTestBrowser(t, 0x44)
	s := newSealerFor("agent_seal01", []string{apub, bpub})
	if s == nil {
		t.Fatal("no sealer for two browsers")
	}
	x := s.box(sealedEntry{AgentLabel: "build box", PublicIPv4: "203.0.113.7"})
	if x == nil || x.V != 1 || len(x.W) != 2 {
		t.Fatalf("box: %+v", x)
	}
	if strings.Contains(string(dump(x)), "build box") {
		t.Fatal("the name is readable in the envelope")
	}
	for _, k := range []*ecdh.PrivateKey{a, b} {
		var got sealedEntry
		sealTestOpen(t, k, "agent_seal01", x, &got)
		if got.AgentLabel != "build box" || got.PublicIPv4 != "203.0.113.7" {
			t.Fatalf("opened: %+v", got)
		}
	}
	mine := econKeyPrefix + hex.EncodeToString(c.PublicKey().Bytes())
	if _, ok := x.W[sealFingerprint(mine)]; ok {
		t.Fatal("a browser that is not allowed has a wrap")
	}
	if newSealerFor("agent_seal01", nil) != nil {
		t.Fatal("a sealer with nobody to seal for")
	}
}

func TestTheDataKeyIsReplacedWhenABrowserIsTakenOff(t *testing.T) {
	sealTestHome(t)
	_, apub := sealTestBrowser(t, 0x22)
	_, bpub := sealTestBrowser(t, 0x33)
	one := newSealerFor("agent_seal02", []string{apub})
	two := newSealerFor("agent_seal02", []string{apub, bpub})
	if one == nil || two == nil || one.kid != two.kid {
		t.Fatalf("adding a browser changed the data key: %v %v", one, two)
	}
	again := newSealerFor("agent_seal02", []string{apub, bpub})
	if again.kid != two.kid || again.w[sealFingerprint(apub)] != two.w[sealFingerprint(apub)] {
		t.Fatal("the same browsers got a different key or wrap")
	}
	less := newSealerFor("agent_seal02", []string{bpub})
	if less == nil || less.kid == two.kid {
		t.Fatal("taking a browser off kept the data key")
	}
	if _, ok := less.w[sealFingerprint(apub)]; ok {
		t.Fatal("the browser taken off still has a wrap")
	}
}

func TestReadingsAreKeptUnlessTheFileSaysOff(t *testing.T) {
	sealTestHome(t)
	if !relayStore() {
		t.Fatal("a machine with no file stopped reporting")
	}
	if err := setRelayStore(false); err != nil {
		t.Fatal(err)
	}
	if relayStore() || relayStoreWord() != "off" {
		t.Fatal("off did not take")
	}
	if r := runStore("c1", "on"); r.Error != "" || r.Out != "on" || !relayStore() {
		t.Fatalf("store on: %+v", r)
	}
	if r := runStore("c2", "maybe"); r.Error != "bad-target" {
		t.Fatalf("a bad target: %+v", r)
	}
	b, _ := os.ReadFile(filepath.Join(configDir(), relayStoreFile))
	if strings.TrimSpace(string(b)) != "on" {
		t.Fatalf("file: %q", b)
	}
}

func TestTheRelaysWordOnSealingIsKept(t *testing.T) {
	sealTestHome(t)
	sealHint.mu.Lock()
	sealHint.loaded, sealHint.seal, sealHint.alerts = false, false, false
	sealHint.mu.Unlock()
	yes, no := true, false
	if relaySeals() {
		t.Fatal("sealing before the relay said so")
	}
	noteSealHint(true, &yes, &yes)
	if !relaySeals() || !relayAlerts() {
		t.Fatal("the relay's yes was not taken")
	}
	// An answer that cannot be read keeps sealing and withdraws the facts.
	noteSealHint(false, nil, nil)
	if !relaySeals() || relayAlerts() {
		t.Fatal("an unreadable answer changed sealing, or kept the alert facts")
	}
	sealHint.mu.Lock()
	sealHint.loaded, sealHint.seal = false, false
	sealHint.mu.Unlock()
	if !relaySeals() {
		t.Fatal("the word was not on file after a restart")
	}
	noteSealHint(true, &no, nil)
	if relaySeals() {
		t.Fatal("the relay's no was not taken")
	}
}

func TestWhatAPushIsMadeOf(t *testing.T) {
	sealTestHome(t)
	_, apub := sealTestBrowser(t, 0x22)
	browser, _ := sealTestBrowser(t, 0x22)
	box := newSealerFor("agent_seal03", []string{apub})
	pct := 91.0
	snap := Snapshot{AgentID: "agent_seal03", AgentLabel: "build box", PublicIPv4: "203.0.113.7", Signed: true,
		Providers: []Provider{{ID: "claude", Name: "Claude", OK: true, Account: "someone@example.com"}},
		System:    &System{OK: true, DiskUsedPercent: &pct},
		TilesBad:  []TileAlert{{ID: "t1", Name: "queue", Text: "stuck"}}}
	const addr = "tcTESTADDR"
	text := func(v any) string { return string(dump(v)) }

	// Readings kept, nobody to seal for: exactly what went before.
	if _, ok := pushShape(snap, false, "", true, nil, true).(Snapshot); !ok {
		t.Fatal("a machine with no tunnel and no sealer did not send its reading")
	}
	legacy := text(pushShape(snap, false, addr, true, nil, true))
	for _, want := range []string{`"beacon":true`, `"agent_name":"build box"`, `"public_ipv4":"203.0.113.7"`, `"tiles_bad"`, `"st":"on"`} {
		if !strings.Contains(legacy, want) {
			t.Fatalf("the unsealed beacon lost %s: %s", want, legacy)
		}
	}

	// Readings not kept, nobody to seal for: the entry, and nothing of the machine's.
	bare := text(pushShape(snap, false, "", false, nil, true))
	for _, not := range []string{"build box", "203.0.113.7", "claude", "queue", `"x"`, `"alert"`, `"hist"`} {
		if strings.Contains(bare, not) {
			t.Fatalf("readings are off and the push says %s: %s", not, bare)
		}
	}
	for _, want := range []string{`"beacon":true`, `"st":"off"`, `"agent_id":"agent_seal03"`, `"sgn":true`} {
		if !strings.Contains(bare, want) {
			t.Fatalf("the bare entry lost %s: %s", want, bare)
		}
	}

	// Sealed, tunnel up, readings not kept: the name is in the box, no history.
	entry := pushShape(snap, false, addr, false, box, false).(Beacon)
	et := text(entry)
	for _, not := range []string{"build box", "203.0.113.7", `"hx"`, `"alert"`, "queue"} {
		if strings.Contains(et, not) {
			t.Fatalf("a sealed entry says %s: %s", not, et)
		}
	}
	if !entry.Beacon || entry.Sealed || entry.X == nil || entry.DirectAddr != addr || entry.Store != "off" {
		t.Fatalf("sealed entry: %s", et)
	}
	var opened sealedEntry
	sealTestOpen(t, browser, "agent_seal03", entry.X, &opened)
	if opened.AgentLabel != "build box" || opened.PublicIPv4 != "203.0.113.7" {
		t.Fatalf("the entry's box: %+v", opened)
	}

	// Sealed, no tunnel, readings kept: the reading is in the box and holds a seat.
	seat := pushShape(snap, false, "", true, box, false).(Beacon)
	st := text(seat)
	for _, not := range []string{"build box", "someone@example.com", "claude", "queue", `"alert"`, `"beacon":true`} {
		if strings.Contains(st, not) {
			t.Fatalf("a sealed reading says %s: %s", not, st)
		}
	}
	if seat.Beacon || !seat.Sealed || seat.X == nil || seat.Store != "on" {
		t.Fatalf("sealed reading: %s", st)
	}
	var reading Snapshot
	sealTestOpen(t, browser, "agent_seal03", seat.X, &reading)
	if reading.AgentLabel != "build box" || len(reading.Providers) != 1 || reading.Providers[0].Account != "someone@example.com" {
		t.Fatalf("the reading's box: %+v", reading)
	}

	// The alert facts go only when the relay says somebody has notifications on.
	alerted := pushShape(snap, false, "", true, box, true).(Beacon)
	if alerted.Alert == nil || alerted.Alert.AgentLabel != "build box" || len(alerted.Alert.TilesBad) != 1 ||
		len(alerted.Alert.Providers) != 1 || alerted.Alert.System == nil || *alerted.Alert.System.DiskUsedPercent != 91 {
		t.Fatalf("alert facts of a sealed reading: %s", text(alerted))
	}
	onRoad := pushShape(snap, false, addr, true, box, true).(Beacon)
	if onRoad.Alert == nil || len(onRoad.Alert.Providers) != 0 || onRoad.Alert.System != nil || len(onRoad.Alert.TilesBad) != 1 {
		t.Fatalf("alert facts of a sealed entry: %s", text(onRoad))
	}
}

// A box made here once, with fixed keys, that infra/monitor-direct-unit.mjs
// opens with the page's half (monitor-direct.js sealOpen): if the two
// derivations part, one of the two tests stops opening it. SEAL_PRINT=1
// prints a new one.
const (
	sealVecAgent = "agent_testmachine01"
	sealVecBox   = `{"hx":[[1797465600,"Nw3yJHE5NcYItwpoJ4nLlZCXewOkgxrJpoMyqzRw80Yh3G1sV+cADxzoaFoFDKz+73EWmrk="]],"x":{"v":1,"kid":"f245be46","k":"nodekey:7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13","w":{"65cf5c9b1de5d41f":"KhqGCZNuZPGEJDeVJ+vr14nGX3WBgLSAz34BwWY+BmkkYt2dbLuVLATCDpxONMGc3UfNFJhlLVtGk1n6"},"c":"5al7qWM9LGVQwDoa7b2o7A1moxgRPEt159+5UC2s8nK7MrL2vkwThRYDcAjyI2xu2boWv6WTjLhP0i4zWj+D03HjiC42kz3gdUNMcCa5rLh2P3yY97w="}}`
)

func TestTheSealedVectorOpens(t *testing.T) {
	browser, bpub := sealTestBrowser(t, 0x22)
	if os.Getenv("SEAL_PRINT") != "" {
		sealTestHome(t)
		dir := configDir()
		if err := os.WriteFile(filepath.Join(dir, econKeyFile), []byte(econMachinePrivHex+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		s := newSealerFor(sealVecAgent, []string{bpub})
		x := s.box(sealedEntry{AgentLabel: "build box 中", PublicIPv4: "203.0.113.7"})
		rows := s.rows([]histRow{{int64(1797465600), 12.5, 40, nil}})
		t.Logf("VECTOR %s", dump(map[string]any{"x": x, "hx": rows}))
		return
	}
	var v struct {
		X  *sealBox `json:"x"`
		Hx [][]any  `json:"hx"`
	}
	if err := json.Unmarshal([]byte(sealVecBox), &v); err != nil || v.X == nil {
		t.Fatalf("vector: %v", err)
	}
	if v.X.K != econMachinePub {
		t.Fatalf("the vector's machine key: %s", v.X.K)
	}
	var got sealedEntry
	sealTestOpen(t, browser, sealVecAgent, v.X, &got)
	if got.AgentLabel != "build box 中" || got.PublicIPv4 != "203.0.113.7" {
		t.Fatalf("vector: %+v", got)
	}
}
