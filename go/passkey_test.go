package main

// What an enrolment is being asked to stop.
//
// The account's server chooses the challenge every time somebody signs in
// with a passkey, holds every passkey's public key and carries every command.
// So the cases worth having are the ones it could try: present an assertion
// made for signing in, move an enrolment to another key, enrol under a
// passkey this machine never pinned, or bring back a key that was removed.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func passkeyHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	setHome(t, home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	if err := os.MkdirAll(filepath.Dir(trustedKeysPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	// A mailbox switch on, as on any machine that collects commands.
	if err := setConsole(true); err != nil {
		t.Fatal(err)
	}
}

type testPasskey struct {
	line string
	sign func(digest []byte) []byte
}

func newP256Passkey(t *testing.T, curve elliptic.Curve) testPasskey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return testPasskey{
		line: "es256:" + base64.StdEncoding.EncodeToString(der),
		sign: func(d []byte) []byte {
			sig, err := ecdsa.SignASN1(rand.Reader, priv, d)
			if err != nil {
				t.Fatal(err)
			}
			return sig
		},
	}
}

func newRSAPasskey(t *testing.T, bits int) testPasskey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return testPasskey{
		line: "rs256:" + base64.StdEncoding.EncodeToString(der),
		sign: func(d []byte) []byte {
			sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, d)
			if err != nil {
				t.Fatal(err)
			}
			return sig
		},
	}
}

// What a browser and an authenticator produce, with every part a test may
// want to get wrong left open.
type assertion struct {
	rp          string
	flags       byte
	typ         string
	origin      string
	crossOrigin bool
	topOrigin   string // "": not named, as Safari leaves it
	challenge   []byte // nil: the enrolment's own
}

func goodAssertion() assertion {
	return assertion{rp: passkeyRPID, flags: 0x05, typ: "webauthn.get", origin: passkeyOrigins[0]}
}

func enrollWith(t *testing.T, p testPasskey, sk ed25519.PublicKey, label string, a assertion) enrollCert {
	t.Helper()
	c := enrollCert{V: 1, SK: base64.StdEncoding.EncodeToString(sk), IAT: time.Now().Unix(), Label: label}
	ch := a.challenge
	if ch == nil {
		ch = enrollChallenge(c)
	}
	fields := map[string]any{
		"type": a.typ, "challenge": base64.RawURLEncoding.EncodeToString(ch),
		"origin": a.origin, "crossOrigin": a.crossOrigin,
	}
	if a.topOrigin != "" {
		fields["topOrigin"] = a.topOrigin
	}
	cd, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte(a.rp))
	ad := append(append([]byte{}, rp[:]...), a.flags, 0, 0, 0, 7)
	cdh := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	c.AD = base64.StdEncoding.EncodeToString(ad)
	c.CD = base64.StdEncoding.EncodeToString(cd)
	c.Sig = base64.StdEncoding.EncodeToString(p.sign(digest[:]))
	return c
}

func enrollCmd(t *testing.T, id string, cert enrollCert, priv ed25519.PrivateKey, agent string) consoleCmd {
	t.Helper()
	text, err := json.Marshal(cert)
	if err != nil {
		t.Fatal(err)
	}
	return signedCmd(t, priv, agent, consoleCmd{ID: id, Kind: "enroll", Cmd: string(text)})
}

func TestAnEnrolmentPinsTheBrowsersKey(t *testing.T) {
	passkeyHome(t)
	agent := agentID()
	for _, p := range []testPasskey{newP256Passkey(t, elliptic.P256()), newRSAPasskey(t, 2048)} {
		if err := pinPasskey(p.line); err != nil {
			t.Fatal(err)
		}
		pub, priv, _ := ed25519.GenerateKey(nil)
		c := enrollCmd(t, "e-"+p.line[:5], enrollWith(t, p, pub, "Chrome on a laptop", goodAssertion()), priv, agent)
		if why := admitCommand(c, agent, time.Now()); why != "" {
			t.Fatalf("%s: a good enrolment was refused: %s", p.line[:5], why)
		}
		if res, _ := runCommand(c); res.Error != "" || res.Code != 0 {
			t.Fatalf("%s: enrol did not run: %+v", p.line[:5], res)
		}
		if !trustsKey(pub) {
			t.Fatalf("%s: the browser's key is not pinned after its enrolment", p.line[:5])
		}
		// From here it is a pinned key like any other.
		next := signedCmd(t, priv, agent, consoleCmd{ID: "n-" + p.line[:5], Kind: "rename", Cmd: "box"})
		if why := admitCommand(next, agent, time.Now()); why != "" {
			t.Errorf("%s: the enrolled key's command was refused: %s", p.line[:5], why)
		}
		pk, _ := parsePasskey(p.line)
		if got, _ := keysVouchedBy(pk.fp); len(got) != 1 || !got[0].Equal(pub) {
			t.Errorf("%s: the key's line does not name the passkey that vouched for it", p.line[:5])
		}
	}
	// Twice is not two lines.
	body, _ := os.ReadFile(trustedKeysPath())
	if n := strings.Count(string(body), "\n"); n != 2 {
		t.Errorf("trusted-keys holds %d lines, want 2:\n%s", n, body)
	}
}

// The page that asks the passkey makes this hash for itself
// (functions/_lib/approve-page.js); infra/approve-host-unit.mjs holds the
// page to the same value. A change to either side fails one of the two.
func TestTheEnrolmentChallengeIsWhatThePageSigns(t *testing.T) {
	sk := make([]byte, 32)
	for i := range sk {
		sk[i] = 7
	}
	c := enrollCert{SK: base64.StdEncoding.EncodeToString(sk), IAT: 1796380000, Label: "Chrome · macOS"}
	const want = "abd2243d567c89aa60e90d36e254261fad24ac9588d94004a9f0b2163a9c033e"
	if got := hex.EncodeToString(enrollChallenge(c)); got != want {
		t.Errorf("the challenge is %s, and the page signs %s", got, want)
	}
}

// What Chrome really writes when the button is pressed in the Dashboard's
// frame (testdata/browser-enrolment.json, made by
// infra/approve-enrol-e2e.mjs against the page as served): the helper takes
// it, for the key it names and under the passkey that signed it, and not
// under another passkey or for another key.
func TestAnEnrolmentARealBrowserMade(t *testing.T) {
	aRealEnrolment(t, "browser-enrolment.json")
}

// The same from the page opened on top, with nothing around it, as the
// SUB&SUB app opens it in the system's sign-in sheet
// (testdata/browser-enrolment-alone.json, made by
// infra/approve-alone-e2e.mjs against the page as served).
func TestAnEnrolmentMadeOnThePageAlone(t *testing.T) {
	aRealEnrolment(t, "browser-enrolment-alone.json")
}

func aRealEnrolment(t *testing.T, file string) {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Made    int64  `json:"made"`
		Passkey string `json:"passkey"`
		SK      string `json:"sk"`
		Cert    string `json:"cert"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	p, ok := parsePasskey(v.Passkey)
	if !ok {
		t.Fatal("the passkey in the file is not one")
	}
	cert, ok := parseEnrollCert(v.Cert)
	if !ok {
		t.Fatal("the enrolment in the file does not parse")
	}
	now := time.Unix(v.Made, 0).Add(time.Hour)
	sk, via, why := checkEnroll(cert, []passkey{p}, now)
	if why != "" {
		t.Fatalf("a real browser's enrolment is refused: %s", why)
	}
	if base64.StdEncoding.EncodeToString(sk) != v.SK || via.fp != p.fp {
		t.Errorf("enrolled %s under %s", base64.StdEncoding.EncodeToString(sk), via.fp)
	}
	other, ok := parsePasskey(newP256Passkey(t, elliptic.P256()).line)
	if !ok {
		t.Fatal("a passkey made here is not one")
	}
	if _, _, why := checkEnroll(cert, []passkey{other}, now); why == "" {
		t.Error("taken under a passkey that did not sign it")
	}
	moved := cert
	moved.SK = base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, _, why := checkEnroll(moved, []passkey{p}, now); why == "" {
		t.Error("taken for a key it was not made for")
	}
	relabelled := cert
	relabelled.Label = "Safari · iOS"
	if _, _, why := checkEnroll(relabelled, []passkey{p}, now); why == "" {
		t.Error("taken with a label it was not made with")
	}
}

// An account's old shared key is put down, not chased off: a vouched key
// removes it with "keep", and the terminals it opened are left running. A
// plain removal, by command or at the keyboard, takes that word back.
func TestAKeyPutDownKeepsItsTerminals(t *testing.T) {
	passkeyHome(t)
	agent := agentID()
	p := newP256Passkey(t, elliptic.P256())
	oldPub, oldPriv, _ := ed25519.GenerateKey(nil)
	if err := trustKey(b64(oldPub)); err != nil {
		t.Fatal(err)
	}
	if err := pinPasskey(p.line); err != nil {
		t.Fatal(err)
	}
	mgrPub, mgrPriv := enrolled(t, p, "kk0")
	// Only a vouched key may, as for any removal; and the word is one word.
	bad := signedCmd(t, oldPriv, agent, consoleCmd{ID: "k1", Kind: "untrust", Target: b64(mgrPub), Cmd: "keep"})
	if res, _ := runCommand(bad); res.Error != "not-vouched" || sessionsKept(mgrPub) || !trustsKey(mgrPub) {
		t.Fatalf("the install line's key put a browser's key down: %+v", res)
	}
	odd := signedCmd(t, mgrPriv, agent, consoleCmd{ID: "k2", Kind: "untrust", Target: b64(oldPub), Cmd: "keep "})
	if res, _ := runCommand(odd); res.Error != "bad-key" || !trustsKey(oldPub) || sessionsKept(oldPub) {
		t.Fatalf("a word that is not the word: %+v", res)
	}
	// A portable copy it signed holds it here; revoked, it goes.
	cf := newCloneFixture(t, false)
	cert := cf.cert("00000000000000c1", time.Now().Add(-time.Minute), time.Now().Add(time.Hour), "*", "sh,pty", oldPriv)
	if _, why := enrollClone(certText(cert), agent, time.Now()); why != "" {
		t.Fatalf("enrolling a copy: %s", why)
	}
	held := signedCmd(t, mgrPriv, agent, consoleCmd{ID: "k2b", Kind: "untrust", Target: b64(oldPub), Cmd: "keep"})
	if res, _ := runCommand(held); res.Error != "has-copies" || !trustsKey(oldPub) || keyRevoked(oldPub) {
		t.Fatalf("with a copy it signed still good: %+v", res)
	}
	if _, err := revokeClone(cert.ID, agent, time.Now()); err != nil {
		t.Fatal(err)
	}
	down := signedCmd(t, mgrPriv, agent, consoleCmd{ID: "k3", Kind: "untrust", Target: b64(oldPub), Cmd: "keep"})
	if res, _ := runCommand(down); res.Error != "" {
		t.Fatalf("putting the old key down: %+v", res)
	}
	if trustsKey(oldPub) || !keyRevoked(oldPub) || !sessionsKept(oldPub) || sessionsKept(mgrPub) || !trustsKey(mgrPub) {
		t.Errorf("after it: pinned %v, stone %v, kept %v", trustsKey(oldPub), keyRevoked(oldPub), sessionsKept(oldPub))
	}
	// It signs nothing now.
	sh := signedCmd(t, oldPriv, agent, consoleCmd{ID: "k4", Kind: "rename", Target: "x"})
	if why := admitCommand(sh, agent, time.Now()); why != "bad-signature" {
		t.Errorf("a command signed by the key put down: %q, want bad-signature", why)
	}
	// The console does not bring it back, and pins a key never removed here.
	t.Setenv(consoleChildEnv, "1")
	if !trustFromConsoleRefused(b64(oldPub)) || trustFromConsoleRefused(b64(mgrPub)) {
		t.Errorf("from the console: removed key refused %v, another refused %v", trustFromConsoleRefused(b64(oldPub)), trustFromConsoleRefused(b64(mgrPub)))
	}
	t.Setenv(consoleChildEnv, "")
	// A console from before the variable was renamed sets only the old one.
	t.Setenv(consoleChildEnvOld, "1")
	if !trustFromConsoleRefused(b64(oldPub)) {
		t.Error("from a console that sets the variable's earlier name the removed key came back")
	}
	t.Setenv(consoleChildEnvOld, "")
	if trustFromConsoleRefused(b64(oldPub)) {
		t.Error("at the keyboard the removed key is refused")
	}
	// Brought back at the keyboard and removed there: the word goes too.
	if err := trustKey(b64(oldPub)); err != nil {
		t.Fatal(err)
	}
	if err := untrustKey(b64(oldPub)); err != nil {
		t.Fatal(err)
	}
	if sessionsKept(oldPub) {
		t.Error("a plain removal left the word that keeps the key's terminals")
	}
	if _, err := os.Stat(keysKeptPath()); !os.IsNotExist(err) {
		t.Errorf("the list of one is left behind: %v", err)
	}
}

// The dashboard's hand-over to a machine that holds no passkey: pinned as
// the keyboard pins one, except that what somebody removed here is not
// brought back by it.
func TestAPasskeyOfferedDoesNotBringBackOneRemovedHere(t *testing.T) {
	passkeyHome(t)
	a, b := newP256Passkey(t, elliptic.P256()), newP256Passkey(t, elliptic.P256())
	pa, _ := parsePasskey(a.line)
	pb, _ := parsePasskey(b.line)
	if code := runPasskeyCLI([]string{"offer", a.line}); code != 0 || len(loadPasskeys()) != 1 {
		t.Fatalf("offered to a machine with none: code %d, %d pinned", code, len(loadPasskeys()))
	}
	if code := runPasskeyCLI([]string{"offer", a.line}); code != 0 || len(loadPasskeys()) != 1 {
		t.Errorf("offered again: code %d, %d pinned", code, len(loadPasskeys()))
	}
	if code := runPasskeyCLI([]string{"remove", pa.fp}); code != 0 || len(loadPasskeys()) != 0 {
		t.Fatalf("removed: code %d, %d pinned", code, len(loadPasskeys()))
	}
	if code := runPasskeyCLI([]string{"offer", a.line}); code != 3 || len(loadPasskeys()) != 0 {
		t.Errorf("offered after it was removed here: code %d, %d pinned", code, len(loadPasskeys()))
	}
	// Another passkey offered beside it is pinned; the removed one is not.
	if code := runPasskeyCLI([]string{"offer", a.line, b.line}); code != 0 {
		t.Errorf("offered with another: code %d", code)
	}
	if ps := loadPasskeys(); len(ps) != 1 || ps[0].fp != pb.fp {
		t.Errorf("pinned %v, want only the one not removed", ps)
	}
	// The keyboard's 'add' is what brings it back.
	if code := runPasskeyCLI([]string{"add", a.line}); code != 0 || len(loadPasskeys()) != 2 {
		t.Errorf("added at the keyboard: code %d, %d pinned", code, len(loadPasskeys()))
	}
	// What was removed here cannot be read: nothing is pinned, and the answer
	// is the one that is asked again, not the refusal that is final.
	c := newP256Passkey(t, elliptic.P256())
	if err := os.WriteFile(keysRevokedPath(), make([]byte, keysRevokedMax+1), 0o600); err != nil {
		t.Fatal(err)
	}
	before := len(loadPasskeys())
	if code := runPasskeyCLI([]string{"offer", c.line}); code != 1 || len(loadPasskeys()) != before {
		t.Errorf("offered with the removals unreadable: code %d, %d pinned (were %d)", code, len(loadPasskeys()), before)
	}
	for _, bad := range [][]string{{"offer"}, {"offer", "es256:AAAA"}, {"offer", a.line + " x"}, {"offer", a.line, "rm -rf /"}} {
		if code := runPasskeyCLI(bad); code != 2 {
			t.Errorf("%q: code %d, want 2", bad, code)
		}
	}
}

// A machine on the tunnel sends the relay a beacon in place of its reading:
// the passkeys and keys are named there too, a list even when empty.
func TestTheBeaconNamesPasskeysAndKeys(t *testing.T) {
	got := string(relayBody(Beacon{Beacon: true, Passkeys: []string{}, TrustedKeys: []string{"0123456789abcdef"}}))
	if !strings.Contains(got, "\"pk\":[]") || !strings.Contains(got, "\"tk\":[\"0123456789abcdef\"]") {
		t.Errorf("the beacon says %s", got)
	}
}

// The button is the other host's page in the Dashboard's frame. A browser
// that names the page on top must name the Dashboard; one that names none
// (Safari) is taken, as is the page opened on its own.
func TestAnEnrolmentMadeInTheDashboardsFrame(t *testing.T) {
	passkeyHome(t)
	p := newP256Passkey(t, elliptic.P256())
	pk, ok := parsePasskey(p.line)
	if !ok {
		t.Fatal("the test's passkey does not parse")
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	for _, tc := range []struct {
		name        string
		crossOrigin bool
		topOrigin   string
		want        string
	}{
		{"in the Dashboard's frame, the Dashboard named", true, "https://dashboard.subnsub.com", ""},
		{"in a frame, the page on top not named", true, "", ""},
		{"as a page of its own", false, "", ""},
		{"in a frame under another site", true, "https://example.com", "bad-enroll"},
		{"in a frame under a look-alike of the Dashboard", true, "https://dashboard.subnsub.com.example", "bad-enroll"},
		{"in a frame under the enrolment host itself", true, "https://approve.subnsub.com", "bad-enroll"},
		{"another site named on top though the browser says it is no frame", false, "https://example.com", "bad-enroll"},
	} {
		a := goodAssertion()
		a.crossOrigin, a.topOrigin = tc.crossOrigin, tc.topOrigin
		sk, _, why := checkEnroll(enrollWith(t, p, pub, "", a), []passkey{pk}, time.Now())
		if why != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, why, tc.want)
		}
		if tc.want == "" && !sk.Equal(pub) {
			t.Errorf("%s: the enrolment did not give back the browser's key", tc.name)
		}
	}
}

func TestAnEnrolmentRefusesWhatAServerCouldTry(t *testing.T) {
	passkeyHome(t)
	agent := agentID()
	pinned := newP256Passkey(t, elliptic.P256())
	stranger := newP256Passkey(t, elliptic.P256())
	if err := pinPasskey(pinned.line); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	otherPub, otherPriv, _ := ed25519.GenerateKey(nil)
	serverChosen := sha256.Sum256([]byte("a challenge the server picked for signing in"))

	mod := func(f func(*assertion)) assertion { a := goodAssertion(); f(&a); return a }
	n := 0
	cmd := func(cert enrollCert, by ed25519.PrivateKey) consoleCmd {
		n++
		return enrollCmd(t, "x"+string(rune('a'+n)), cert, by, agent)
	}
	relabelled := enrollWith(t, pinned, pub, "mine", goodAssertion())
	relabelled.Label = "theirs"
	moved := enrollWith(t, pinned, pub, "", goodAssertion())
	moved.SK = base64.StdEncoding.EncodeToString(otherPub)
	future := enrollWith(t, pinned, pub, "", goodAssertion())
	future.IAT += 3600
	unsigned := cmd(enrollWith(t, pinned, pub, "", goodAssertion()), priv)
	unsigned.Sig = ""

	for _, tc := range []struct {
		name string
		c    consoleCmd
		want string
	}{
		{"an assertion made for signing in, whose challenge the server chose",
			cmd(enrollWith(t, pinned, pub, "", mod(func(a *assertion) { a.challenge = serverChosen[:] })), priv), "bad-enroll"},
		{"an enrolment moved to another key",
			cmd(moved, otherPriv), "bad-enroll"},
		{"a label changed after the passkey signed",
			cmd(relabelled, priv), "bad-enroll"},
		{"an assertion made on the sign-in page",
			cmd(enrollWith(t, pinned, pub, "", mod(func(a *assertion) { a.origin = "https://www.subnsub.com" })), priv), "bad-enroll"},
		{"an assertion made on the Dashboard, where signing in signs what the server sends",
			cmd(enrollWith(t, pinned, pub, "", mod(func(a *assertion) { a.origin = "https://dashboard.subnsub.com" })), priv), "bad-enroll"},
		{"an assertion made on a look-alike page",
			cmd(enrollWith(t, pinned, pub, "", mod(func(a *assertion) { a.origin = "https://approve.subnsub.com.example" })), priv), "bad-enroll"},
		{"an assertion made in a frame another site put the button in",
			cmd(enrollWith(t, pinned, pub, "", mod(func(a *assertion) { a.crossOrigin = true; a.topOrigin = "https://example.com" })), priv), "bad-enroll"},
		{"an assertion made in a frame on the sign-in pages",
			cmd(enrollWith(t, pinned, pub, "", mod(func(a *assertion) { a.crossOrigin = true; a.topOrigin = "https://www.subnsub.com" })), priv), "bad-enroll"},
		{"a registration, not an assertion",
			cmd(enrollWith(t, pinned, pub, "", mod(func(a *assertion) { a.typ = "webauthn.create" })), priv), "bad-enroll"},
		{"a passkey of another relying party",
			cmd(enrollWith(t, pinned, pub, "", mod(func(a *assertion) { a.rp = "example.com" })), priv), "bad-enroll"},
		{"nobody verified at the authenticator",
			cmd(enrollWith(t, pinned, pub, "", mod(func(a *assertion) { a.flags = 0x01 })), priv), "bad-enroll"},
		{"nobody present at the authenticator",
			cmd(enrollWith(t, pinned, pub, "", mod(func(a *assertion) { a.flags = 0x04 })), priv), "bad-enroll"},
		{"an enrolment dated ahead of this machine's clock",
			cmd(future, priv), "bad-enroll"},
		{"a passkey this machine never pinned",
			cmd(enrollWith(t, stranger, pub, "", goodAssertion()), priv), "enroll-untrusted"},
		{"somebody else presenting a browser's enrolment",
			cmd(enrollWith(t, pinned, pub, "", goodAssertion()), otherPriv), "bad-signature"},
		{"an enrolment in a command nobody signed",
			unsigned, "unsigned"},
		{"not an enrolment at all",
			signedCmd(t, priv, agent, consoleCmd{ID: "junk", Kind: "enroll", Cmd: "{\"v\":1}"}), "bad-enroll"},
	} {
		if why := admitCommand(tc.c, agent, time.Now()); why != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, why, tc.want)
		}
		// And run without the verdict, a bad enrolment still pins nothing.
		// (The two the command's own signature stops hold a good one.)
		if tc.want == "bad-signature" || tc.want == "unsigned" {
			continue
		}
		if res, _ := runCommand(tc.c); res.Error == "" {
			t.Errorf("%s: ran, and reported no error", tc.name)
		}
	}
	if trustsKey(pub) || trustsKey(otherPub) || loadTrust().sealed {
		t.Errorf("a refused enrolment pinned a key")
	}

	// With no passkey pinned there is nothing to vouch.
	if _, err := unpinPasskey(keyFingerprintOfLine(t, pinned.line)); err != nil {
		t.Fatal(err)
	}
	c := cmd(enrollWith(t, pinned, pub, "", goodAssertion()), priv)
	if why := admitCommand(c, agent, time.Now()); why != "no-passkey" {
		t.Errorf("no passkey pinned: %q, want no-passkey", why)
	}
}

// enrolled pins a passkey at this machine and enrols a fresh browser key
// under it: a key that may manage the machine's trust.
func enrolled(t *testing.T, p testPasskey, id string) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	c := enrollCmd(t, id, enrollWith(t, p, pub, "", goodAssertion()), priv, agentID())
	if why := admitCommand(c, agentID(), time.Now()); why != "" {
		t.Fatalf("enrol %s refused: %s", id, why)
	}
	if res, _ := runCommand(c); res.Error != "" {
		t.Fatalf("enrol %s: %+v", id, res)
	}
	return pub, priv
}

func b64(k ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(k) }

func TestARemovedKeyIsNotEnrolledAgain(t *testing.T) {
	passkeyHome(t)
	agent := agentID()
	p := newP256Passkey(t, elliptic.P256())
	if err := pinPasskey(p.line); err != nil {
		t.Fatal(err)
	}
	keeperPub, keeperPriv := enrolled(t, p, "k0")
	pub, priv, _ := ed25519.GenerateKey(nil)
	cert := enrollWith(t, p, pub, "a phone", goodAssertion())
	if res, _ := runCommand(enrollCmd(t, "e1", cert, priv, agent)); res.Error != "" {
		t.Fatalf("enrol: %+v", res)
	}

	// Another vouched key removes it.
	un := signedCmd(t, keeperPriv, agent, consoleCmd{ID: "u1", Kind: "untrust", Target: b64(pub)})
	if why := admitCommand(un, agent, time.Now()); why != "" {
		t.Fatalf("untrust refused: %s", why)
	}
	if res, _ := runCommand(un); res.Error != "" {
		t.Fatalf("untrust: %+v", res)
	}
	if trustsKey(pub) {
		t.Fatal("the key is still pinned after untrust")
	}
	// The same enrolment, presented again by the browser that holds the key.
	again := enrollCmd(t, "e2", cert, priv, agent)
	if why := admitCommand(again, agent, time.Now()); why != "key-revoked" {
		t.Errorf("the removed key's enrolment: %q, want key-revoked", why)
	}
	if res, _ := runCommand(again); res.Error != "key-revoked" || trustsKey(pub) {
		t.Errorf("the removed key came back: %+v", res)
	}
	// A new enrolment for the same key fares no better: the stone is the key's.
	if why := admitCommand(enrollCmd(t, "e3", enrollWith(t, p, pub, "", goodAssertion()), priv, agent), agent, time.Now()); why != "key-revoked" {
		t.Errorf("a fresh enrolment of the removed key: %q, want key-revoked", why)
	}
	// A line written for it all the same — an enrolment that crossed the
	// removal on its way — does not count.
	if err := appendTrustedKey(b64(pub) + " passkey=" + keyFingerprintOfLine(t, p.line)); err != nil {
		t.Fatal(err)
	}
	if trustsKey(pub) {
		t.Errorf("a vouched line counted for a key with a stone")
	}
	// The keyboard brings it back.
	if err := trustKey(b64(pub)); err != nil {
		t.Fatal(err)
	}
	if !trustsKey(pub) || keyRevoked(pub) {
		t.Errorf("trust at the keyboard did not bring the key back")
	}

	// The last key is not removed over the network.
	if err := untrustKey(b64(pub)); err != nil {
		t.Fatal(err)
	}
	last := signedCmd(t, keeperPriv, agent, consoleCmd{ID: "u2", Kind: "untrust", Target: b64(keeperPub)})
	if res, _ := runCommand(last); res.Error != "last-key" || !trustsKey(keeperPub) {
		t.Errorf("removing the last key: %+v", res)
	}

	// A list of removed keys that cannot be read whole removes nothing more
	// and lets nothing in: no removal is acknowledged without its stone.
	if err := os.WriteFile(keysRevokedPath(), []byte(strings.Repeat("x", keysRevokedMax+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := untrustKey(b64(keeperPub)); err == nil {
		t.Errorf("a removal was acknowledged with no stone written")
	}
	fresh, freshPriv, _ := ed25519.GenerateKey(nil)
	if why := admitCommand(enrollCmd(t, "e4", enrollWith(t, p, fresh, "", goodAssertion()), freshPriv, agent), agent, time.Now()); why != "key-revoked" {
		t.Errorf("an enrolment with the list unreadable: %q, want key-revoked", why)
	}
}

func keyFingerprintOfLine(t *testing.T, line string) string {
	t.Helper()
	pk, ok := parsePasskey(line)
	if !ok {
		t.Fatal("the test's own passkey does not parse")
	}
	return pk.fp
}

// A key pinned by the install line alone may be one the account's server
// holds as well (every account older than passkey.go has such a key). It
// commands as it always did; it must not be able to make itself permanent.
func TestOnlyAVouchedKeyManagesTrust(t *testing.T) {
	passkeyHome(t)
	agent := agentID()
	p := newP256Passkey(t, elliptic.P256())
	fp := keyFingerprintOfLine(t, p.line)
	barePub, barePriv, _ := ed25519.GenerateKey(nil)

	// Nothing pinned: an unsigned command passes the verdict, as every
	// closed-form command does there, and still manages nothing.
	open := consoleCmd{ID: "p0", Kind: "passkey", Target: "add", Cmd: p.line}
	if why := admitCommand(open, agent, time.Now()); why != "" {
		t.Fatalf("an unpinned machine refused an unsigned command at the verdict: %s", why)
	}
	if res, _ := runCommand(open); res.Error != "unpinned" || len(loadPasskeys()) != 0 {
		t.Fatalf("a passkey on an unpinned machine: %+v", res)
	}
	if res, _ := runCommand(consoleCmd{ID: "u0", Kind: "untrust", Target: b64(barePub)}); res.Error != "unpinned" || keyRevoked(barePub) {
		t.Fatalf("an untrust on an unpinned machine: %+v", res)
	}

	if err := trustKey(b64(barePub)); err != nil {
		t.Fatal(err)
	}
	if why := admitCommand(consoleCmd{ID: "p1", Kind: "passkey", Target: "add", Cmd: p.line}, agent, time.Now()); why != "unsigned" {
		t.Errorf("an unsigned passkey command: %q, want unsigned", why)
	}
	// Signed by the install line's key: a good signature, and no authority
	// over trust. The first passkey is never pinned by a command.
	add := signedCmd(t, barePriv, agent, consoleCmd{ID: "p2", Kind: "passkey", Target: "add", Cmd: p.line})
	if why := admitCommand(add, agent, time.Now()); why != "" {
		t.Fatalf("a signed passkey command was refused at the verdict: %s", why)
	}
	if res, _ := runCommand(add); res.Error != "not-vouched" || len(loadPasskeys()) != 0 {
		t.Fatalf("the install line's key pinned a passkey: %+v", res)
	}

	if err := pinPasskey(p.line); err != nil {
		t.Fatal(err)
	}
	mgrPub, mgrPriv := enrolled(t, p, "om0")
	// Nor does it remove a browser's key, or a passkey.
	un := signedCmd(t, barePriv, agent, consoleCmd{ID: "u1", Kind: "untrust", Target: b64(mgrPub)})
	if res, _ := runCommand(un); res.Error != "not-vouched" || !trustsKey(mgrPub) {
		t.Errorf("the install line's key removed a browser: %+v", res)
	}
	drop := signedCmd(t, barePriv, agent, consoleCmd{ID: "p3", Kind: "passkey", Target: "drop", Cmd: fp})
	if res, _ := runCommand(drop); res.Error != "not-vouched" || len(loadPasskeys()) != 1 {
		t.Errorf("the install line's key removed a passkey: %+v", res)
	}
	// The vouched browser removes the install line's key: the migration.
	un = signedCmd(t, mgrPriv, agent, consoleCmd{ID: "u2", Kind: "untrust", Target: b64(barePub)})
	if res, _ := runCommand(un); res.Error != "" || trustsKey(barePub) || !trustsKey(mgrPub) {
		t.Errorf("a vouched key could not remove the install line's key: %+v", res)
	}

	// The install line's key, enrolled by the passkey as well, is one key on
	// two lines. Removing it when it is the only key is still the last key.
	passkeyHome(t)
	agent = agentID()
	if err := pinPasskey(p.line); err != nil {
		t.Fatal(err)
	}
	if err := trustKey(b64(barePub)); err != nil {
		t.Fatal(err)
	}
	c := enrollCmd(t, "e0", enrollWith(t, p, barePub, "", goodAssertion()), barePriv, agent)
	if res, _ := runCommand(c); res.Error != "" {
		t.Fatalf("enrolling a key pinned at the keyboard: %+v", res)
	}
	if body, _ := os.ReadFile(trustedKeysPath()); strings.Count(string(body), "\n") != 2 || !vouchedKey(barePub) {
		t.Fatalf("want the key on a line of each kind:\n%s", body)
	}
	self := signedCmd(t, barePriv, agent, consoleCmd{ID: "u3", Kind: "untrust", Target: b64(barePub)})
	if res, _ := runCommand(self); res.Error != "last-key" || !trustsKey(barePub) {
		t.Errorf("one key on two lines was not the last key: %+v", res)
	}
	// Dropping the passkey leaves the keyboard's line, and so a key.
	drop = signedCmd(t, barePriv, agent, consoleCmd{ID: "p4", Kind: "passkey", Target: "drop", Cmd: fp})
	if res, _ := runCommand(drop); res.Error != "" || !trustsKey(barePub) || keyRevoked(barePub) || vouchedKey(barePub) {
		t.Errorf("dropping the passkey of a key also pinned at the keyboard: %+v", res)
	}
}

func TestDroppingAPasskeyTakesTheKeysItVouchedFor(t *testing.T) {
	passkeyHome(t)
	agent := agentID()
	first := newP256Passkey(t, elliptic.P256())
	second := newP256Passkey(t, elliptic.P256())
	fp2 := keyFingerprintOfLine(t, second.line)
	if err := pinPasskey(first.line); err != nil {
		t.Fatal(err)
	}
	mgrPub, mgrPriv := enrolled(t, first, "dm0")

	// A second passkey, from a browser the first vouched for.
	add := signedCmd(t, mgrPriv, agent, consoleCmd{ID: "p1", Kind: "passkey", Target: "add", Cmd: second.line})
	if res, _ := runCommand(add); res.Error != "" || res.Out != fp2 {
		t.Fatalf("passkey add: %+v", res)
	}
	if got := passkeyFingerprints(); len(got) != 2 {
		t.Fatalf("pinned passkeys: %v", got)
	}
	a, _ := enrolled(t, second, "de0")
	b, bPriv := enrolled(t, second, "de1")

	drop := signedCmd(t, mgrPriv, agent, consoleCmd{ID: "p2", Kind: "passkey", Target: "drop", Cmd: fp2})
	if res, _ := runCommand(drop); res.Error != "" {
		t.Fatalf("passkey drop: %+v", res)
	}
	if got := passkeyFingerprints(); len(got) != 1 {
		t.Errorf("the passkey is still pinned: %v", got)
	}
	for i, k := range []ed25519.PublicKey{a, b} {
		if trustsKey(k) || !keyRevoked(k) {
			t.Errorf("key %d outlived the passkey that vouched for it", i)
		}
	}
	if !trustsKey(mgrPub) {
		t.Errorf("a key another passkey vouched for went with it")
	}

	// A signed add that was held back and arrives after the drop does not
	// undo it, and neither does an enrolment under the passkey.
	late := signedCmd(t, mgrPriv, agent, consoleCmd{ID: "p3", Kind: "passkey", Target: "add", Cmd: second.line})
	if res, _ := runCommand(late); res.Error != "passkey-revoked" || len(loadPasskeys()) != 1 {
		t.Errorf("an add after the drop: %+v", res)
	}
	if why := admitCommand(enrollCmd(t, "de2", enrollWith(t, second, b, "", goodAssertion()), bPriv, agent), agent, time.Now()); why != "enroll-untrusted" {
		t.Errorf("an enrolment under a dropped passkey: %q, want enroll-untrusted", why)
	}
	// The keyboard brings the passkey back, and not the browsers with it.
	if err := pinPasskey(second.line); err != nil {
		t.Fatal(err)
	}
	if len(loadPasskeys()) != 2 || trustsKey(a) || trustsKey(b) {
		t.Errorf("the keyboard's passkey add: %d passkeys, a=%v b=%v", len(loadPasskeys()), trustsKey(a), trustsKey(b))
	}

	// A drop that stopped after the passkey's line went: its keys' lines
	// are still there, count for nothing, and the same drop finishes it.
	c, _ := enrolled(t, second, "de3")
	body, _ := os.ReadFile(passkeysPath())
	var keep []string
	for _, l := range strings.Split(string(body), "\n") {
		if l != "" && l != second.line {
			keep = append(keep, l)
		}
	}
	if err := os.WriteFile(passkeysPath(), []byte(strings.Join(keep, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if trustsKey(c) {
		t.Errorf("a key counted with its passkey gone from the list")
	}
	if !loadTrust().lapsed {
		t.Errorf("the list does not say a vouched key lapsed")
	}
	again := signedCmd(t, mgrPriv, agent, consoleCmd{ID: "p4", Kind: "passkey", Target: "drop", Cmd: fp2})
	if res, _ := runCommand(again); res.Error != "" {
		t.Fatalf("finishing the drop: %+v", res)
	}
	if keys, _ := keysVouchedBy(fp2); len(keys) != 0 || !keyRevoked(c) || !passkeyRevoked(fp2) {
		t.Errorf("the drop did not finish: %d line(s) left", len(keys))
	}

	// A drop that would leave no key at all is refused.
	fp1 := keyFingerprintOfLine(t, first.line)
	sole := signedCmd(t, mgrPriv, agent, consoleCmd{ID: "p5", Kind: "passkey", Target: "drop", Cmd: fp1})
	if res, _ := runCommand(sole); res.Error != "last-key" || len(loadPasskeys()) != 1 || !trustsKey(mgrPub) {
		t.Errorf("a drop that leaves no key: %+v", res)
	}
	// With the passkey's line gone and its key's line left behind, the
	// machine tells that browser its key is not trusted — not that its list
	// is damaged, and not that anybody may command it.
	if err := os.WriteFile(passkeysPath(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if tr := loadTrust(); !tr.sealed || len(tr.keys) != 0 {
		t.Fatalf("sealed=%v keys=%d, want sealed with no key that counts", tr.sealed, len(tr.keys))
	}
	cmd := signedCmd(t, mgrPriv, agent, consoleCmd{ID: "dr1", Kind: "rename", Cmd: "box"})
	if why := admitCommand(cmd, agent, time.Now()); why != "bad-signature" {
		t.Errorf("a command from a key whose passkey is gone: %q, want bad-signature", why)
	}
}

func TestPasskeyLinesAreTakenInOneShape(t *testing.T) {
	good := newP256Passkey(t, elliptic.P256())
	if _, ok := parsePasskey(good.line + "  my phone"); !ok {
		t.Errorf("a passkey with a label after it was not read")
	}
	rsaLine := newRSAPasskey(t, 2048).line
	for name, line := range map[string]string{
		"a curve the service does not use":  newP256Passkey(t, elliptic.P384()).line,
		"an RSA key too short to mean much": newRSAPasskey(t, 1024).line,
		"an RSA key under the wrong name":   "es256:" + strings.TrimPrefix(rsaLine, "rs256:"),
		"a P-256 key under the wrong name":  "rs256:" + strings.TrimPrefix(good.line, "es256:"),
		"an algorithm nobody named":         strings.TrimPrefix(good.line, "es256:"),
		"base64 with something after it":    good.line + "AA",
		"an Ed25519 key":                    "es256:" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"a comment":                         "# " + good.line,
	} {
		if _, ok := parsePasskey(line); ok {
			t.Errorf("%s was taken as a passkey", name)
		}
	}
}
