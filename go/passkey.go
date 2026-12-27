package main

/* ── a browser vouched for by the account's passkey ──

   Until this file a browser could command this machine in one of two ways:
   its key was pinned at the keyboard (the install line, `trust`), or it held
   a key some other browser had been given. The second is how one account's
   browsers came to share a single signing key, and a key that is shared has
   to be kept somewhere they can all fetch it from — which is somewhere other
   than a browser.

   A passkey ends the sharing. Each browser makes a signing key of its own
   that never leaves it; what this machine pins beside those keys is the
   PUBLIC key of the account's passkey (trusted-passkeys, written by the
   installer or at the keyboard). A browser this machine has never seen then
   presents an enrolment: an ordinary WebAuthn assertion, made by that passkey
   with the person present and verified, whose challenge is the hash of the
   browser's own public key. One that verifies here puts the browser's key on
   trusted-keys, and from then on it is a pinned key like any other. Nothing
   secret is stored anywhere but in the browser and in the authenticator.

   What is checked, and why each check is there:

     - the signature, under a passkey pinned here. The relay and the account's
       server hold the passkey's public half and nothing that signs.
     - the challenge is SHA-256 over the enrolment's own fields under a
       version line of its own, and the origin is the one host that makes
       enrolments and nothing else. The two go together. Signing in asks the
       same passkey for an assertion, and there the SERVER supplies the
       bytes: a server free to choose them could choose the hash of an
       enrolment, and a page that has ever signed a server's bytes as given
       can be served again as it was. So enrolments are made on a host of
       their own, where no page has ever asked a passkey to sign anything a
       server sent, and an assertion made anywhere else — the Dashboard, the
       sign-in pages — is refused here whatever it is over.
     - the frame. That host's page is a single button the Dashboard shows in
       a frame, so the browser marks the assertion as made across origins
       and, where it says so, names the page on top. Named, it must be the
       Dashboard. Chrome and Firefox name it; Safari does not (as of 2026),
       and its assertions are taken without: what keeps another site from
       framing the button is that host's own frame-ancestors rule, which
       every one of these browsers enforces, and a site that could serve the
       Dashboard something else is not stopped by a name either. Made on
       that host as a page of its own, not in a frame, it is taken as well.
     - the relying party: the assertion was made for this service's passkeys.
     - user presence and user verification: a person was there and unlocked
       the authenticator for this.
     - the command that carries it is signed by the key being enrolled, fresh
       and unused like any command (signing.go), so only the browser holding
       that key can present its own enrolment.

   An enrolment does not expire: a machine that was off for a month still
   takes it when it is back. What ends a browser is `untrust`, and that
   leaves a stone (trusted-keys.revoked) so the same enrolment cannot bring
   the key back. Removing a passkey removes every key it vouched for, and
   leaves a stone for the passkey.

   Who may change any of this from afar: only a browser a passkey pinned here
   vouched for. A key pinned by the install line alone — which on an account
   older than this file may be one the account's server also holds — commands
   as it always did and manages nothing: it cannot add a passkey, remove one,
   or remove a key. And the FIRST passkey is pinned at this machine, by the
   installer or at the keyboard, never by a command.

   Two processes write these files (this one, and the same binary run at the
   keyboard), so the list is judged as it is READ rather than trusted to have
   been written in order: a key a passkey vouched for counts only while that
   passkey is pinned and neither of them has a stone (trustedLineUsable).
   A removal that was interrupted, or that crossed an enrolment on its way,
   therefore still holds. */

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	passkeysFile    = "trusted-passkeys"
	keysRevokedFile = "trusted-keys.revoked"
	// Keys taken off with their terminals left running (runUntrust, "keep").
	keysKeptFile = "trusted-keys.kept"
	keysKeptMax  = 16
	// What an untrust command's Cmd says, in place of a tunnel key, when the
	// terminals the key opened are to go on.
	untrustKeepWord = "keep"
	// The relying party the account's passkeys are made for. An assertion for
	// another party is not an enrolment here.
	passkeyRPID      = "subnsub.com"
	enrollSigVersion = "mon-enroll-v1"
	// An enrolment rides in a command's Cmd field, which the tunnel bounds.
	enrollCertMax = 2000
	// What an authenticator and a browser produce is far smaller than these.
	enrollAuthDataMax   = 512
	enrollClientDataMax = 1024
	// Passkeys pinned at once, and keys: an account has a handful of each.
	passkeysMax    = 16
	trustedKeysMax = 64
	// The stones. Past this the list is not read further, so nothing more is
	// enrolled until somebody at the keyboard has looked at it.
	keysRevokedMax = 64 << 10
)

// The one origin an enrolment may have been made on: a host that serves the
// page asking a passkey to vouch for a browser, and no sign-in of any kind,
// now or before (the header says why that matters). Not the Dashboard.
var passkeyOrigins = []string{"https://approve.subnsub.com"}

// The page that may be on top when the enrolment was made in a frame: the
// Dashboard, which shows the button. Checked when the browser names it.
var passkeyTopOrigins = []string{"https://dashboard.subnsub.com"}

func originIn(list []string, o string) bool {
	for _, x := range list {
		if o == x {
			return true
		}
	}
	return false
}

// passkey is one line of trusted-passkeys: "<alg>:<base64 SPKI DER>", then
// an optional label. The algorithms are the two the account's server takes.
type passkey struct {
	alg  string // "es256" or "rs256"
	text string // the line's first field, as written
	fp   string // 16 hex characters of SHA-256 over the SPKI
	pub  crypto.PublicKey
	// byKey: a browser's key added it from afar (runPasskey), nobody at
	// this machine. It vouches for browsers as the others do, and has no
	// say in how wide the helper network may be (net.go netOkBy) until
	// 'passkey add' is run here for it.
	byKey bool
}

// passkeyByKeyMark is the second field of the line of a passkey a browser's
// key added.
const passkeyByKeyMark = "via=key"

func keyFingerprint(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

func parsePasskey(line string) (passkey, bool) {
	var p passkey
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return p, false
	}
	byKey := false
	if i := strings.IndexAny(line, " \t"); i > 0 {
		byKey = slices.Contains(strings.Fields(line[i:]), passkeyByKeyMark)
		line = line[:i]
	}
	alg, b64, ok := strings.Cut(line, ":")
	if !ok {
		return p, false
	}
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(der) == 0 || len(der) > 1200 || base64.StdEncoding.EncodeToString(der) != b64 {
		return p, false
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return p, false
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if alg != "es256" || k.Curve != elliptic.P256() {
			return p, false
		}
	case *rsa.PublicKey:
		if alg != "rs256" || k.N.BitLen() < 2048 || k.N.BitLen() > 8192 {
			return p, false
		}
	default:
		return p, false
	}
	return passkey{alg: alg, text: line, fp: keyFingerprint(der), pub: pub, byKey: byKey}, true
}

func passkeysPath() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, passkeysFile)
}

func keysRevokedPath() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, keysRevokedFile)
}

// loadPasskeys is every passkey pinned here. Read on every use, like the
// keys: removing one has to be the fast direction.
func loadPasskeys() []passkey {
	path := passkeysPath()
	if path == "" {
		return nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []passkey
	for _, line := range strings.Split(string(body), "\n") {
		if p, ok := parsePasskey(line); ok {
			dup := false
			for _, have := range out {
				if have.fp == p.fp {
					dup = true
					break
				}
			}
			if !dup && len(out) < passkeysMax {
				out = append(out, p)
			}
		}
	}
	return out
}

func passkeyFingerprints() []string {
	out := []string{}
	for _, p := range loadPasskeys() {
		out = append(out, p.fp)
	}
	return out
}

func trustedKeyFingerprints() []string {
	var out []string
	for _, k := range loadTrust().keys {
		out = append(out, keyFingerprint(k))
	}
	return out
}

// pinPasskey adds one at this machine: the keyboard's, and the shell line a
// console runs. What was removed earlier comes back when somebody here says
// so — after the keys it vouched for then are struck for good, so that
// bringing a passkey back never brings a browser back with it.
func pinPasskey(line string) error {
	p, ok := parsePasskey(line)
	if !ok {
		return errString("not a passkey public key (es256:<base64> or rs256:<base64>)")
	}
	if set, ok := revokedList(); !ok || set[passkeyStone(p.fp)] {
		if _, err := strikeVouchedKeys(p.fp); err != nil {
			return err
		}
		if err := liftStone(passkeyStone(p.fp)); err != nil {
			return err
		}
	}
	// One a browser's key added earlier is this machine's own from now on.
	if err := passkeyOwn(p.fp); err != nil {
		return err
	}
	p.byKey = false
	return appendPasskey(p)
}

// passkeyOwn takes the mark off a passkey's line: somebody at this machine
// has said it is the owner's.
func passkeyOwn(fp string) error {
	path := passkeysPath()
	if path == "" {
		return nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	lines, found := strings.Split(string(body), "\n"), false
	for i, l := range lines {
		if q, ok := parsePasskey(l); ok && q.fp == fp && q.byKey {
			lines[i], found = q.text, true
		}
	}
	if !found {
		return nil
	}
	return writeFileAtomic(path, []byte(strings.Join(lines, "\n")))
}

// appendPasskey writes one passkey's line, once.
func appendPasskey(p passkey) error {
	have := loadPasskeys()
	for _, h := range have {
		if h.fp == p.fp {
			return nil
		}
	}
	if len(have) >= passkeysMax {
		return errString("too many passkeys pinned here")
	}
	path := passkeysPath()
	if path == "" {
		return errString("no config directory to write to")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	line := p.text
	if p.byKey {
		line += " " + passkeyByKeyMark
	}
	_, err = f.WriteString(line + "\n")
	return err
}

var passkeyFPRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// passkeyName turns what a person or a page names a passkey by — its line,
// or its fingerprint — into the fingerprint, pinned here or not: a removal
// that was interrupted is finished under the same name.
func passkeyName(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if p, ok := parsePasskey(name); ok {
		return p.fp, true
	}
	if passkeyFPRe.MatchString(name) {
		return name, true
	}
	return "", false
}

// keysVouchedBy is every key on a line that says this passkey enrolled it,
// usable or not.
func keysVouchedBy(fp string) ([]ed25519.PublicKey, error) {
	path := trustedKeysPath()
	if path == "" {
		return nil, nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []ed25519.PublicKey
	for _, line := range strings.Split(string(body), "\n") {
		if vouchTag(line) == fp {
			if k := parsePublicKey(line); k != nil {
				out = append(out, k)
			}
		}
	}
	return out, nil
}

// strikeVouchedKeys removes every line this passkey vouched for, and leaves
// a stone for each key that is then on no line at all. A key that is also
// pinned at the keyboard keeps that line and gets no stone: the keyboard's
// word stands. Reports how many lines went.
func strikeVouchedKeys(fp string) (int, error) {
	path := trustedKeysPath()
	if path == "" {
		return 0, nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	var keep []string
	var gone []ed25519.PublicKey
	kept := map[string]bool{}
	for _, l := range strings.Split(string(body), "\n") {
		k := parsePublicKey(l)
		if k != nil && vouchTag(l) == fp {
			gone = append(gone, k)
			continue
		}
		if strings.TrimSpace(l) != "" {
			keep = append(keep, l)
			if k != nil {
				kept[string(k)] = true
			}
		}
	}
	if len(gone) == 0 {
		return 0, nil
	}
	// The stones first: a key struck with no stone could be enrolled again.
	for _, k := range gone {
		if !kept[string(k)] {
			if err := tombstoneKey(k); err != nil {
				return 0, err
			}
		}
	}
	out := ""
	if len(keep) > 0 {
		out = strings.Join(keep, "\n") + "\n"
	}
	if err := writeFileAtomic(path, []byte(out)); err != nil {
		return 0, err
	}
	return len(gone), nil
}

// unpinPasskey removes one, and with it every key it vouched for: a browser
// is trusted here because of the passkey that enrolled it, and a passkey
// somebody no longer trusts may have enrolled a browser that is not theirs.
// By fingerprint, whether or not the passkey is still on the list, and in an
// order that holds if it stops halfway: the stone first (from then on its
// keys do not count, and a command cannot pin it again), the passkey's line,
// then its keys' lines. Run again, it finishes what is left.
func unpinPasskey(fp string) (int, error) {
	if err := tombstone(passkeyStone(fp)); err != nil {
		return 0, err
	}
	path := passkeysPath()
	if path == "" {
		return 0, errString("no config directory")
	}
	body, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return 0, err
	}
	if err == nil {
		var keep []string
		found := false
		for _, l := range strings.Split(string(body), "\n") {
			if q, ok := parsePasskey(l); ok && q.fp == fp {
				found = true
				continue
			}
			if strings.TrimSpace(l) != "" {
				keep = append(keep, l)
			}
		}
		if found {
			out := ""
			if len(keep) > 0 {
				out = strings.Join(keep, "\n") + "\n"
			}
			if err := writeFileAtomic(path, []byte(out)); err != nil {
				return 0, err
			}
		}
	}
	return strikeVouchedKeys(fp)
}

/* ── the stones ────────────────────────────────────────────────────────── */

// revokedList is every stone here: a key in base64, or "passkey:" and a
// fingerprint. ok is false when the list could not be read whole — missing
// is fine, unreadable or grown past keysRevokedMax is not — and then nothing
// may be taken as not revoked, and nothing more can be added to it.
func revokedList() (set map[string]bool, ok bool) {
	set = map[string]bool{}
	path := keysRevokedPath()
	if path == "" {
		return set, true
	}
	f, err := os.Open(path)
	if err != nil {
		return set, os.IsNotExist(err)
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, keysRevokedMax+1))
	if err != nil || len(body) > keysRevokedMax {
		return set, false
	}
	for _, line := range strings.Split(string(body), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			set[t] = true
		}
	}
	return set, true
}

func keyStone(k ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(k) }
func passkeyStone(fp string) string       { return "passkey:" + fp }

// keyRevoked reports whether k was removed here and may not be enrolled
// again. A list that cannot be read whole answers yes for every key.
func keyRevoked(k ed25519.PublicKey) bool {
	set, ok := revokedList()
	return !ok || set[keyStone(k)]
}

func passkeyRevoked(fp string) bool {
	set, ok := revokedList()
	return !ok || set[passkeyStone(fp)]
}

// tombstone leaves one stone, and reports failure when it cannot be sure the
// stone is there: a removal acknowledged without one could be undone by the
// enrolment that pinned the key in the first place.
func tombstone(stone string) error {
	set, ok := revokedList()
	if !ok {
		return errString("the list of removed keys cannot be read whole; look at " + keysRevokedPath())
	}
	if set[stone] {
		return nil
	}
	path := keysRevokedPath()
	if path == "" {
		return errString("no config directory to write to")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(stone + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if set, ok := revokedList(); !ok || !set[stone] {
		return errString("the list of removed keys did not keep the entry; look at " + keysRevokedPath())
	}
	return nil
}

func tombstoneKey(k ed25519.PublicKey) error {
	if len(k) != ed25519.PublicKeySize {
		return nil
	}
	return tombstone(keyStone(k))
}

// liftStone is the keyboard's: `trust KEY` and `passkey add` there bring
// back what was removed.
func liftStone(stone string) error {
	path := keysRevokedPath()
	if path == "" {
		return nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var keep []string
	found := false
	for _, l := range strings.Split(string(body), "\n") {
		t := strings.TrimSpace(l)
		if t == stone {
			found = true
			continue
		}
		if t != "" {
			keep = append(keep, t)
		}
	}
	if !found {
		return nil
	}
	out := ""
	if len(keep) > 0 {
		out = strings.Join(keep, "\n") + "\n"
	}
	return writeFileAtomic(path, []byte(out))
}

func liftTombstone(k ed25519.PublicKey) error { return liftStone(keyStone(k)) }

/* ── a key's line, as it is read ───────────────────────────────────────── */

// vouchTag is the passkey fingerprint a trusted-keys line names after its
// key ("<key> passkey=<fingerprint> <label>"), or "" for a key pinned at the
// keyboard.
func vouchTag(line string) string {
	f := strings.Fields(line)
	if len(f) >= 2 && strings.HasPrefix(f[1], "passkey=") {
		return strings.TrimPrefix(f[1], "passkey=")
	}
	return ""
}

// trustJudge decides, for one reading of trusted-keys, which lines count.
type trustJudge struct {
	pinned    map[string]bool
	revoked   map[string]bool
	revokedOK bool
}

func newTrustJudge() trustJudge {
	j := trustJudge{pinned: map[string]bool{}}
	for _, p := range loadPasskeys() {
		j.pinned[p.fp] = true
	}
	j.revoked, j.revokedOK = revokedList()
	return j
}

// usable: a key pinned at the keyboard always; a key a passkey vouched for
// only while that passkey is pinned and neither has a stone.
func (j trustJudge) usable(line string, k ed25519.PublicKey) bool {
	fp := vouchTag(line)
	if fp == "" {
		return true
	}
	if !j.pinned[fp] || !j.revokedOK {
		return false
	}
	return !j.revoked[passkeyStone(fp)] && !j.revoked[keyStone(k)]
}

// vouchedKey reports whether k counts here because a pinned passkey vouched
// for it — the only kind of key that may manage this machine's trust.
func vouchedKey(k ed25519.PublicKey) bool {
	if len(k) == 0 {
		return false
	}
	body, err := os.ReadFile(trustedKeysPath())
	if err != nil {
		return false
	}
	j := newTrustJudge()
	for _, line := range strings.Split(string(body), "\n") {
		if vouchTag(line) == "" {
			continue
		}
		if have := parsePublicKey(line); have != nil && have.Equal(k) && j.usable(line, have) {
			return true
		}
	}
	return false
}

// distinctKeys is how many different keys a list holds: the same key on two
// lines (pinned at the keyboard, then vouched for) is one.
func distinctKeys(keys []ed25519.PublicKey, except ed25519.PublicKey) int {
	seen := map[string]bool{}
	for _, k := range keys {
		if except != nil && k.Equal(except) {
			continue
		}
		seen[string(k)] = true
	}
	return len(seen)
}

/* ── the enrolment ─────────────────────────────────────────────────────── */

// enrollCert is an enrolment as it travels. SK, IAT and Label are what the
// passkey signed for (enrollChallenge); AD, CD and Sig are the assertion.
type enrollCert struct {
	V     int    `json:"v"`
	SK    string `json:"sk"`  // the browser's Ed25519 public key, base64
	IAT   int64  `json:"iat"` // made at, unix seconds
	Label string `json:"label,omitempty"`
	AD    string `json:"ad"`  // authenticatorData, base64
	CD    string `json:"cd"`  // clientDataJSON, base64
	Sig   string `json:"sig"` // the assertion's signature, base64
}

// enrollChallenge is the 32 bytes the passkey must have been asked to sign.
// Length-prefixed fields under a version line, as a command is (signing.go):
// no byte can move from one field to another, and nothing made for another
// purpose hashes to this.
func enrollChallenge(c enrollCert) []byte {
	var b strings.Builder
	b.WriteString(enrollSigVersion)
	b.WriteByte('\n')
	for _, f := range []string{c.SK, strconv.FormatInt(c.IAT, 10), c.Label} {
		b.WriteString(strconv.Itoa(len(f)))
		b.WriteByte(':')
		b.WriteString(f)
		b.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return sum[:]
}

func exactBase64(s string, max int) []byte {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) == 0 || len(raw) > max || base64.StdEncoding.EncodeToString(raw) != s {
		return nil
	}
	return raw
}

// parseEnrollCert reads one enrolment and checks its SHAPE alone.
func parseEnrollCert(text string) (enrollCert, bool) {
	var c enrollCert
	if text == "" || len(text) > enrollCertMax {
		return c, false
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.Decode(&struct{}{}) != io.EOF {
		return c, false
	}
	if c.V != 1 || exactKey(c.SK) == nil || c.IAT <= 0 || !cloneLabelOK(c.Label) {
		return c, false
	}
	if exactBase64(c.AD, enrollAuthDataMax) == nil || exactBase64(c.CD, enrollClientDataMax) == nil || exactBase64(c.Sig, 1024) == nil {
		return c, false
	}
	return c, true
}

// verifyAssertion reports whether sig is p's signature over what WebAuthn
// signs: the authenticator data, then SHA-256 of the client data.
func verifyAssertion(p passkey, authData, clientData, sig []byte) bool {
	cd := sha256.Sum256(clientData)
	h := sha256.New()
	h.Write(authData)
	h.Write(cd[:])
	digest := h.Sum(nil)
	switch k := p.pub.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(k, digest, sig)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest, sig) == nil
	}
	return false
}

// checkEnroll is the whole verdict on one well-formed enrolment; "" means
// the browser key it names is vouched for by the passkey returned. The codes
// are the dashboard's.
func checkEnroll(c enrollCert, passkeys []passkey, now time.Time) (ed25519.PublicKey, passkey, string) {
	var none passkey
	if len(passkeys) == 0 {
		return nil, none, "no-passkey"
	}
	if time.Unix(c.IAT, 0).After(now.Add(commandSkew)) {
		return nil, none, "bad-enroll"
	}
	authData := exactBase64(c.AD, enrollAuthDataMax)
	clientData := exactBase64(c.CD, enrollClientDataMax)
	sig := exactBase64(c.Sig, 1024)
	sk := exactKey(c.SK)
	if authData == nil || clientData == nil || sig == nil || sk == nil {
		return nil, none, "bad-enroll"
	}
	p, why := assertedBy(authData, clientData, sig, enrollChallenge(c), passkeys)
	if why != "" {
		return nil, none, why
	}
	return sk, p, ""
}

// assertedBy is the verdict on one assertion: which of passkeys signed it,
// and "" where one did, over exactly challenge, on the approving page. What
// the challenge stands for is the caller's: an enrolment (checkEnroll), or
// how wide the owner's network may be (net.go, netOkBy). The two are hashed
// under different version lines, so neither can be shown as the other.
func assertedBy(authData, clientData, sig, challenge []byte, passkeys []passkey) (passkey, string) {
	var none passkey
	// The client data is the browser's own account of what it was asked: an
	// assertion (not a registration), for these exact bytes, on this page,
	// and, where it names the page on top of a frame, under the Dashboard.
	var cd struct {
		Type      string  `json:"type"`
		Challenge string  `json:"challenge"`
		Origin    string  `json:"origin"`
		TopOrigin *string `json:"topOrigin"`
	}
	if json.Unmarshal(clientData, &cd) != nil || cd.Type != "webauthn.get" {
		return none, "bad-enroll"
	}
	if cd.TopOrigin != nil && !originIn(passkeyTopOrigins, *cd.TopOrigin) {
		return none, "bad-enroll"
	}
	want := base64.RawURLEncoding.EncodeToString(challenge)
	if subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(want)) != 1 {
		return none, "bad-enroll"
	}
	if !originIn(passkeyOrigins, cd.Origin) {
		return none, "bad-enroll"
	}
	// The authenticator data: 32 bytes naming the relying party, one of
	// flags, four of a counter this does not use.
	if len(authData) < 37 {
		return none, "bad-enroll"
	}
	rp := sha256.Sum256([]byte(passkeyRPID))
	if !bytes.Equal(authData[:32], rp[:]) {
		return none, "bad-enroll"
	}
	const flagPresent, flagVerified = 0x01, 0x04
	if authData[32]&flagPresent == 0 || authData[32]&flagVerified == 0 {
		return none, "bad-enroll"
	}
	for _, p := range passkeys {
		if verifyAssertion(p, authData, clientData, sig) {
			return p, ""
		}
	}
	return none, "enroll-untrusted"
}

// verifyEnrollCommand judges an `enroll` command: the enrolment in its
// Cmd counts here, and the command itself is signed by the key being
// enrolled, fresh and unused — the checks verifyCommand makes for a pinned
// key, against the one key this enrolment names.
func verifyEnrollCommand(c consoleCmd, agent string, now time.Time) string {
	cert, ok := parseEnrollCert(c.Cmd)
	if !ok {
		return "bad-enroll"
	}
	sk, _, why := checkEnroll(cert, loadPasskeys(), now)
	if why != "" {
		return why
	}
	if keyRevoked(sk) {
		return "key-revoked"
	}
	return verifyCommand(c, agent, trust{keys: []ed25519.PublicKey{sk}, sealed: true}, now)
}

// admitCommand is the verdict on a command from either road before any of it
// runs: an enrolment by its passkey and its own key, everything else by the
// keys pinned here.
func admitCommand(c consoleCmd, agent string, now time.Time) string {
	if c.Kind == "enroll" {
		return verifyEnrollCommand(c, agent, now)
	}
	return verifyCommand(c, agent, loadTrust(), now)
}

// mailboxOn reports whether this machine still collects from the relay's
// mailbox at all: a command that grants standing access is not taken on the
// strength of a poll that was held while the last switch was turned off.
func mailboxOn() bool {
	return consoleEnabled() || updateAllowed() || diagnosticsEnabled()
}

// runEnroll pins the browser key an enrolment vouches for. admitCommand has
// passed it; it is judged again here because the wait for the command gate
// can be long and a passkey removed in it must not enrol anything.
func runEnroll(c consoleCmd) consoleResult {
	start := time.Now()
	r := consoleResult{ID: c.ID, Kind: "enroll"}
	fail := func(why string) consoleResult {
		r.Code, r.Error = -1, why
		return r
	}
	cert, ok := parseEnrollCert(c.Cmd)
	if !ok {
		return fail("bad-enroll")
	}
	sk, via, why := checkEnroll(cert, loadPasskeys(), time.Now())
	if why != "" {
		return fail(why)
	}
	if keyRevoked(sk) {
		return fail("key-revoked")
	}
	if !mailboxOn() {
		return fail("no-mailbox")
	}
	r.Target = keyFingerprint(sk)
	if vouchedKey(sk) {
		r.Ms = time.Since(start).Milliseconds()
		return r
	}
	// A key already pinned at the keyboard still gets a line of its own
	// here: being vouched for is what lets it manage this machine's trust.
	if distinctKeys(loadTrust().keys, sk) >= trustedKeysMax {
		return fail("too-many-keys")
	}
	line := cert.SK + " passkey=" + via.fp
	if cert.Label != "" {
		line += " " + cert.Label
	}
	if err := appendTrustedKey(line); err != nil {
		warnf("enroll: could not pin a browser's key: %v", err)
		return fail("enroll-failed")
	}
	if !vouchedKey(sk) {
		// A stone or a removal that landed while this was written: the line
		// is there and does not count.
		return fail("key-revoked")
	}
	warnf("enroll: passkey %s vouched for a browser's key (%s); it may now command this machine", via.fp, r.Target)
	r.Ms = time.Since(start).Milliseconds()
	return r
}

// trustManager is the key a trust-management command verifies under, when
// that key is one a pinned passkey vouched for; otherwise why not. The
// caller's verdict (admitCommand) passes an unsigned command on a machine
// with nothing pinned, and a key pinned by the install line alone may be one
// the account's server holds too — neither manages anything here.
func trustManager(c consoleCmd) (ed25519.PublicKey, string) {
	t := loadTrust()
	if !t.sealed {
		return nil, "unpinned"
	}
	signer := commandSigner(c, agentID(), t)
	if signer == nil {
		return nil, "bad-signature"
	}
	if !vouchedKey(signer) {
		return nil, "not-vouched"
	}
	return signer, ""
}

// runUntrust removes a pinned key and leaves its stone, under the signature
// of a key a passkey vouched for (trustManager). Target is the key; Cmd,
// when given, is the same browser's tunnel key, struck from the allowlist
// with it. The last key is not removed this way: that returns the machine to
// unsigned operation, which is a thing to decide at its keyboard.
//
// Cmd "keep" is the other removal: of a key its own holder has stopped
// using, not of one that got away. An account's browsers once shared one
// signing key, and the terminals they opened were opened under it; taking
// that key off ends them (pty.go sweep), which is right for a key that
// leaked and wrong for one that is being put down. So "keep" takes the key
// off as any removal does — it verifies no command from then on, and every
// token and stream it opened is let go — and leaves the terminals it opened
// running, for a key still pinned to attach to (trusted-keys.kept).
func runUntrust(c consoleCmd) consoleResult {
	start := time.Now()
	r := consoleResult{ID: c.ID, Kind: "untrust", Target: c.Target}
	fail := func(why string) consoleResult {
		r.Code, r.Error = -1, why
		return r
	}
	k := exactKey(c.Target)
	if k == nil {
		return fail("bad-key")
	}
	if _, why := trustManager(c); why != "" {
		return fail(why)
	}
	keep := c.Cmd == untrustKeepWord
	if c.Cmd != "" && !keep {
		if _, ok := exactNodeKey(c.Cmd); !ok {
			return fail("bad-key")
		}
	}
	if distinctKeys(loadTrust().keys, k) == 0 {
		return fail("last-key")
	}
	// Put down with its terminals kept is a key retired, not one revoked:
	// a portable copy it signed, which would die with it (clone.go
	// checkClone), holds it here until the copy has run out or is revoked.
	// A plain removal takes the copies with the key, as it always has.
	if keep && cloneIssuedBy(k) {
		return fail("has-copies")
	}
	if err := untrustKeyKeeping(c.Target, keep); err != nil {
		warnf("untrust: could not remove a key: %v", err)
		return fail("untrust-failed")
	}
	if c.Cmd != "" && !keep {
		if err := disallowClient(c.Cmd); err != nil {
			warnf("untrust: could not strike a tunnel key: %v", err)
			return fail("untrust-failed")
		}
	}
	if keep {
		warnf("untrust: a vouched key removed the key %s; the terminals it opened go on", keyFingerprint(k))
	} else {
		warnf("untrust: a vouched key removed the key %s", keyFingerprint(k))
	}
	r.Ms = time.Since(start).Milliseconds()
	return r
}

func keysKeptPath() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, keysKeptFile)
}

// keptKeys reads the keys whose terminals outlive them, newest last.
func keptKeys() []ed25519.PublicKey {
	path := keysKeptPath()
	if path == "" {
		return nil
	}
	body, err := os.ReadFile(path)
	if err != nil || len(body) > 4096 {
		return nil
	}
	var out []ed25519.PublicKey
	for _, l := range strings.Split(string(body), "\n") {
		if k := exactKey(strings.TrimSpace(l)); k != nil {
			out = append(out, k)
		}
	}
	return out
}

// sessionsKept reports whether k was taken off with its terminals left
// running. It says nothing of commands: a key here verifies none.
func sessionsKept(k ed25519.PublicKey) bool {
	if len(k) == 0 {
		return false
	}
	for _, have := range keptKeys() {
		if have.Equal(k) {
			return true
		}
	}
	return false
}

// setSessionsKept writes k onto the list, or takes it off.
func setSessionsKept(k ed25519.PublicKey, keep bool) error {
	path := keysKeptPath()
	if path == "" {
		return errString("no config directory")
	}
	var keys []ed25519.PublicKey
	had := false
	for _, have := range keptKeys() {
		if have.Equal(k) {
			had = true
			continue
		}
		keys = append(keys, have)
	}
	if !keep && !had {
		return nil
	}
	if keep {
		keys = append(keys, k)
		if len(keys) > keysKeptMax {
			keys = keys[len(keys)-keysKeptMax:]
		}
	}
	if len(keys) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	var b strings.Builder
	for _, have := range keys {
		b.WriteString(base64.StdEncoding.EncodeToString(have))
		b.WriteString("\n")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(path, []byte(b.String()))
}

// keysWithout is the keys that would still count here with one passkey
// gone: the list as it is read, less every line that passkey vouched for.
func keysWithout(fp string) int {
	body, err := os.ReadFile(trustedKeysPath())
	if err != nil {
		return 0
	}
	j := newTrustJudge()
	var keys []ed25519.PublicKey
	for _, line := range strings.Split(string(body), "\n") {
		k := parsePublicKey(line)
		if k == nil || vouchTag(line) == fp || !j.usable(line, k) {
			continue
		}
		keys = append(keys, k)
	}
	return distinctKeys(keys, nil)
}

// runPasskey pins or removes a passkey under the signature of a key a
// passkey vouched for (trustManager) — so never the first one, which is
// pinned at this machine. Target is "add" or "drop"; Cmd is the passkey's
// line, or for a drop its fingerprint. A passkey removed earlier is not
// added again this way, and a drop that would leave no key that counts is
// refused, for the reason runUntrust gives.
func runPasskey(c consoleCmd) consoleResult {
	start := time.Now()
	r := consoleResult{ID: c.ID, Kind: "passkey", Target: c.Target}
	fail := func(why string) consoleResult {
		r.Code, r.Error = -1, why
		return r
	}
	if _, why := trustManager(c); why != "" {
		return fail(why)
	}
	if !mailboxOn() {
		return fail("no-mailbox")
	}
	switch c.Target {
	case "add":
		p, ok := parsePasskey(c.Cmd)
		if !ok || p.text != c.Cmd {
			return fail("bad-passkey")
		}
		if passkeyRevoked(p.fp) {
			return fail("passkey-revoked")
		}
		// Marked as added from afar: it does not approve the helper network.
		p.byKey = true
		if err := appendPasskey(p); err != nil {
			warnf("passkey: could not pin one: %v", err)
			return fail("passkey-failed")
		}
		warnf("passkey: a vouched key added the passkey %s; it may now vouch for browsers, and approves the SUB&SUB network once 'passkey add' is run here for it", p.fp)
		r.Out = p.fp
	case "drop":
		fp, ok := passkeyName(c.Cmd)
		if !ok {
			return fail("bad-passkey")
		}
		if keysWithout(fp) == 0 {
			return fail("last-key")
		}
		n, err := unpinPasskey(fp)
		if err != nil {
			warnf("passkey: could not remove one: %v", err)
			return fail("passkey-failed")
		}
		warnf("passkey: a vouched key removed the passkey %s and %d key line(s) it vouched for", fp, n)
		r.Out = fp
	default:
		return fail("bad-passkey")
	}
	r.Ms = time.Since(start).Milliseconds()
	return r
}

/* ── at the machine's keyboard ───────────────────────────────────────── */

func runPasskeyCLI(args []string) int {
	if len(args) == 0 {
		ps := loadPasskeys()
		if len(ps) == 0 {
			fmt.Println("no passkeys pinned — a browser commands this machine only with a key pinned by 'trust'")
			return 0
		}
		fmt.Printf("%d passkey(s) may vouch for a browser's key:\n", len(ps))
		for _, p := range ps {
			keys, _ := keysVouchedBy(p.fp)
			note := ""
			if p.byKey {
				note = "; added from the Dashboard: 'passkey add' here lets it approve the SUB&SUB network"
			}
			fmt.Printf("  %s  %s (%d key(s) vouched for%s)\n", p.fp, p.alg, len(keys), note)
		}
		return 0
	}
	switch args[0] {
	case "add":
		if len(args) < 2 {
			warnf("say 'passkey add es256:<base64>' — the line the dashboard shows")
			return 2
		}
		if err := pinPasskey(args[1]); err != nil {
			warnf("could not pin that passkey: %v", err)
			return 1
		}
		fmt.Printf("pinned; a browser this passkey vouches for may command this machine (%s)\n", agentID())
		return 0
	case "offer":
		// What the dashboard runs over the console on a machine that takes
		// passkeys and holds none (monitor.js bkPinSweep): each one is
		// pinned as 'add' pins it, except that a passkey removed here stays
		// removed — that is said of 'remove', and 'add' at the keyboard is
		// what brings one back. 3 when nothing was pinned for that reason.
		if len(args) < 2 {
			warnf("say 'passkey offer LINE…' — the dashboard's; at the keyboard, 'passkey add LINE'")
			return 2
		}
		var offered []passkey
		for _, a := range args[1:] {
			p, ok := parsePasskey(a)
			if !ok || p.text != a {
				warnf("not a passkey public key (es256:<base64> or rs256:<base64>)")
				return 2
			}
			offered = append(offered, p)
		}
		// A list of what was removed that cannot be read is not a list that
		// says "removed": nothing is pinned, and the answer is a failure to
		// ask again after, not the refusal that is final.
		if _, ok := revokedList(); !ok {
			warnf("could not read what was removed at this machine; nothing pinned")
			return 1
		}
		pinned := 0
		for _, p := range offered {
			if passkeyRevoked(p.fp) {
				warnf("not pinned: the passkey %s was removed at this machine; 'passkey add' here brings it back", p.fp)
				continue
			}
			if err := appendPasskey(p); err != nil {
				warnf("could not pin that passkey: %v", err)
				return 1
			}
			// Removed while this was written: the removal stands, and the
			// line just written goes with it.
			if passkeyRevoked(p.fp) {
				if _, err := unpinPasskey(p.fp); err != nil {
					warnf("could not take back a passkey removed meanwhile: %v", err)
					return 1
				}
				warnf("not pinned: the passkey %s was removed at this machine meanwhile", p.fp)
				continue
			}
			pinned++
		}
		if pinned == 0 {
			return 3
		}
		fmt.Printf("%d passkey(s) pinned; a browser one of them vouches for may command this machine (%s)\n", pinned, agentID())
		return 0
	case "remove":
		if len(args) < 2 {
			warnf("say 'passkey remove <fingerprint>' — 'passkey' with no argument lists them")
			return 2
		}
		fp, ok := passkeyName(args[1])
		if !ok {
			warnf("not a passkey's line or its fingerprint")
			return 2
		}
		n, err := unpinPasskey(fp)
		if err != nil {
			warnf("could not remove that passkey: %v", err)
			return 1
		}
		fmt.Printf("removed, and %d key line(s) it vouched for; a command cannot pin it again\n", n)
		if !loadTrust().sealed {
			fmt.Println("NO keys are trusted now — this machine runs what the relay hands it")
		}
		return 0
	}
	warnf("say 'passkey', 'passkey add LINE', 'passkey offer LINE…' or 'passkey remove FINGERPRINT'")
	return 2
}
