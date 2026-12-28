package main

// An install line's short code (user 2026-12-24).
//
// The Dashboard's line for a computer carries the account's token, the key of
// the browser that may command the machine, the account's passkeys, a joining
// key and the switches chosen: several hundred characters. The page can seal
// all of that and leave it with the site, and the line then carries a code of
// 25 characters instead:
//
//	curl -fsSL https://tools.subnsub.com/monitor/install.sh | sh -s -- k7qd2.m9xtp.4hzra.8wn3c.6fjvb
//
// The installer downloads this binary, checks it as it always does, and runs
// `subnsub-helper install-code CODE`, which fetches the sealed box, opens it
// and prints what the long line would have carried. The installer then goes
// on exactly as if that had been typed.
//
// What the site holds is a box it cannot open and cannot rewrite. The code
// never goes to it: two things are made from the code with HKDF-SHA256, the
// name the box is kept under and the key that seals it (AES-256-GCM, with the
// name bound in as additional data). A box that was changed, or one handed
// out under another name, does not open, so the keys this machine is about to
// pin are the ones the owner's browser put in the line -- the same guarantee
// the long line gives by carrying them itself. The site's part is
// functions/api/install-code.js; the page's is installCode in monitor.js.
//
// A command that can be taken back (user 2026-12-28). The box used to carry
// the account's token, good for 30 days and not to be revoked: whoever had
// the command had that for as long. A box of format 2 carries no token. A
// third value is made from the code ("auth"), whose SHA-256 the page left
// with the site; this gives the site the value itself and is given a token
// for the account then and there, as long as the command stands: not
// revoked, not past its day, and not having installed as many computers as
// it was made for. The computer is counted once however often it asks, by a
// mark made from the command's own name and the system's install id
// (installUseMark): it says nothing of the computer and is another under
// another command. What is printed is the line as before, token first.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	installCodeSalt = "subnsub-install-code-v1"
	installUseSalt  = "subnsub-install-use-v1"
	installCodePath = "/api/install-code"
	// Crockford's base32 in lower case: no i, l, o or u, so a code read aloud
	// or typed by hand has no two characters that look alike.
	installCodeAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	installCodeLen      = 25
	// What a line may carry, at the most. A --primary or --pair token is the
	// longest single value (about 2,200 characters); sixteen RSA passkeys in
	// MON_PASSKEY come to about 6,500.
	installCodeMaxBox   = 16 * 1024
	installCodeMaxArgs  = 64
	installCodeMaxValue = 8 * 1024
)

// Exit codes of `install-code`, which the installers read.
const (
	installCodeExitUsage = 2
	installCodeExitGone  = 3
	installCodeExitNet   = 4
	installCodeExitOpen  = 5
)

// The environment a line may set in front of `sh`. Anything else in a box is
// refused: the installer reads these three and no others from a line.
var installCodeEnv = map[string]bool{"MON_PUBKEY": true, "MON_PASSKEY": true, "MON_JOIN": true}

var (
	errInstallCodeShape   = errors.New("that is not an install code (25 letters and digits, as the Dashboard shows it)")
	errInstallCodeGone    = errors.New("this install code is not known, or is more than 7 days old. Copy the command from the Dashboard again")
	errInstallCodeOpen    = errors.New("what is kept under this install code does not open with it. Copy the command from the Dashboard again")
	errInstallCodeRevoked = errors.New("this install command was revoked on the Dashboard. Copy a new one from the Dashboard")
	errInstallCodeUsedUp  = errors.New("this install command has installed as many computers as it was made for. Copy a new one from the Dashboard")
)

// What a box holds: the line's environment and its arguments, as `sh -s --`
// would have been given them.
type installCodeLine struct {
	V    int               `json:"v"`
	Env  map[string]string `json:"env"`
	Args []string          `json:"args"`
}

// The code as it is used: lower case, without the dots it is shown with, and
// with the three letters the alphabet leaves out read as the digits they are
// mistaken for.
func normalizeInstallCode(s string) (string, error) {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch r {
		case '.', '-', ' ':
			continue
		case 'o':
			r = '0'
		case 'i', 'l':
			r = '1'
		}
		if r > 127 || !strings.ContainsRune(installCodeAlphabet, r) {
			return "", errInstallCodeShape
		}
		b.WriteRune(r)
	}
	if b.Len() != installCodeLen {
		return "", errInstallCodeShape
	}
	return b.String(), nil
}

// The name the box is kept under (32 hex characters) and the key that seals
// it, both from the code and neither giving the other.
func installCodeKeys(code string) (id string, key []byte, err error) {
	raw, err := hkdf.Key(sha256.New, []byte(code), []byte(installCodeSalt), "id", 16)
	if err != nil {
		return "", nil, err
	}
	key, err = hkdf.Key(sha256.New, []byte(code), []byte(installCodeSalt), "key", 32)
	if err != nil {
		return "", nil, err
	}
	return hex.EncodeToString(raw), key, nil
}

// What proves to the site that the asker has the code: a third value from
// it, in hex. The site holds its SHA-256 and nothing that gives the code.
func installCodeAuth(code string) (string, error) {
	raw, err := hkdf.Key(sha256.New, []byte(code), []byte(installCodeSalt), "auth", 32)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// The system's install id, for the mark alone; a test gives another.
var installHostID = installHostIdentity

// installUseMark marks this computer under one command: the same on every
// asking from this system, another under another command, and of no use for
// telling which computer it is. A system with no install id this build can
// read keeps one of its own making beside the temporary files
// (installFallbackID), so that the command run again after an install that
// stopped halfway is the same computer and not one more.
func installUseMark(id string) string {
	host := installHostID()
	if host == "" {
		host = installFallbackID()
	}
	if host == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(installUseSalt + "\n" + id + "\n" + host))
	return hex.EncodeToString(sum[:16])
}

// Where the id of a system that has none is kept; a test names another.
var installFallbackPath = func() string { return filepath.Join(os.TempDir(), "subnsub-install-id") }

// installFallbackID is 32 hex characters this system made once: read where
// they were kept, else made and kept. The file is made new and for its owner
// alone, never written through a name that is already there; one that is not
// 32 hex characters, or cannot be read, is not used, and the id is then for
// this run only.
func installFallbackID() string {
	p := installFallbackPath()
	ok := func(b []byte) string {
		v := strings.TrimSpace(string(b))
		if len(v) != 32 {
			return ""
		}
		if _, err := hex.DecodeString(v); err != nil {
			return ""
		}
		return v
	}
	if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() && fi.Size() <= 64 {
		if b, err := os.ReadFile(p); err == nil {
			if v := ok(b); v != "" {
				return v
			}
		}
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return ""
	}
	v := hex.EncodeToString(raw)
	if f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
		f.WriteString(v + "\n")
		f.Close()
	}
	return v
}

// Opens a box: base64 of a 12-byte nonce and the AES-256-GCM ciphertext.
func openInstallBox(id string, key []byte, box string) (*installCodeLine, error) {
	if len(box) > installCodeMaxBox*4/3+4 {
		return nil, errInstallCodeOpen
	}
	raw, err := base64.StdEncoding.DecodeString(box)
	if err != nil {
		return nil, errInstallCodeOpen
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errInstallCodeOpen
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(installCodeSalt+":"+id))
	if err != nil {
		return nil, errInstallCodeOpen
	}
	// A box that opened and is not a line: sealed by something else that had
	// the code. What a later format adds is not read, and its number says so
	// (checkInstallLine).
	var line installCodeLine
	if err := json.Unmarshal(plain, &line); err != nil {
		return nil, errInstallCodeOpen
	}
	if err := checkInstallLine(&line); err != nil {
		return nil, err
	}
	return &line, nil
}

// One value of a line: what a shell word without quotes can be, and nothing
// that would read as two words, a second line, or an escape to a terminal.
func installCodeValueOK(s string) bool {
	if len(s) == 0 || len(s) > installCodeMaxValue {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// A box opened is still only what somebody put in it. The installer checks
// every value by its own rules, as it checks a typed line; this keeps to the
// shape those rules expect to be handed.
func checkInstallLine(l *installCodeLine) error {
	if l.V != 1 && l.V != 2 {
		return fmt.Errorf("this install code was made for a newer subnsub (format %d)", l.V)
	}
	// Format 2 holds the line without its token, which is asked for
	// (installCodeToken): a line of the token alone holds nothing here.
	if len(l.Args) == 0 && l.V == 1 {
		return errors.New("the install code holds no install line")
	}
	if len(l.Args) > installCodeMaxArgs-(l.V-1) {
		return errors.New("the install code holds too many arguments")
	}
	for _, a := range l.Args {
		if !installCodeValueOK(a) {
			return errors.New("the install code holds an argument a command line cannot carry")
		}
	}
	for k, v := range l.Env {
		if !installCodeEnv[k] {
			return fmt.Errorf("the install code sets %q, which an install line does not carry", k)
		}
		if !installCodeValueOK(v) {
			return fmt.Errorf("the install code holds a value for %s a command line cannot carry", k)
		}
	}
	return nil
}

// Where the box is asked for: the site this build ships with, or the one the
// operator names, as a token's renewal is (renew.go).
func installCodeSite() (string, error) {
	site := strings.TrimRight(strings.TrimSpace(os.Getenv(siteEnv)), "/")
	if site == "" {
		return defaultSite, nil
	}
	if !strings.HasPrefix(site, "https://") {
		return "", fmt.Errorf("%s must be an https:// URL", siteEnv)
	}
	return site, nil
}

var installCodeClient = &http.Client{
	Timeout: 20 * time.Second,
	// The answer is read where it was asked for, or not at all.
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// The pause between two askings; a test shortens it.
var installCodePause = 2 * time.Second

// One asking for the box. gone: the site has none under that name; again:
// worth asking once more.
func fetchInstallBoxOnce(site, id string) (box string, gone, again bool, err error) {
	req, err := http.NewRequest("GET", site+installCodePath+"?id="+id, nil)
	if err != nil {
		return "", false, false, err
	}
	req.Header.Set("User-Agent", "subnsub")
	req.Header.Set("Accept", "application/json")
	resp, err := installCodeClient.Do(req)
	if err != nil {
		return "", false, true, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, installCodeMaxBox*2))
	if resp.StatusCode == http.StatusNotFound {
		if installCodeWhy(body) == "revoked" {
			return "", false, false, errInstallCodeRevoked
		}
		return "", true, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", false, resp.StatusCode >= 500, fmt.Errorf("%s answered %d", strings.TrimPrefix(site, "https://"), resp.StatusCode)
	}
	if err != nil {
		return "", false, true, err
	}
	var out struct {
		OK  bool   `json:"ok"`
		Box string `json:"box"`
	}
	if json.Unmarshal(body, &out) != nil || !out.OK || out.Box == "" {
		return "", false, false, fmt.Errorf("%s gave an answer that is not a sealed install line", strings.TrimPrefix(site, "https://"))
	}
	return out.Box, false, false, nil
}

// The word a refusal carries ({"ok":false,"error":"..."}), "" where none.
func installCodeWhy(body []byte) string {
	var out struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &out) != nil {
		return ""
	}
	return out.Error
}

// One asking for the token a format 2 line does not carry. again: worth
// asking once more.
func installCodeTokenOnce(site, id, auth, mark string) (token string, again bool, err error) {
	ask, err := json.Marshal(map[string]string{"id": id, "auth": auth, "m": mark, "os": runtime.GOOS})
	if err != nil {
		return "", false, err
	}
	req, err := http.NewRequest("POST", site+installCodePath, bytes.NewReader(ask))
	if err != nil {
		return "", false, err
	}
	req.Header.Set("User-Agent", "subnsub")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := installCodeClient.Do(req)
	if err != nil {
		return "", true, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	host := strings.TrimPrefix(site, "https://")
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		if installCodeWhy(body) == "revoked" {
			return "", false, errInstallCodeRevoked
		}
		return "", false, errInstallCodeGone
	case http.StatusConflict:
		return "", false, errInstallCodeUsedUp
	default:
		why := installCodeWhy(body)
		if why == "twofa-required" {
			return "", false, errors.New("the account this command is for has no passkey, and so no computer can be added to it. Add a passkey on the Dashboard")
		}
		if why != "" {
			return "", resp.StatusCode >= 500, fmt.Errorf("%s answered %d (%s)", host, resp.StatusCode, why)
		}
		return "", resp.StatusCode >= 500, fmt.Errorf("%s answered %d", host, resp.StatusCode)
	}
	if err != nil {
		return "", true, err
	}
	var out struct {
		OK    bool   `json:"ok"`
		Token string `json:"token"`
	}
	if json.Unmarshal(body, &out) != nil || !out.OK || !installCodeValueOK(out.Token) {
		return "", false, fmt.Errorf("%s gave an answer that is not a token", host)
	}
	return out.Token, false, nil
}

func installCodeToken(site, id, auth string) (string, error) {
	// one mark for every asking of this run: a system with no install id
	// would otherwise be counted once for each
	mark := installUseMark(id)
	if mark == "" {
		return "", errors.New("this system gave no random bytes")
	}
	var last error
	for try := 0; try < 3; try++ {
		if try > 0 {
			time.Sleep(installCodePause)
		}
		token, again, err := installCodeTokenOnce(site, id, auth, mark)
		if err == nil {
			return token, nil
		}
		last = err
		if !again {
			break
		}
	}
	return "", last
}

func fetchInstallBox(site, id string) (string, error) {
	var last error
	for try := 0; try < 3; try++ {
		if try > 0 {
			time.Sleep(installCodePause)
		}
		box, gone, again, err := fetchInstallBoxOnce(site, id)
		if gone {
			return "", errInstallCodeGone
		}
		if errors.Is(err, errInstallCodeRevoked) {
			return "", err
		}
		if err == nil {
			return box, nil
		}
		last = err
		if !again {
			break
		}
	}
	return "", last
}

// What the installers read. For the shell, a line each: `env NAME=VALUE` and
// `arg VALUE`, in the order the line had them. For PowerShell, the same as
// one JSON object in ASCII.
func writeInstallLine(w io.Writer, l *installCodeLine, asJSON bool) error {
	if asJSON {
		// what is printed is a whole line, whichever format its box was
		out := installCodeLine{V: 1, Env: l.Env, Args: l.Args}
		if out.Env == nil {
			out.Env = map[string]string{}
		}
		if out.Args == nil {
			out.Args = []string{}
		}
		b, err := json.Marshal(out)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "%s\n", b)
		return err
	}
	for _, k := range []string{"MON_PUBKEY", "MON_PASSKEY", "MON_JOIN"} {
		if v, ok := l.Env[k]; ok {
			if _, err := fmt.Fprintf(w, "env %s=%s\n", k, v); err != nil {
				return err
			}
		}
	}
	for _, a := range l.Args {
		if _, err := fmt.Fprintf(w, "arg %s\n", a); err != nil {
			return err
		}
	}
	return nil
}

// `subnsub-helper install-code [--json] CODE`: run by the installers, never
// needed by hand. Prints the line the code stands for and nothing else on
// standard output; the reason for a failure goes to standard error.
func runInstallCode(args []string) int {
	asJSON := false
	if len(args) > 0 && args[0] == "--json" {
		asJSON = true
		args = args[1:]
	}
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: subnsub install-code [--json] CODE")
		return installCodeExitUsage
	}
	code, err := normalizeInstallCode(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return installCodeExitUsage
	}
	id, key, err := installCodeKeys(code)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return installCodeExitOpen
	}
	site, err := installCodeSite()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return installCodeExitUsage
	}
	box, err := fetchInstallBox(site, id)
	if errors.Is(err, errInstallCodeGone) || errors.Is(err, errInstallCodeRevoked) {
		fmt.Fprintln(os.Stderr, err)
		return installCodeExitGone
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "the install code could not be looked up: %v\n", err)
		return installCodeExitNet
	}
	line, err := openInstallBox(id, key, box)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return installCodeExitOpen
	}
	// Format 2: the token is not in the box. It is asked for now, with what
	// the code alone gives, and goes where the line has it: first.
	if line.V == 2 {
		auth, err := installCodeAuth(code)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return installCodeExitOpen
		}
		token, err := installCodeToken(site, id, auth)
		if errors.Is(err, errInstallCodeGone) || errors.Is(err, errInstallCodeRevoked) || errors.Is(err, errInstallCodeUsedUp) {
			fmt.Fprintln(os.Stderr, err)
			return installCodeExitGone
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "the install command could not be confirmed: %v\n", err)
			return installCodeExitNet
		}
		line.Args = append([]string{token}, line.Args...)
	}
	if err := writeInstallLine(os.Stdout, line, asJSON); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return installCodeExitOpen
	}
	return 0
}
