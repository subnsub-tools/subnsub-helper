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

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	installCodeSalt = "subnsub-install-code-v1"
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
	errInstallCodeShape = errors.New("that is not an install code (25 letters and digits, as the Dashboard shows it)")
	errInstallCodeGone  = errors.New("this install code is not known, or is more than 7 days old. Copy the command from the Dashboard again")
	errInstallCodeOpen  = errors.New("what is kept under this install code does not open with it. Copy the command from the Dashboard again")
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
	if l.V != 1 {
		return fmt.Errorf("this install code was made for a newer helper (format %d)", l.V)
	}
	if len(l.Args) == 0 {
		return errors.New("the install code holds no install line")
	}
	if len(l.Args) > installCodeMaxArgs {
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
	req.Header.Set("User-Agent", "subnsub-helper")
	req.Header.Set("Accept", "application/json")
	resp, err := installCodeClient.Do(req)
	if err != nil {
		return "", false, true, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, installCodeMaxBox*2))
	if resp.StatusCode == http.StatusNotFound {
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
		out := installCodeLine{V: l.V, Env: l.Env, Args: l.Args}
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
		fmt.Fprintln(os.Stderr, "usage: subnsub-helper install-code [--json] CODE")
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
	if errors.Is(err, errInstallCodeGone) {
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
	if err := writeInstallLine(os.Stdout, line, asJSON); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return installCodeExitOpen
	}
	return 0
}
