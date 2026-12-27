package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"subnsubmonitor/transport"
)

// The uninstall command is taken over the tunnel alone, under a pinned
// dashboard key alone, once; and what it would remove is settled before it
// answers. Nothing here removes anything: the start is replaced.
func TestUninstallOnlyUnderAPinnedKeyOverTheTunnel(t *testing.T) {
	home := scratchHome(t)
	t.Setenv("MON_CONSOLE", "0")
	t.Setenv("MON_UPDATE", "0")
	var started []uninstallPlan
	was := uninstallStart
	uninstallStart = func(p uninstallPlan) { started = append(started, p) }
	t.Cleanup(func() { uninstallStart = was; uninstalling.Store(false) })
	h := newDirectHandler()
	post := func(c consoleCmd) consoleResult {
		t.Helper()
		f, _ := transport.New(transport.TypeCommand, "", c.ID, transport.Command{Kind: c.Kind, Cmd: c.Cmd, Sig: c.Sig, At: c.IssuedAt})
		b, _ := transport.Encode(f)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/command", strings.NewReader(string(b))))
		if rec.Code != http.StatusOK {
			t.Fatalf("command status %d: %s", rec.Code, rec.Body.String())
		}
		out, err := transport.Decode(rec.Body.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		var res consoleResult
		if err := json.Unmarshal(out.Body, &res); err != nil {
			t.Fatal(err)
		}
		return res
	}
	pub, priv, _ := ed25519.GenerateKey(nil)

	// Nothing pinned: no command at all over the tunnel, and none offered.
	if res := post(signedCmd(t, priv, agentID(), consoleCmd{ID: "u0", Kind: "uninstall"})); res.Error != "unpinned" {
		t.Fatalf("taken with nothing pinned: %+v", res)
	}
	if slices.Contains(directCaps(), transport.CapUninstall) {
		t.Fatal("offered with nothing pinned")
	}

	if err := trustKey(base64.StdEncoding.EncodeToString(pub)); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(directCaps(), transport.CapUninstall) {
		t.Fatal("not offered under a pinned key")
	}
	_, other, _ := ed25519.GenerateKey(nil)
	if res := post(signedCmd(t, other, agentID(), consoleCmd{ID: "u1", Kind: "uninstall"})); res.Error != "bad-signature" {
		t.Fatalf("taken under a key not pinned: %+v", res)
	}
	if res := post(consoleCmd{ID: "u2", Kind: "uninstall"}); res.Error != "unsigned" {
		t.Fatalf("taken unsigned: %+v", res)
	}
	if len(started) != 0 {
		t.Fatal("a refused command started the removal")
	}
	// The main helper is not taken off from the panel, whoever signs: that
	// is done at the machine itself.
	sign := filepath.Join(home, ".config", helperName, primarySignFile)
	if err := os.WriteFile(sign, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := post(signedCmd(t, priv, agentID(), consoleCmd{ID: "u2p", Kind: "uninstall"})); res.Error != "uninstall-primary" {
		t.Fatalf("the main helper taken off from the panel: %+v", res)
	}
	if len(started) != 0 {
		t.Fatal("the main helper's removal was started")
	}
	if err := os.Remove(sign); err != nil {
		t.Fatal(err)
	}
	good := signedCmd(t, priv, agentID(), consoleCmd{ID: "u3", Kind: "uninstall"})
	if res := post(good); res.Code != 0 || res.Error != "" {
		t.Fatalf("refused under the pinned key: %+v", res)
	}
	if len(started) != 1 {
		t.Fatalf("started %d times", len(started))
	}
	p := started[0]
	if p.home != home || p.conf != filepath.Join(home, ".config", helperName) || p.phone {
		t.Fatalf("plan: %+v", p)
	}
	if res := post(good); res.Error != "replayed-command" {
		t.Fatalf("replay: %+v", res)
	}
	if res := post(signedCmd(t, priv, agentID(), consoleCmd{ID: "u4", Kind: "uninstall"})); res.Error != "busy" {
		t.Fatalf("a second press while the first runs: %+v", res)
	}
	// A machine on its way out is not made the main helper.
	if res := runPrimaryOn(consoleCmd{ID: "p1", Kind: "primary-on"}); res.Error != "busy" || primaryIsPrimary() {
		t.Fatalf("made the main helper while being uninstalled: %+v", res)
	}

	// Never through the relay's mailbox, and never under a primary's key.
	if why := mailboxRefusal(consoleCmd{Kind: "uninstall"}); why != "tunnel-only" {
		t.Fatalf("mailbox: %q", why)
	}
	if delegatedKind("uninstall") {
		t.Fatal("a delegated key may uninstall")
	}
}

func TestReadManifestTakesOnlyWhatItKnows(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "manifest")
	// An absolute path on this system: "/home/u/..." is not one on Windows.
	bin := filepath.Join(dir, "bin", "subnsub-helper")
	os.WriteFile(f, []byte("INSTALLED_BIN="+bin+"\nINSTALLED_LABEL=com.subnsub.helper\n"+
		"INSTALLED_RELAY=https://monitor.subnsub.com\nOTHER=/etc\n"), 0o600)
	m := readManifest(f)
	if m["INSTALLED_BIN"] != bin || m["INSTALLED_LABEL"] != "com.subnsub.helper" ||
		m["INSTALLED_RELAY"] != "https://monitor.subnsub.com" || len(m) != 3 {
		t.Fatalf("%v", m)
	}
	os.WriteFile(f, []byte("INSTALLED_BIN=/usr/bin/sh\nINSTALLED_LABEL=a b;rm\nINSTALLED_RELAY=file:///x\n"), 0o600)
	if m := readManifest(f); len(m) != 0 {
		t.Fatalf("took %v", m)
	}
}

// What the helper put on the machine goes, all of it; what is beside it
// stays.
func TestRemoveOwnFilesTakesAllOfItsOwnAndNothingElse(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the program goes after the process ends there")
	}
	home := t.TempDir()
	conf := filepath.Join(home, ".config", helperName)
	bin := filepath.Join(home, ".local", "bin", helperName)
	mine := []string{
		filepath.Join(conf, "token"), filepath.Join(conf, "trusted-keys"), filepath.Join(conf, "metrics.sock"),
		filepath.Join(conf, "history-archive", "items", "a"), filepath.Join(conf, "telegram", "subnsub-telegram"),
		filepath.Join(conf, "shelf-list", "blobs", "b"), filepath.Join(conf, "something-new-later"),
		bin, bin + ".prev", bin + ".back", filepath.Join(home, ".local", "bin", ".subnsub-helper-123"),
		filepath.Join(home, ".local", "bin", updateTmpPrefix+"456"),
		filepath.Join(home, ".local", "share", "icons", "hicolor", "48x48", "apps", helperName+".png"),
		filepath.Join(home, ".termux", "boot", helperName),
	}
	theirs := []string{
		filepath.Join(home, ".config", "other", "x"), filepath.Join(home, ".local", "bin", "tool"),
		// Begins like the name, and is not the updater's.
		filepath.Join(home, ".local", "bin", ".subnsub-notes"),
		filepath.Join(home, ".local", "share", "icons", "hicolor", "48x48", "apps", "other.png"),
		filepath.Join(home, "notes.txt"),
	}
	for _, f := range append(append([]string{}, mine...), theirs...) {
		os.MkdirAll(filepath.Dir(f), 0o700)
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(home, ".local", "bin", legacyName)
	os.Symlink(helperName, link)
	os.MkdirAll(filepath.Join(home, ".config", "systemd", "user"), 0o700)
	os.MkdirAll(filepath.Join(home, ".local", "share", "icons", "hicolor", "32x32", "apps"), 0o700)
	t.Setenv("XDG_DATA_HOME", "")
	removeOwnFiles(uninstallPlan{home: home, conf: conf, name: helperName, bin: bin})
	dirs := []string{filepath.Join(home, ".local", "bin"), filepath.Join(home, ".local", "share", "icons", "hicolor", "48x48", "apps")}
	for _, f := range append(mine, conf, link, filepath.Join(home, ".config", "systemd"), filepath.Join(home, ".local", "share", "icons", "hicolor", "32x32")) {
		if _, err := os.Lstat(f); err == nil {
			t.Errorf("left: %s", f)
		}
	}
	for _, f := range append(theirs, dirs...) {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("took: %s", f)
		}
	}
}
