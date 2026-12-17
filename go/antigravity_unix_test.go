//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every report run tells agy not to update itself, in the spelling agy
// reads ("true"; "1" is ignored), whatever the helper itself inherited
// (CodexBar AntigravityProviderDescriptor.childEnvironment,
// steipete/CodexBar@d6c651ca26).
func TestAgyRunDisablesTheAutoUpdater(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "agy")
	script := "#!/bin/sh\n" +
		"echo \"update=$AGY_CLI_DISABLE_AUTO_UPDATE\"\n" +
		"env | grep -c '^AGY_CLI_DISABLE_AUTO_UPDATE=' | sed 's/^/count=/'\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGY_CLI_DISABLE_AUTO_UPDATE", "false")
	out, exited, err := agyRun(bin)
	if err != nil || exited {
		t.Fatalf("run: %q exited=%v err=%v", out, exited, err)
	}
	if !strings.Contains(out, "update=true\n") || !strings.Contains(out, "count=1\n") {
		t.Fatalf("agy saw %q, want the updater off exactly once", out)
	}
}

// A report that was read is followed by the status line, and the address on
// it becomes the reading's account; a CLI that cannot say leaves the reading
// as it was.
func TestAgyReportCarriesTheAccount(t *testing.T) {
	report := `{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.5}]}]}}}`
	for status, want := range map[string]string{
		"echo 'Signed in as someone@example.com (Google OAuth).'": "someone@example.com",
		"echo 'Not signed in.'; exit 1":                           "",
		"echo 'Error: flags provided but not defined'; exit 2":    "",
	} {
		dir := t.TempDir()
		bin := filepath.Join(dir, "agy")
		script := "#!/bin/sh\n" +
			"if [ \"$1\" = login ]; then " + status + "; exit 0; fi\n" +
			"cat <<'EOF'\n" + report + "\nEOF\n"
		if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		p := fetchAgyReport(bin)
		if !p.OK || len(p.Limits) != 1 {
			t.Fatalf("%s: reading %+v", status, p)
		}
		if p.Account != want {
			t.Errorf("%s: account %q, want %q", status, p.Account, want)
		}
	}
}

// A CLI whose status line says it is signed out is not asked for its report
// again until the line says otherwise: the report waits on a sign-in.
func TestAgySignedOutAsksTheStatusAlone(t *testing.T) {
	agySignedOut.Store(false)
	t.Cleanup(func() { agySignedOut.Store(false) })
	dir := t.TempDir()
	bin := filepath.Join(dir, "agy")
	ran := filepath.Join(dir, "ran")
	state := filepath.Join(dir, "in")
	report := `{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-weekly","window":"weekly","remaining_fraction":1}]}]}}}`
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = login ]; then if [ -f '" + state + "' ]; then echo 'Signed in as someone@example.com (Google OAuth).'; exit 0; fi; echo \"Error: not signed in; run 'agy login' to sign in\" >&2; exit 1; fi\n" +
		"echo x >> '" + ran + "'\n" +
		"if [ -f '" + state + "' ]; then cat <<'EOF'\n" + report + "\nEOF\nexit 0; fi\n" +
		"echo 'something else went wrong'; exit 3\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	runs := func() int {
		b, _ := os.ReadFile(ran)
		return strings.Count(string(b), "x")
	}
	if p := fetchAgyReport(bin); p.OK || p.Error != "not-signed-in" || !agySignedOut.Load() {
		t.Fatalf("signed out: %+v, flag %v", p, agySignedOut.Load())
	}
	if runs() != 1 {
		t.Fatalf("the report ran %d times, want once", runs())
	}
	if p := fetchAgyReport(bin); p.OK || p.Error != "not-signed-in" {
		t.Fatalf("signed out again: %+v", p)
	}
	if runs() != 1 {
		t.Fatalf("the report ran again for a CLI that is signed out (%d runs)", runs())
	}
	if err := os.WriteFile(state, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if p := fetchAgyReport(bin); !p.OK || p.Account != "someone@example.com" || agySignedOut.Load() {
		t.Fatalf("signed in again: %+v, flag %v", p, agySignedOut.Load())
	}
}
