package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestMacHelperArgs(t *testing.T) {
	const program, self = "/h/subnsub-helper.app/Contents/MacOS/subnsub-helper-app", "/h/.local/bin/subnsub-helper"
	same := func(a, b string) bool { return a == b }
	own := []string{self, "connect", "https://relay"}
	for name, c := range map[string]struct {
		args    []string
		via, ok bool
	}{
		"as install.sh writes it":     {own, false, true},
		"through the app":             {append([]string{program}, own...), true, true},
		"through it, answering":       {append([]string{program, "-own"}, own...), true, true},
		"another program":             {[]string{"/usr/bin/true", "connect", "x"}, false, false},
		"another command of ours":     {[]string{self, "serve"}, false, false},
		"the app with nothing behind": {[]string{program, "-own"}, true, false},
		"nothing":                     {nil, false, false},
	} {
		rest, via, ok := macHelperArgs(c.args, program, self, same)
		if via != c.via || ok != c.ok || (ok && !reflect.DeepEqual(rest, own)) {
			t.Errorf("%s: %v via=%v ok=%v", name, rest, via, ok)
		}
	}
}

// The app as it is put on a Mac verifies, is put back where it was touched,
// and starts nothing that is not the signed helper.
func TestMacAppPut(t *testing.T) {
	app := filepath.Join(t.TempDir(), "Application Support", "subnsub-helper", macAppFile)
	verify := func() {
		t.Helper()
		out, err := exec.Command("/usr/bin/codesign", "--verify", "--strict",
			`-R=identifier "com.subnsub.helper-app" and anchor apple generic and certificate leaf[subject.OU] = "6CAB3CX3BY"`, app).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	if err := macAppPut(app); err != nil {
		t.Fatal(err)
	}
	verify()
	before, _ := os.Stat(app)
	if err := macAppPut(app); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(app); !os.SameFile(before, after) {
		t.Error("an app that was as it should be was put there again")
	}
	if err := os.WriteFile(filepath.Join(app, "Contents/Info.plist"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := macAppPut(app); err != nil {
		t.Fatal(err)
	}
	verify()
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(app), ".new-*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	program := filepath.Join(app, macAppProgram)
	for _, args := range [][]string{{"-check", "/usr/bin/true"}, {"/usr/bin/true"}, {"-own", "/usr/bin/true"}, {"true"}, {}} {
		if err := exec.Command(program, args...).Run(); err == nil {
			t.Errorf("%v: it was taken for the helper", args)
		}
	}
}

// A plist keeps everything but what is changed, its token and its mode
// included, and goes back to what it was.
func TestMacJobWrite(t *testing.T) {
	scratchHome(t)
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	plist := filepath.Join(t.TempDir(), "job.plist")
	const text = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.subnsub.helper</string>
  <key>ProgramArguments</key><array><string>/h/a &amp; b/subnsub-helper</string><string>connect</string><string>https://relay</string></array>
  <key>EnvironmentVariables</key><dict><key>SUBNSUB_MONITOR_TOKEN</key><string>t0ken</string></dict>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>30</integer>
</dict></plist>
`
	if err := os.WriteFile(plist, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := macJob(plist)
	if err != nil {
		t.Fatal(err)
	}
	own := macJobArgs(first)
	via := append([]string{"/h/Application Support/x.app/y", "-own"}, own...)
	if err := macJobWrite(plist, first, via, macAppID); err != nil {
		t.Fatal(err)
	}
	second, err := macJob(plist)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(macJobArgs(second), via) || !reflect.DeepEqual(second["AssociatedBundleIdentifiers"], []any{macAppID}) {
		t.Fatalf("%v %v", macJobArgs(second), second["AssociatedBundleIdentifiers"])
	}
	if st, _ := os.Stat(plist); st.Mode().Perm() != 0o600 {
		t.Errorf("the plist, with the token in it, is %v", st.Mode())
	}
	if b, _ := os.ReadFile(plist); !strings.Contains(string(b), "<plist") {
		t.Error("the plist is no longer text")
	}
	if err := macJobWrite(plist, second, own, ""); err != nil {
		t.Fatal(err)
	}
	if third, _ := macJob(plist); !reflect.DeepEqual(third, first) {
		t.Errorf("not what it was: %v", third)
	}
	if left, _ := filepath.Glob(filepath.Join(configDir(), ".plist-*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// On a Mac, with the plist of a service of the signed helper's: what an update
// or install.sh does to it. APP_ICON_NEW=1 is a Mac the helper is new to. HOME
// says whose app and config directory.
func TestMacAppLive(t *testing.T) {
	plist := os.Getenv("APP_ICON_PLIST")
	if plist == "" {
		t.Skip("set APP_ICON_PLIST on a Mac")
	}
	job, err := macJob(plist)
	if err != nil {
		t.Fatal(err)
	}
	var self string
	for _, a := range macJobArgs(job) {
		if ownBinaryName(filepath.Base(a)) {
			self = a
		}
	}
	changed, err := macAppEnsure(plist, self, os.Getenv("APP_ICON_NEW") != "")
	if err != nil {
		t.Fatal(err)
	}
	job, _ = macJob(plist)
	t.Logf("changed=%v answers=%q %q %v", changed, macAnswers(), macJobArgs(job), job["AssociatedBundleIdentifiers"])
	if again, err := macAppEnsure(plist, self, false); err != nil || again {
		t.Errorf("a second time: changed=%v err=%v", again, err)
	}
}

// A build SUB&SUB did not sign is started as before: the plist stays, and one
// that went through the app goes back.
func TestMacAppEnsureLeavesABuildOfOnesOwn(t *testing.T) {
	home := scratchHome(t)
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	self := filepath.Join(home, "subnsub-helper")
	if err := os.WriteFile(self, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	plist := filepath.Join(home, "job.plist")
	if err := os.WriteFile(plist, []byte(`<plist version="1.0"><dict><key>Label</key><string>x</string><key>ProgramArguments</key><array><string>`+
		self+`</string><string>connect</string><string>r</string></array></dict></plist>`), 0o600); err != nil {
		t.Fatal(err)
	}
	own := []string{self, "connect", "r"}
	if changed, err := macAppEnsure(plist, self, true); err == nil || changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if macAnswers() != "" {
		t.Error("who answers was settled for a helper the app does not start")
	}
	app, _ := macAppPath()
	job, err := macJob(plist)
	if err != nil {
		t.Fatal(err)
	}
	if err := macJobWrite(plist, job, append([]string{filepath.Join(app, macAppProgram)}, own...), macAppID); err != nil {
		t.Fatal(err)
	}
	if changed, err := macAppEnsure(plist, self, false); err == nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if job, _ = macJob(plist); !reflect.DeepEqual(macJobArgs(job), own) || job["AssociatedBundleIdentifiers"] != nil {
		t.Errorf("%v", macJobArgs(job))
	}
}
