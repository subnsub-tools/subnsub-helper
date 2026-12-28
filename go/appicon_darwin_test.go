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
// or install.sh does to it. APP_ICON_NEW=1 is a Mac the helper is new to.
// LIVE_HOME says whose app and config directory: run no other test with it.
func TestMacAppLive(t *testing.T) {
	plist, home := os.Getenv("APP_ICON_PLIST"), os.Getenv("LIVE_HOME")
	if plist == "" || home == "" {
		t.Skip("set APP_ICON_PLIST and LIVE_HOME on a Mac")
	}
	setHome(t, home)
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

// A program installed under an older name takes the present one: the plist,
// the links and install.sh's record go along, and nothing else changes.
func TestMacTakeName(t *testing.T) {
	signed := macSigned
	t.Cleanup(func() { macSigned = signed; noteInstalledAt("") })
	for _, old := range []string{priorName, legacyName} {
		home := scratchHome(t)
		conf, bin := configDir(), filepath.Join(home, ".local", "bin")
		os.MkdirAll(conf, 0o700)
		os.MkdirAll(bin, 0o755)
		bin, _ = filepath.EvalSymlinks(bin)
		self, name := filepath.Join(bin, old), filepath.Join(bin, helperName)
		put := func(path, text string, mode os.FileMode) {
			t.Helper()
			if err := os.WriteFile(path, []byte(text), mode); err != nil {
				t.Fatal(err)
			}
		}
		read := func(path string) string { b, _ := os.ReadFile(path); return string(b) }
		put(self, "one", 0o755)
		put(self+".prev", "zero", 0o755)
		os.Symlink(old, name)
		if old == legacyName {
			os.Symlink(old, filepath.Join(bin, priorName))
		}
		put(filepath.Join(conf, "manifest"), "INSTALLED_BIN="+self+"\nINSTALLED_LABEL=x\n", 0o644)
		app, _ := macAppPath()
		program := filepath.Join(app, macAppProgram)
		plist := filepath.Join(home, "job.plist")
		put(plist, `<plist version="1.0"><dict><key>Label</key><string>x</string><key>ProgramArguments</key><array><string>`+program+
			`</string><string>-own</string><string>`+self+`</string><string>connect</string><string>r</string></array>`+
			`<key>AssociatedBundleIdentifiers</key><array><string>`+macAppID+`</string></array>`+
			`<key>EnvironmentVariables</key><dict><key>T</key><string>t0ken</string></dict></dict></plist>`, 0o600)
		before, err := macJob(plist)
		if err != nil {
			t.Fatal(err)
		}

		if changed, err := macTakeName(plist, self); err != nil || !changed {
			t.Fatalf("%s: changed=%v err=%v", old, changed, err)
		}
		if fi, err := os.Lstat(name); err != nil || !fi.Mode().IsRegular() || read(name) != "one" || read(name+".prev") != "zero" {
			t.Fatalf("%s: the program is not under its name: %v", old, err)
		}
		for _, n := range []string{priorName, legacyName} {
			l := filepath.Join(bin, n)
			to, err := os.Readlink(l)
			if n == priorName || old == legacyName {
				if err != nil || to != helperName {
					t.Errorf("%s: %s leads to %q (%v)", old, n, to, err)
				}
			} else if !os.IsNotExist(err) {
				t.Errorf("%s: a link nobody had: %s", old, n)
			}
		}
		after, err := macJob(plist)
		if err != nil {
			t.Fatal(err)
		}
		if got := macJobArgs(after); !reflect.DeepEqual(got, []string{program, "-own", name, "connect", "r"}) {
			t.Errorf("%s: the job starts %v", old, got)
		}
		after["ProgramArguments"] = before["ProgramArguments"]
		if !reflect.DeepEqual(after, before) {
			t.Errorf("%s: more of the plist changed", old)
		}
		if got := read(filepath.Join(conf, "manifest")); got != "INSTALLED_BIN="+name+"\nINSTALLED_LABEL=x\n" {
			t.Errorf("%s: the manifest: %q", old, got)
		}
		if changed, err := macTakeName(plist, self); err != nil || changed {
			t.Errorf("%s: a second time: changed=%v err=%v", old, changed, err)
		}

		// install.sh again: a newer program under the name it knows, over the link.
		again := filepath.Join(bin, priorName)
		os.Remove(again)
		put(again, "two", 0o755)
		job, _ := macJob(plist)
		if err := macJobWrite(plist, job, []string{program, "-own", again, "connect", "r"}, macAppID); err != nil {
			t.Fatal(err)
		}
		macSigned = func(string) bool { return false }
		if _, err := macTakeName(plist, again); err == nil || read(name) != "one" {
			t.Errorf("%s: a subnsub of somebody's own was written over", old)
		}
		macSigned = func(string) bool { return true }
		if changed, err := macTakeName(plist, again); err != nil || !changed || read(name) != "two" {
			t.Errorf("%s: installed again: changed=%v err=%v %q", old, changed, err, read(name))
		}
		if left, _ := filepath.Glob(filepath.Join(bin, ".*")); len(left) != 0 {
			t.Errorf("%s: left behind: %v", old, left)
		}
	}
}

// On a Mac installed under an older name, by hand: TAKE_NAME_PLIST is its
// service, whose program takes the present name while it runs, and LIVE_HOME
// the home it is in (TestMacAppLive).
func TestMacTakeNameLive(t *testing.T) {
	plist, home := os.Getenv("TAKE_NAME_PLIST"), os.Getenv("LIVE_HOME")
	if plist == "" || home == "" {
		t.Skip("set TAKE_NAME_PLIST and LIVE_HOME on a Mac")
	}
	setHome(t, home)
	job, err := macJob(plist)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range macJobArgs(job) {
		if ownBinaryName(filepath.Base(a)) && filepath.IsAbs(a) && !strings.Contains(a, ".app/") {
			changed, err := macTakeName(plist, a)
			job, _ = macJob(plist)
			t.Logf("changed=%v err=%v %q", changed, err, macJobArgs(job))
			if err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatal("the service names no program of ours")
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
