package main

import (
	"slices"
	"strings"
	"testing"
)

func TestMacGuide(t *testing.T) {
	t.Setenv("SUBNSUB_MONITOR_TOKEN", "not-for-a-window")
	t.Setenv("HOME", "/h")
	const app, self = "/h/subnsub-helper.app", "/h/.local/bin/subnsub"
	for _, c := range []struct{ answers, file string }{{"app", app}, {"helper", self}, {"", self}} {
		cmd := macGuide(app, self, c.answers, "/h/put.sock")
		want := []string{app + "/Contents/MacOS/subnsub-guide", "-file", c.file, "-sock", "/h/put.sock"}
		if !slices.Equal(cmd.Args, want) {
			t.Errorf("answers %q: %q, want %q", c.answers, cmd.Args, want)
		}
		if !slices.Contains(cmd.Env, "HOME=/h") {
			t.Errorf("no HOME in %q", cmd.Env)
		}
		for _, e := range cmd.Env {
			if strings.HasPrefix(e, "SUBNSUB_") {
				t.Errorf("the guide is given %s", strings.SplitN(e, "=", 2)[0])
			}
		}
		if cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setsid {
			t.Error("the guide would end with the service")
		}
	}
}

// The packed app has the guide and its words, in every language out has them.
func TestMacAppHasGuide(t *testing.T) {
	files, err := macAppFiles(macAppTgz)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{macGuideProgram, "Contents/Resources/guide.json"} {
		i := slices.IndexFunc(files, func(f macAppEntry) bool { return f.name == macAppFile+"/"+want })
		if i < 0 {
			t.Errorf("%s is not in the app", want)
		} else if want == macGuideProgram && files[i].mode&0o111 == 0 {
			t.Errorf("%s cannot be started", want)
		}
	}
}
