package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// The guide to Full Disk Access on a Mac without out: the small app's own
// (macapp/guide.swift), a window beside System Settings with the steps, and
// with what is dragged into the list. The person need not look for that, in
// hidden folders. out is asked first and shows its own where it runs
// (put_guide.go); this one is started where nobody took the request.

const macGuideProgram = "Contents/MacOS/subnsub-guide"

// accessGuideSys has a guide shown, and says whether one is.
func accessGuideSys(name string) bool {
	if putGuideAsk("disk", name) {
		return true
	}
	app, err := macAppPath()
	if err != nil {
		return false
	}
	self, err := os.Executable()
	if err != nil {
		return false
	}
	if real, err := filepath.EvalSymlinks(self); err == nil {
		self = real
	}
	cmd := macGuide(app, self, macAnswers(), putSockPath())
	if _, err := os.Stat(cmd.Path); err != nil {
		return false // an app from before it had one, or none
	}
	if err := cmd.Start(); err != nil {
		warnf("guide: %v", err)
		return false
	}
	go cmd.Wait()
	return true
}

// macGuide is the guide's command. The list holds whoever answers for the
// folders (appicon_darwin.go): the app, or this program's own file.
func macGuide(app, self, answers, sock string) *exec.Cmd {
	file := self
	if answers == "app" {
		file = app
	}
	cmd := exec.Command(filepath.Join(app, macGuideProgram), "-file", file, "-sock", sock)
	cmd.Dir = "/"
	// The service's environment holds its token: the guide gets what a window
	// needs, no more.
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	for _, k := range []string{"HOME", "USER", "LOGNAME", "TMPDIR", "__CF_USER_TEXT_ENCODING"} {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	// macOS 27.3 quits this program before the switch takes effect, and launchd
	// ends what is left of a service's group: the guide is in none of ours.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd
}
