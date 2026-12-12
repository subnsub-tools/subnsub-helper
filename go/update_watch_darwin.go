package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"time"
)

// The job launchd runs this process as; "" where it was not launchd, or not
// as a user's agent with a plist of its own (install.sh writes one).
var launchLabelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,100}$`)

func launchPlist(label string) string {
	home, err := os.UserHomeDir()
	if err != nil || !launchLabelRe.MatchString(label) {
		return ""
	}
	p := filepath.Join(home, "Library", "LaunchAgents", label+".plist")
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}

// watchHandover starts the watch over the handover that is about to be made
// to self. Nothing waits for it, and nothing depends on it.
func watchHandover(self, version string) {
	label := os.Getenv("XPC_SERVICE_NAME")
	prev := self + ".prev"
	if version == "" || launchPlist(label) == "" {
		return
	}
	if _, err := os.Stat(prev); err != nil {
		return
	}
	cmd := exec.Command(prev, "update-watch", "-label", label, "-self", self, "-version", version)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		warnf("update: nobody watches over the handover: %v", err)
		return
	}
	cmd.Process.Release()
}

// runUpdateWatch is `update-watch`, which nobody types (update_watch.go).
func runUpdateWatch(args []string) int {
	fs := flag.NewFlagSet("update-watch", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	label := fs.String("label", "", "")
	self := fs.String("self", "", "")
	version := fs.String("version", "", "")
	if fs.Parse(args) != nil || !filepath.IsAbs(*self) || !validVersion(*version) {
		return 2
	}
	plist := launchPlist(*label)
	installed, err := os.Stat(*self)
	if plist == "" || err != nil {
		return 2
	}
	// The job's end is not this process's.
	signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE, syscall.SIGTERM)
	w := handoverWatch{
		pid: func() (int, bool) { return launchPid(*label) },
		reload: func() error {
			launchctl("unload", plist)
			_, err := launchctl("load", plist)
			return err
		},
		restore: func() error { return restorePrevious(*self, *self+".prev", installed) },
		sleep:   time.Sleep,
	}
	if result := w.run(); result != "" {
		handoverSay(configDir(), handoverNote{At: time.Now().Unix(), Version: *version, From: helperVersion, Result: result})
	}
	return 0
}

func launchctl(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/launchctl", args...).Output()
	return string(out), err
}

var launchPidRe = regexp.MustCompile(`"PID" = (\d+);`)

// launchPid: the job's process, 0 while it has none. False only where
// launchd says it has no such job: one that did not answer in time is asked
// again a second later, as if it had none.
func launchPid(label string) (int, bool) {
	out, err := launchctl("list", label)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.Exited() {
		return 0, false
	}
	m := launchPidRe.FindStringSubmatch(out)
	if m == nil {
		return 0, true
	}
	pid, _ := strconv.Atoi(m[1])
	return pid, true
}
