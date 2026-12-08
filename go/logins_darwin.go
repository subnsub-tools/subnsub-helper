//go:build darwin

package main

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// Read afresh at most this often: reading the unified log takes the Mac a
// while.
const loginsTTLOS = 5 * time.Minute

func loginsSupported() bool { return true }

// loginsListenOS reads netstat: with Remote Login on, launchd listens for
// sshd.
func loginsListenOS(ports []int) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := macRunCap(ctx, 4<<20, "/usr/sbin/netstat", "-an", "-p", "tcp")
	if err != nil {
		return []string{}
	}
	return netstatListen(s, ports)
}

// loginsReadLogsOS reads OpenSSH's lines of the unified log. Tailscale SSH
// does not run on the Mac's Tailscale apps.
func loginsReadLogsOS(ctx context.Context, since, now time.Time) loginsLogs {
	out := loginsLogs{tsSt: "unsupported", openSt: "error"}
	cmd := exec.CommandContext(ctx, "/usr/bin/log", "show", "--style", "syslog",
		"--start", since.In(time.Local).Format("2006-01-02 15:04:05"),
		// The programs on the system volume (in /usr, not /usr/local), which
		// nobody can put another program in place of.
		"--predicate", `(process == "sshd" OR process == "sshd-session" OR process == "sshd-auth") AND processImagePath BEGINSWITH "/usr/" AND NOT processImagePath BEGINSWITH "/usr/local/"`)
	var buf bytes.Buffer
	lw := &limitedWriter{w: &buf, n: loginsReadMax}
	cmd.Stdout = lw
	if err := cmd.Run(); err != nil && buf.Len() == 0 {
		return out
	}
	var lines []logLine
	sc := bufio.NewScanner(&buf)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if l, ok := parseMacLog(sc.Text()); ok {
			lines = append(lines, l)
		}
	}
	out.open, out.openSt, out.openCut = sshdEvents(lines), "ok", lw.over
	return out
}

// loginsOpen opens without waiting: a pipe where a file should be opens at
// once, for loginsFile to turn away.
func loginsOpen(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// loginsKeysMoreOS: keys kept somewhere no pattern of the configuration's
// main part names. None here.
func loginsKeysMoreOS() []loginsKeys { return nil }
