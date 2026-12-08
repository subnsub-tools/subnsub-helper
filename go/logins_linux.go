//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"os/user"
	"sort"
	"strconv"
	"syscall"
	"time"
)

// Read afresh at most this often.
const loginsTTLOS = time.Minute

func loginsSupported() bool { return true }

// loginsListenOS is where something listens on the ports, from the
// kernel's socket tables.
func loginsListenOS(ports []int) []string {
	want := map[int]bool{}
	for _, p := range ports {
		want[p] = true
	}
	seen := map[string]bool{}
	out := []string{}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, _, err := readHead(f, 16<<20)
		if err != nil {
			continue
		}
		for _, s := range procListen(string(b), want) {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	sort.Strings(out)
	return out
}

// loginsReadLogsOS reads the journal where systemd keeps one, else the
// syslog files.
func loginsReadLogsOS(ctx context.Context, since, now time.Time) loginsLogs {
	var out loginsLogs
	if journalOK() {
		// Without one of the groups that read the system's journal,
		// journalctl shows a user only their own, and says nothing of it.
		if !journalReadable() {
			out.openSt, out.tsSt = "denied", "denied"
			return out
		}
		// By what the journal itself records of the sender (the
		// program's name and the user it runs as), not the name a line
		// gives itself, which any program can: OpenSSH logs as root,
		// what its unprivileged part writes passed on by the part that
		// is root (OpenSSH's privilege separation); tailscaled runs as
		// root in its own service.
		open, cut, err := journalLines(ctx, since, "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth", "_UID=0")
		out.open, out.openCut, out.openSt = sshdEvents(open), cut, loginsStateOf(err)
		ts, cut, err := journalLines(ctx, since, "_SYSTEMD_UNIT=tailscaled.service", "_COMM=tailscaled", "_UID=0")
		out.ts, out.tsCut, out.tsSt = tsEvents(ts), cut, loginsStateOf(err)
		out.from = journalStart(ctx, since)
		return out
	}
	// Without a journal, the syslog files say only the name each line
	// gives itself: a program on this machine could write one as sshd.
	files := []string{"/var/log/auth.log", "/var/log/secure", "/var/log/messages", "/var/log/syslog"}
	lines, st, cut := syslogLines(files, map[string]bool{"sshd": true, "sshd-session": true, "sshd-auth": true, "tailscaled": true}, since, now)
	out.open, out.openSt, out.openCut = sshdEvents(lines), st, cut
	out.ts, out.tsSt, out.tsCut = tsEvents(lines), st, cut
	return out
}

// loginsOpen opens without waiting: a pipe where a file should be opens at
// once, for loginsFile to turn away.
func loginsOpen(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

func loginsStateOf(err error) string {
	if err != nil {
		return "error"
	}
	return "ok"
}

func journalOK() bool {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return false
	}
	fi, err := os.Stat("/run/systemd/journal")
	return err == nil && fi.IsDir()
}

// journalReadable: root, or in a group that reads the system's journal.
func journalReadable() bool {
	if os.Geteuid() == 0 {
		return true
	}
	gids, err := os.Getgroups()
	if err != nil {
		return false
	}
	for _, name := range []string{"systemd-journal", "adm", "wheel"} {
		g, err := user.LookupGroup(name)
		if err != nil {
			continue
		}
		for _, id := range gids {
			if strconv.Itoa(id) == g.Gid {
				return true
			}
		}
	}
	return false
}

// journalLines is the journal's lines since a time for the filter, oldest
// first. It is read newest first, so what is left out of a long one is the
// oldest; the bool says something was.
func journalLines(ctx context.Context, since time.Time, filter ...string) ([]logLine, bool, error) {
	args := append([]string{"--no-pager", "-q", "-o", "short-unix", "--reverse", "--since=@" + strconv.FormatInt(since.Unix(), 10)}, filter...)
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	var buf bytes.Buffer
	lw := &limitedWriter{w: &buf, n: loginsReadMax}
	cmd.Stdout = lw
	if err := cmd.Run(); err != nil && buf.Len() == 0 {
		return nil, false, err
	}
	if lw.over {
		// The last line kept is cut short.
		if i := bytes.LastIndexByte(buf.Bytes(), '\n'); i >= 0 {
			buf.Truncate(i + 1)
		}
	}
	var out []logLine
	sc := bufio.NewScanner(&buf)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if l, ok := parseShortUnix(sc.Text()); ok {
			out = append(out, l)
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, lw.over, nil
}

// journalStart is when the journal starts, when that is after since; zero
// when it reaches back further, or that cannot be told.
func journalStart(ctx context.Context, since time.Time) time.Time {
	at := "@" + strconv.FormatInt(since.Unix(), 10)
	// An entry from before since: the journal reaches back that far.
	if _, ok := journalFirst(ctx, "--reverse", "--until="+at); ok || ctx.Err() != nil {
		return time.Time{}
	}
	l, ok := journalFirst(ctx, "--since="+at)
	if !ok {
		return time.Time{}
	}
	if p, ok := parseShortUnix(l); ok {
		return p.at
	}
	return time.Time{}
}

// journalFirst is the first line journalctl gives for the arguments, read
// without waiting for the rest.
func journalFirst(ctx context.Context, args ...string) (string, bool) {
	cmd := exec.CommandContext(ctx, "journalctl", append([]string{"--no-pager", "-q", "-o", "short-unix"}, args...)...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return "", false
	}
	if err := cmd.Start(); err != nil {
		return "", false
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	line, ok := "", false
	if sc.Scan() {
		line, ok = sc.Text(), true
	}
	cmd.Process.Kill()
	cmd.Wait()
	return line, ok
}

// loginsKeysMoreOS: keys kept somewhere no pattern of the configuration's
// main part names. None here.
func loginsKeysMoreOS() []loginsKeys { return nil }
