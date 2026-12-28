//go:build linux

package main

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Read afresh at most this often.
const loginsTTLOS = 3 * time.Minute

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
		journalCache.Lock()
		defer journalCache.Unlock()
		open, cut, err := journalLines(ctx, &journalCache.open, since, journalSSHD, "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth", "_UID=0")
		out.open, out.openCut, out.openSt = sshdEvents(open), cut, loginsStateOf(err)
		ts, cut, err := journalLines(ctx, &journalCache.ts, since, journalTS, "_SYSTEMD_UNIT=tailscaled.service", "_COMM=tailscaled", "_UID=0")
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

// journalKept is the lines of one of the journal's logs that the logins
// are counted from, kept between reads: the journal is read whole for the
// span once, and from where the last read ended after that. Only the lines
// a login is read from are kept, at most journalKeepMax of them by size, so
// a busy log costs this process neither its memory nor the machine's disk
// on every read (2026-12-29: on a machine with 1 GB a day of tailscaled's
// log was read into memory every minute, and the machine stopped).
type journalKept struct {
	lines []logLine
	size  int
	// last: the newest line seen, kept or not; the next read starts there.
	last time.Time
	// cutAt: the newest line left out for size.
	cutAt time.Time
}

// Kept at most, per log, by the size of its lines.
const journalKeepMax = 8 << 20

var journalCache struct {
	sync.Mutex
	open, ts journalKept
}

// journalCmd is the program read; a variable for the tests.
var journalCmd = "journalctl"

func journalSize(l logLine) int { return len(l.ident) + len(l.msg) + 48 }

// journalLines is the journal's lines since a time for the filter that keep
// takes, oldest first; the bool says some of the span were left out. The
// first read is newest first, so what a long log leaves out is its oldest;
// the reads after it take only what is new.
func journalLines(ctx context.Context, k *journalKept, since time.Time, keep func(logLine) bool, filter ...string) ([]logLine, bool, error) {
	if k.last.IsZero() || k.last.Before(since) {
		*k = journalKept{}
		if err := journalWhole(ctx, k, since, keep, filter); err != nil {
			return nil, false, err
		}
	} else if err := journalMore(ctx, k, keep, filter); err != nil {
		return nil, false, err
	}
	// What is older than the span goes.
	n := 0
	for n < len(k.lines) && k.lines[n].at.Before(since) {
		k.size -= journalSize(k.lines[n])
		n++
	}
	if n > 0 {
		k.lines = append([]logLine(nil), k.lines[n:]...)
	}
	return k.lines, k.cutAt.After(since), nil
}

// journalRun gives each line of journalctl's answer to each, until it says
// to stop; an error only when nothing was read.
func journalRun(ctx context.Context, args []string, each func(logLine) bool) error {
	cmd := exec.CommandContext(ctx, journalCmd, append([]string{"--no-pager", "-q", "-o", "short-unix"}, args...)...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	got, stopped := false, false
	for sc.Scan() {
		got = true
		if l, ok := parseShortUnix(sc.Text()); ok && !each(l) {
			stopped = true
			break
		}
	}
	if stopped || sc.Err() != nil {
		cmd.Process.Kill()
	}
	if err := cmd.Wait(); err != nil && !got {
		return err
	}
	return nil
}

// journalWhole reads the span newest first, and stops where the lines kept
// reach journalKeepMax.
func journalWhole(ctx context.Context, k *journalKept, since time.Time, keep func(logLine) bool, filter []string) error {
	args := append([]string{"--reverse", "--since=@" + strconv.FormatInt(since.Unix(), 10)}, filter...)
	var oldest time.Time
	err := journalRun(ctx, args, func(l logLine) bool {
		if k.last.IsZero() {
			k.last = l.at
		}
		oldest = l.at
		if !keep(l) {
			return true
		}
		if k.size+journalSize(l) > journalKeepMax {
			k.cutAt = l.at
			return false
		}
		k.lines = append(k.lines, l)
		k.size += journalSize(l)
		return true
	})
	if err != nil {
		return err
	}
	// Given up on before the start of the span was reached: what is older
	// than the last line read was not seen.
	if ctx.Err() != nil && k.cutAt.IsZero() {
		k.cutAt = oldest
	}
	for i, j := 0, len(k.lines)-1; i < j; i, j = i+1, j-1 {
		k.lines[i], k.lines[j] = k.lines[j], k.lines[i]
	}
	return nil
}

// journalMore reads what the journal got after the last line seen, oldest
// first, and lets the oldest lines kept go where the size is passed.
func journalMore(ctx context.Context, k *journalKept, keep func(logLine) bool, filter []string) error {
	// The journal is asked by the second; the lines of that second already
	// seen are passed over.
	args := append([]string{"--since=@" + strconv.FormatInt(k.last.Unix(), 10)}, filter...)
	from := k.last
	err := journalRun(ctx, args, func(l logLine) bool {
		if !l.at.After(from) {
			return true
		}
		if l.at.After(k.last) {
			k.last = l.at
		}
		if keep(l) {
			k.lines = append(k.lines, l)
			k.size += journalSize(l)
		}
		return true
	})
	if err != nil {
		return err
	}
	n := 0
	for k.size > journalKeepMax && n < len(k.lines) {
		k.size -= journalSize(k.lines[n])
		k.cutAt = k.lines[n].at
		n++
	}
	if n > 0 {
		k.lines = append([]logLine(nil), k.lines[n:]...)
	}
	return nil
}

// journalSSHD and journalTS take the lines the logins are read from
// (sshdEvents, tsEvents).
func journalSSHD(l logLine) bool { return sshdIdents[l.ident] }

func journalTS(l logLine) bool {
	if l.ident != "tailscaled" {
		return false
	}
	m := strings.TrimSpace(l.msg)
	return strings.HasPrefix(m, "ssh-conn-") || strings.HasPrefix(m, "ssh-session(")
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
	cmd := exec.CommandContext(ctx, journalCmd, append([]string{"--no-pager", "-q", "-o", "short-unix"}, args...)...)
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
