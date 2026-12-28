//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A journalctl that answers from a file of lines, oldest first: newest
// first with --reverse, and from the second --since names.
func fakeJournal(t *testing.T) (file string) {
	t.Helper()
	dir := t.TempDir()
	file = filepath.Join(dir, "lines")
	script := filepath.Join(dir, "journalctl")
	body := "#!/bin/sh\nrev=0; since=0\nfor a in \"$@\"; do case \"$a\" in --reverse) rev=1;; --since=@*) since=${a#--since=@};; esac; done\n" +
		"echo \"$*\" >> " + file + ".calls\n" +
		"if [ $rev = 1 ]; then awk -v s=$since '$1+0 >= s' " + file + " | tac; else awk -v s=$since '$1+0 >= s' " + file + "; fi\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	old := journalCmd
	journalCmd = script
	t.Cleanup(func() { journalCmd = old })
	return file
}

func TestJournalLinesKeptBetweenReads(t *testing.T) {
	file := fakeJournal(t)
	now := time.Unix(1798480000, 0)
	since := now.Add(-24 * time.Hour)
	line := func(at int64, frac int, ident, msg string) string {
		return fmt.Sprintf("%d.%06d host %s[7]: %s\n", at, frac, ident, msg)
	}
	t0 := now.Unix() - 3600
	first := line(t0, 1, "tailscaled", "magicsock: noise") +
		line(t0+1, 1, "tailscaled", "ssh-conn-a: handling conn: 100.64.0.1:5->root@100.64.0.2:22") +
		line(t0+2, 1, "tailscaled", "ssh-conn-a: starting session: sess-1") +
		line(t0+2, 2, "tailscaled", "wgengine: more noise")
	if err := os.WriteFile(file, []byte(first), 0o600); err != nil {
		t.Fatal(err)
	}
	var k journalKept
	ctx := context.Background()
	got, cut, err := journalLines(ctx, &k, since, journalTS)
	if err != nil || cut || len(got) != 2 || !strings.HasPrefix(got[0].msg, "ssh-conn-a: handling") || !strings.HasPrefix(got[1].msg, "ssh-conn-a: starting") {
		t.Fatalf("first read: %v %v %+v", err, cut, got)
	}
	if evs := tsEvents(got); len(evs) != 1 || !evs[0].ok {
		t.Fatalf("events: %+v", evs)
	}
	// Nothing new: the same lines, none twice, though the journal gives the
	// last second again.
	if got, _, _ = journalLines(ctx, &k, since, journalTS); len(got) != 2 {
		t.Fatalf("second read: %+v", got)
	}
	// New lines, one in the second the last read ended in.
	more := line(t0+2, 3, "tailscaled", "ssh-session(sess-1): starting pty command") +
		line(t0+9, 0, "tailscaled", "ssh-conn-b: handling conn: 100.64.0.3:5->root@100.64.0.2:22")
	f, _ := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(more)
	f.Close()
	got, cut, err = journalLines(ctx, &k, since, journalTS)
	if err != nil || cut || len(got) != 4 || !strings.HasPrefix(got[3].msg, "ssh-conn-b") {
		t.Fatalf("third read: %v %v %+v", err, cut, got)
	}
	if evs := tsEvents(got); len(evs) != 1 || !evs[0].pty {
		t.Fatalf("events after more: %+v", evs)
	}
	calls, _ := os.ReadFile(file + ".calls")
	c := strings.Split(strings.TrimSpace(string(calls)), "\n")
	if len(c) != 3 || !strings.Contains(c[0], "--reverse") || strings.Contains(c[1], "--reverse") || !strings.Contains(c[2], fmt.Sprintf("--since=@%d", t0+2)) {
		t.Fatalf("calls: %q", c)
	}
	// A day on, the lines are out of the span, and the journal is read whole
	// again.
	got, _, err = journalLines(ctx, &k, now.Add(48*time.Hour), journalTS)
	if err != nil || len(got) != 0 || k.size != 0 {
		t.Fatalf("a day on: %v %+v %d", err, got, k.size)
	}
}

func TestJournalLinesSizeKept(t *testing.T) {
	file := fakeJournal(t)
	now := time.Unix(1798480000, 0)
	since := now.Add(-24 * time.Hour)
	// More than is kept: 100 KiB a line.
	pad := strings.Repeat("x", 100<<10)
	var b strings.Builder
	n := journalKeepMax/(100<<10) + 20
	t0 := now.Unix() - int64(n) - 10
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "%d.000000 host sshd[%d]: %s\n", t0+int64(i), i, pad)
	}
	if err := os.WriteFile(file, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	var k journalKept
	got, cut, err := journalLines(context.Background(), &k, since, journalSSHD)
	if err != nil || !cut || len(got) == 0 || len(got) >= n || k.size > journalKeepMax {
		t.Fatalf("whole: %v cut %v n %d size %d", err, cut, len(got), k.size)
	}
	// The newest are the ones kept, oldest first.
	if got[len(got)-1].pid != n-1 || got[0].pid != n-len(got) {
		t.Fatalf("kept %d..%d of %d", got[0].pid, got[len(got)-1].pid, n)
	}
	// More lines: the oldest kept go, the size holds.
	f, _ := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
	for i := 0; i < 5; i++ {
		fmt.Fprintf(f, "%d.000000 host sshd[%d]: %s\n", now.Unix()-5+int64(i), n+i, pad)
	}
	f.Close()
	got, cut, err = journalLines(context.Background(), &k, since, journalSSHD)
	if err != nil || !cut || k.size > journalKeepMax || got[len(got)-1].pid != n+4 {
		t.Fatalf("more: %v cut %v size %d last %d", err, cut, k.size, got[len(got)-1].pid)
	}
}

func TestJournalLinesNoJournalctl(t *testing.T) {
	old := journalCmd
	journalCmd = filepath.Join(t.TempDir(), "none")
	defer func() { journalCmd = old }()
	var k journalKept
	if _, _, err := journalLines(context.Background(), &k, time.Now().Add(-time.Hour), journalSSHD); err == nil {
		t.Fatal("no error without journalctl")
	}
}

func TestMemLimitFor(t *testing.T) {
	for _, c := range []struct {
		total float64
		want  int64
	}{{0, 0}, {913 << 20, 913 << 20 / 3}, {512 << 20, 256 << 20}, {2 << 30, 0}, {24 << 30, 0}} {
		if got := memLimitFor(c.total); got != c.want {
			t.Errorf("memLimitFor(%v) = %d, want %d", c.total, got, c.want)
		}
	}
}
