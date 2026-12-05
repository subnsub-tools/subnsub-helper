package main

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The cap has to hold as the bytes ARRIVE, and it must not make the child's
// write fail — a short count from an io.Writer turns "we stopped listening"
// into "your command crashed".
func TestCapWriterStopsAtTheCapAndNeverShortWrites(t *testing.T) {
	w := &capWriter{max: 10}
	n, err := w.Write([]byte("0123456789abcdef"))
	if err != nil || n != 16 {
		t.Fatalf("want the whole write claimed, got n=%d err=%v", n, err)
	}
	if got := w.buf.String(); got != "0123456789" {
		t.Fatalf("kept %q", got)
	}
	if !w.over {
		t.Fatal("truncation not recorded")
	}

	// A second write past a full buffer still reports success and still keeps
	// nothing.
	if n, err := w.Write([]byte("more")); err != nil || n != 4 {
		t.Fatalf("second write: n=%d err=%v", n, err)
	}
	if w.buf.Len() != 10 {
		t.Fatalf("buffer grew past the cap: %d", w.buf.Len())
	}
}

func TestCapWriterUnderTheCapIsUntouched(t *testing.T) {
	w := &capWriter{max: 64}
	w.Write([]byte("hello"))
	w.Write([]byte(" world"))
	if got := w.buf.String(); got != "hello world" {
		t.Fatalf("got %q", got)
	}
	if w.over {
		t.Fatal("claimed truncation it did not do")
	}
}

// The switch is a FILE, and everything that is not that file is off. This is
// the whole security posture of the feature, so it gets a test rather than a
// comment.
func TestConsoleIsOffWithoutTheFile(t *testing.T) {
	setHome(t, t.TempDir())
	t.Setenv(consoleEnvVar, "")
	if consoleEnabled() {
		t.Fatal("console on with no file and no env")
	}
	if err := setConsole(true); err != nil {
		t.Fatalf("setConsole(true): %v", err)
	}
	if !consoleEnabled() {
		t.Fatal("console still off after being switched on")
	}
	if err := setConsole(false); err != nil {
		t.Fatalf("setConsole(false): %v", err)
	}
	if consoleEnabled() {
		t.Fatal("console still on after being switched off")
	}
	// Off twice is not an error — `console off` on a machine that never had it
	// on is a thing a config-management run will do every time it runs.
	if err := setConsole(false); err != nil {
		t.Fatalf("second setConsole(false): %v", err)
	}
}

func TestConsoleEnvOverridesTheFile(t *testing.T) {
	setHome(t, t.TempDir())
	t.Setenv(consoleEnvVar, "1")
	if !consoleEnabled() {
		t.Fatal("MON_CONSOLE=1 did not enable it")
	}
	// And the off direction, which matters more: an operator who sets
	// MON_CONSOLE=0 in a unit file must not be overruled by a leftover file.
	t.Setenv(consoleEnvVar, "0")
	if err := setConsole(true); err != nil {
		t.Fatalf("setConsole: %v", err)
	}
	if consoleEnabled() {
		t.Fatal("MON_CONSOLE=0 was overruled by the file")
	}
}

func TestRunConsoleCommandReportsOutputAndExitCode(t *testing.T) {
	needsSh(t)
	r := runConsoleCommand("c1", "printf 'a\\nb\\n'; printf 'e\\n' >&2; exit 3")
	if r.ID != "c1" {
		t.Fatalf("id %q", r.ID)
	}
	if r.Code != 3 {
		t.Fatalf("exit code %d, want 3", r.Code)
	}
	// stdout and stderr land in one stream, the way a terminal shows them.
	if !strings.Contains(r.Out, "a\nb\n") || !strings.Contains(r.Out, "e\n") {
		t.Fatalf("output %q", r.Out)
	}
	if r.Error != "" {
		t.Fatalf("unexpected error %q", r.Error)
	}
}

// The deadline has to end the whole tree, not just the shell. `sleep` inside a
// backgrounded subshell keeps the output pipe open, which is exactly the shape
// that hangs a naive implementation forever.
func TestRunConsoleCommandSurvivesABackgroundedChild(t *testing.T) {
	needsSh(t)
	done := make(chan consoleResult, 1)
	go func() { done <- runConsoleCommand("c2", "(sleep 30 &); echo started") }()
	select {
	case r := <-done:
		if !strings.Contains(r.Out, "started") {
			t.Fatalf("output %q", r.Out)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("a backgrounded grandchild held the command open")
	}
}

// …and the process it left behind has to be GONE, which returning promptly
// does not prove on its own. This is the check the first version of these
// tests was missing: `sleep 300 >/dev/null 2>&1 &` lets the shell exit
// immediately and successfully, so the context deadline never fires and
// nothing kills the sleep unless the process group is taken down after Run.
func TestRunConsoleCommandLeavesNoStrayProcess(t *testing.T) {
	// A marker the pgrep below can find and no other test can collide with.
	marker := "subnsub-console-stray-probe"
	r := runConsoleCommand("c3", "sleep 300 "+marker+" >/dev/null 2>&1 & echo spawned")
	if !strings.Contains(r.Out, "spawned") {
		t.Fatalf("command did not run: %q %v", r.Out, r.Error)
	}
	// The kill is a signal, not a synchronous reap; give the scheduler a beat.
	deadline := time.Now().Add(5 * time.Second)
	for {
		out, _ := exec.Command("pgrep", "-f", marker).Output()
		if len(strings.TrimSpace(string(out))) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("a backgrounded process outlived its command: pids %s",
				strings.TrimSpace(string(out)))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// The relay paces this loop, so what it may ask for is bounded here rather
// than trusted. A hostile or broken relay must not be able to make a fleet
// hammer anything, nor to park a console far enough out that it looks dead.
func TestConsoleWaitClampsWhateverTheRelaySays(t *testing.T) {
	fb := 10 * time.Second
	cases := []struct {
		next int
		want time.Duration
	}{
		{0, fb},                // absent: an older relay, unchanged behaviour
		{-5, fb},               // nonsense: same
		{10, 10 * time.Second}, // the warm cadence
		{60, 60 * time.Second}, // the cold one
		{1, consoleMinWait},    // floor: no hammering
		{4, consoleMinWait},
		{999999, consoleMaxWait}, // ceiling: slow, never silent
	}
	for _, c := range cases {
		if got := consoleWait(c.next, fb); got != c.want {
			t.Fatalf("consoleWait(%d) = %v, want %v", c.next, got, c.want)
		}
	}
}

// A shell line rides the tunnel alone (user 2026-10-06): the mailbox refuses
// one whatever it is signed with — "sh", and the bare line an older relay
// sends with no kind at all — and still passes every closed kind on to
// runCommand, which judges those (and refuses one it does not know) as before.
func TestMailboxRefusesShellLines(t *testing.T) {
	for _, kind := range []string{"", "sh"} {
		if got := mailboxRefusal(consoleCmd{ID: "c1", Kind: kind, Cmd: "uptime"}); got != "tunnel-only" {
			t.Fatalf("kind %q: mailbox took a shell line (%q)", kind, got)
		}
		if got := mailboxRefusal(consoleCmd{ID: "c2", Kind: kind, Cmd: "uptime", Sig: "x", IssuedAt: 1}); got != "tunnel-only" {
			t.Fatalf("kind %q: a signature let a shell line through the mailbox (%q)", kind, got)
		}
	}
	for _, kind := range []string{"update", "refresh", "rename", "allow", "inspect", "pty", "something-new"} {
		if got := mailboxRefusal(consoleCmd{ID: "c3", Kind: kind}); got != "" {
			t.Fatalf("kind %q refused by the mailbox gate (%q); runCommand is its judge", kind, got)
		}
	}
}

// Diagnostics follow the probe alone (2026-10-13): no marker file, no
// environment variable, and never a reason for the console to be on.
func TestDiagnosticsFollowTheProbeAndImplyNoConsole(t *testing.T) {
	setHome(t, t.TempDir())
	t.Setenv(consoleEnvVar, "")
	t.Setenv("MON_DIAGNOSTICS", "0")
	if diagnosticsEnabled() != diagnosticsAvailable() {
		t.Fatalf("diagnosticsEnabled = %v, available = %v", diagnosticsEnabled(), diagnosticsAvailable())
	}
	if consoleEnabled() {
		t.Fatal("diagnostics being on enabled the shell console")
	}
}

func TestProcessStatAllowsSpacesAndParenthesesInComm(t *testing.T) {
	// After the comm: state(3), fields 4 through 24. utime=14, stime=15,
	// starttime=22 and rss=24 are deliberately distinctive.
	raw := "77 (worker ) name) S 4 5 6 7 8 9 10 11 12 13 7 8 16 17 18 19 20 21 1234 23 99\n"
	start, ticks, rss, ok := parseProcessStat(raw)
	if !ok || ticks != 15 || start != 1234 || rss != 99 {
		t.Fatalf("parsed start=%v ticks=%v rss=%v ok=%v", start, ticks, rss, ok)
	}
}

func TestProcessCPUTotalDoesNotDoubleCountGuests(t *testing.T) {
	got, ok := parseTotalCPUTicks("cpu  1 2 3 4 5 6 7 8 900 1000")
	if !ok || got != 36 {
		t.Fatalf("total=%v ok=%v, want 36 true", got, ok)
	}
}

func TestProcessNameDropsControlsAndBidi(t *testing.T) {
	got := cleanProcessName("  node\n\u202ehidden  ")
	if got != "nodehidden" {
		t.Fatalf("cleaned process name %q", got)
	}
}
