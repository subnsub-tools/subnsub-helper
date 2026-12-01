package main

import (
	"testing"
	"time"
)

func TestProcsParsePcpu(t *testing.T) {
	got := procsParsePcpu("    1   0.0\n  412  12.5\n  900  3,4\nbad line here\n 77 x\n")
	if len(got) != 3 || got[412] != 12.5 || got[900] != 3.4 || got[1] != 0 {
		t.Fatalf("pcpu: %v", got)
	}
}

func TestProcsParseIO(t *testing.T) {
	raw := "rchar: 323934931\nwchar: 323929600\nsyscr: 632687\nsyscw: 632675\nread_bytes: 4096\nwrite_bytes: 323932160\ncancelled_write_bytes: 0\n"
	if v, ok := procsParseIO(raw); !ok || v != 4096+323932160 {
		t.Fatalf("io: %v %v", v, ok)
	}
	if _, ok := procsParseIO("rchar: 1\nwchar: 2\n"); ok {
		t.Fatal("no read_bytes, parsed")
	}
}

func TestProcsIORate(t *testing.T) {
	got := procsIORate(map[int]uint64{1: 100, 2: 500, 3: 9}, map[int]uint64{1: 1100, 2: 400, 4: 50}, 500*time.Millisecond)
	if len(got) != 1 || got[1] != 2000 {
		t.Fatalf("rate: %v", got)
	}
	if len(procsIORate(map[int]uint64{1: 1}, map[int]uint64{1: 2}, 0)) != 0 {
		t.Fatal("no time, a rate")
	}
}

func TestProcsState(t *testing.T) {
	cases := []struct {
		first, now byte
		hung       bool
		want       string
	}{
		{'S', 'S', false, ""},
		{'S', 'R', true, "hung"},
		{'S', 'Z', false, "zombie"},
		{'T', 'T', false, "stopped"},
		{'S', 't', false, "stopped"},
		{'D', 'D', false, "disk"},
		{'U', 'U', false, "disk"},
		{'S', 'D', false, ""},
		{0, 'U', false, ""},
	}
	for _, c := range cases {
		if got := procsState(taskRead{state: c.first}, taskRead{state: c.now}, c.hung); got != c.want {
			t.Errorf("%c then %c (hung %v): %q, want %q", c.first, c.now, c.hung, got, c.want)
		}
	}
}

func TestProcsParseMacPS(t *testing.T) {
	cpu, now := procsParseMacPS("    1   0.0 Ss   197:01.00\n  587  28,1 Rs   6507:50.87\n  900   0.0 Z      0:00.00\nbad\n 12 1.0 S\n")
	if len(cpu) != 3 || cpu[587] != 28.1 || now[1].state != 'S' || now[900].state != 'Z' {
		t.Fatalf("ps: %v %+v", cpu, now)
	}
	if d := now[1].cpuSec - (197*60 + 1); d > 0.001 || d < -0.001 {
		t.Fatalf("time: %v", now[1].cpuSec)
	}
	for in, want := range map[string]float64{"0:00.94": 0.94, "1:02:03.5": 3723.5, "2-01:00:00": 2*86400 + 3600, "12:30,25": 750.25} {
		if got, ok := procsParseMacTime(in); !ok || got-want > 0.001 || want-got > 0.001 {
			t.Errorf("%s: %v %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "x", "1", "1:2:3:4", "-1:00"} {
		if _, ok := procsParseMacTime(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
	if s := procsParseMacStates("  1 Ss\n 44 U\nx\n"); len(s) != 2 || s[44].state != 'U' {
		t.Fatalf("states: %+v", s)
	}
}

func TestProcsParseThreads(t *testing.T) {
	raw := "USER   PID   TT   %CPU STAT PRI     STIME     UTIME COMMAND\n" +
		"root     1   ??    0.0 S    31T   0:00.94   0:00.27 /sbin/launchd 1\n" +
		"         1         0.0 S    20T   0:00.00   0:00.00               1\n" +
		"hopo   490   ??    0.0 S    31T   0:46.19   1:32.37 /Applications/A 2 490\n"
	if got := procsParseThreads(raw); len(got) != 2 || got[1] != 2 || got[490] != 1 {
		t.Fatalf("threads: %v", got)
	}
	if h := procsParseHung("[412, 1, 900]\n"); len(h) != 2 || !h[412] || !h[900] {
		t.Fatalf("hung: %v", h)
	}
	if procsParseHung("") != nil || procsParseHung("garbage") != nil {
		t.Fatal("no answer read as one")
	}
}
