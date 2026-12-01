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
