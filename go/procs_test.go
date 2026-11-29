package main

import "testing"

func TestProcsParsePcpu(t *testing.T) {
	got := procsParsePcpu("    1   0.0\n  412  12.5\n  900  3,4\nbad line here\n 77 x\n")
	if len(got) != 3 || got[412] != 12.5 || got[900] != 3.4 || got[1] != 0 {
		t.Fatalf("pcpu: %v", got)
	}
}
