//go:build !darwin && !windows

package main

import "testing"

// A processor is a line of its own after the line for them all.
func TestStatCores(t *testing.T) {
	for stat, want := range map[string]int{
		"cpu  10 0 5 100\ncpu0 5 0 2 50\ncpu1 5 0 3 50\nintr 9 0 1\ncpu 1\n": 2,
		"cpu  10 0 5 100\nintr 9\n": 0,
		"":                          0,
	} {
		if got := statCores(stat); got != want {
			t.Errorf("%q: %d processors, want %d", stat, got, want)
		}
	}
}
