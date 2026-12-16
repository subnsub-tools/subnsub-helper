package main

import (
	"strings"
	"testing"
)

// A press names one tile or a short list of them, and nothing else.
func TestForceTargets(t *testing.T) {
	for s, want := range map[string]bool{
		"codex":                      true,
		"claude@2":                   true,
		"codex,claude@2,antigravity": true,
		"a,b,c,d,e,f,g,h":            true,
		"a,b,c,d,e,f,g,h,i":          false,
		"codex,codex":                false,
		"codex,":                     false,
		",codex":                     false,
		"codex,,claude":              false,
		"codex, claude":              false,
		"codex,Claude":               false,
		"":                           false,
		strings.Repeat("a", 41):      false,
		"a1,a2,a3,a4,a5,a6,a7," + strings.Repeat("z", 40): true,
	} {
		if got := forceTargets(s); got != want {
			t.Errorf("forceTargets(%q) = %v, want %v", s, got, want)
		}
	}
}

// Each id of a list is pressed as its own, and the others are not.
func TestQuotaForceForAList(t *testing.T) {
	before := map[string]uint64{}
	for _, id := range []string{"zz-one", "zz-two", "zz-three"} {
		before[id] = forceGen(id)
	}
	quotaForceFor("zz-one,zz-two")
	if forceGen("zz-one") == before["zz-one"] || forceGen("zz-two") == before["zz-two"] {
		t.Fatal("a listed provider was not pressed")
	}
	if forceGen("zz-three") != before["zz-three"] {
		t.Fatal("a provider that was not listed was pressed")
	}
}
