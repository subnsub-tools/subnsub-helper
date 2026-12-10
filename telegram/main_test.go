package main

import (
	"strings"
	"testing"
	"unicode/utf16"
)

func units(s string) int { return len(utf16.Encode([]rune(s))) }

func TestPieces(t *testing.T) {
	check := func(name, text string, max int, want []string) {
		t.Helper()
		got := pieces(text, max)
		if strings.Join(got, "|") != strings.Join(want, "|") || len(got) != len(want) {
			t.Errorf("%s: %d parts %q…, want %d", name, len(got), short(got), len(want))
		}
		for _, p := range got {
			if units(p) > max && len([]rune(p)) > 1 {
				t.Errorf("%s: a part of %d units, more than %d", name, units(p), max)
			}
		}
	}
	a, b, c := strings.Repeat("a", 3000), strings.Repeat("b", 3000), strings.Repeat("c", 1096)
	check("short", "hello", messageMax, []string{"hello"})
	check("only white space", " \n\t ", messageMax, nil)
	check("no line break: cut at the limit", a+b, messageMax, []string{a + b[:1096], b[1096:]})
	check("a line break in the second half", a+"\n"+b, messageMax, []string{a + "\n", b})
	check("a line break in the first half is not used", "x\n"+a+b, messageMax,
		[]string{"x\n" + a + b[:1094], b[1094:]})
	check("a white-space part is left out", a+"\n"+strings.Repeat(" ", 4096)+"\n"+c, messageMax,
		[]string{a + "\n", "\n" + c})
	emoji := strings.Repeat("😀", 3000) // two units each
	check("never a character cut in two", emoji, messageMax,
		[]string{strings.Repeat("😀", 2048), strings.Repeat("😀", 952)})
	check("a character longer than the limit", "😀😀", 1, []string{"😀", "😀"})
}

func TestSentRecord(t *testing.T) {
	s := &shelf{sent: map[string]int{}}
	if s.sentOf("a") != 0 || s.sentOf("") != 0 {
		t.Fatal("a new record holds something")
	}
	s.note("a", 2)
	s.note("", 5)
	if s.sentOf("a") != 2 || s.sentOf("") != 0 {
		t.Fatalf("a: %d, none: %d", s.sentOf("a"), s.sentOf(""))
	}
	for i := 0; i < sentMax; i++ {
		s.note(strings.Repeat("x", i%7)+string(rune('a'+i%26))+strings.Repeat("y", i/26), 1)
	}
	if len(s.sent) > sentMax {
		t.Fatalf("%d remembered, more than %d", len(s.sent), sentMax)
	}
}

func short(parts []string) []string {
	out := make([]string, len(parts))
	for i, p := range parts {
		if len(p) > 12 {
			p = p[:12]
		}
		out[i] = p
	}
	return out
}
