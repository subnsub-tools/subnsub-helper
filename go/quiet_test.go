package main

import (
	"testing"
)

func TestQuietPrint(t *testing.T) {
	base := Beacon{Beacon: true, AgentID: "a", HelperVersion: "1", DirectAddr: "tcX", Store: "off", CapturedAt: 100, Passkeys: []string{"p"}}
	p0, ok := quietPrint(base)
	if !ok || p0 == "" {
		t.Fatalf("a directory entry has a print: %q %v", p0, ok)
	}
	moved := base
	moved.CapturedAt, moved.UpdateNext, moved.X = 130, 999, &sealBox{}
	moved.Hist = []histRow{{}}
	moved.Spaces = []Space{{}}
	moved.New = true
	if p, ok := quietPrint(moved); !ok || p != p0 {
		t.Fatalf("what moves by itself changed the print: %q / %q", p, p0)
	}
	for name, f := range map[string]func(*Beacon){
		"address":  func(b *Beacon) { b.DirectAddr = "tcY" },
		"version":  func(b *Beacon) { b.HelperVersion = "2" },
		"switch":   func(b *Beacon) { b.Console = true },
		"passkeys": func(b *Beacon) { b.Passkeys = []string{"p", "q"} },
		"sealed":   func(b *Beacon) { b.sealedSays = "name" },
		"run":      func(b *Beacon) { b.Run = "r" },
		"alert":    func(b *Beacon) { b.TilesBad = []TileAlert{{}} },
	} {
		c := base
		f(&c)
		if p, ok := quietPrint(c); !ok || p == p0 {
			t.Fatalf("%s: the print did not change", name)
		}
	}
	for name, v := range map[string]any{
		"a reading":    Snapshot{},
		"a sealed one": Beacon{Beacon: false, Sealed: true},
		"a rejoin":     Beacon{Beacon: true, Rejoin: true},
		"outage rows":  Beacon{Beacon: true, Outages: []outageRow{{}}},
		"reach rows":   Beacon{Beacon: true, Reach: []outageRow{{}}},
	} {
		if _, ok := quietPrint(v); ok {
			t.Fatalf("%s is always sent", name)
		}
	}
}

func TestRelayEvery(t *testing.T) {
	defer relayEverySec.Store(0)
	var b *hintBox
	for _, c := range []struct {
		body string
		want int64
	}{
		{`{"ok":true,"poll":false,"every":300}`, 300},
		{`{"ok":true,"poll":false}`, 0},
		{`{"ok":true,"poll":false,"every":300}`, 300},
		{`not json`, 0},
		{`{"ok":true,"every":5}`, 0},
		{`{"ok":true,"every":-1}`, 0},
		{`{"ok":true,"every":86400}`, relayEveryMax},
		{`{"ok":true,"every":"300"}`, 0},
	} {
		b.absorb([]byte(c.body))
		if got := relayEverySec.Load(); got != c.want {
			t.Fatalf("%s: every %d, want %d", c.body, got, c.want)
		}
	}
}
