package main

import (
	"fmt"
	"strings"
	"testing"
)

// The tiles the relay's alert is told of: bad ones only, and one whose bad
// value is stale or whose command failed is held, neither raised nor ended.
func TestTilesBad(t *testing.T) {
	tiles := []Tile{
		{ID: "a", Name: "A", Type: "status", State: "bad", Text: "down since 02:14"},
		{ID: "b", Name: "B", Type: "status", State: "warn"},
		{ID: "c", Name: "C", Type: "gauge", Value: fp(95), Bad: fp(90), Unit: "celsius"},
		{ID: "d", Name: "D", Type: "gauge", Value: fp(10), Bad: fp(15), Invert: true, Unit: "percent"},
		{ID: "e", Name: "E", Type: "gauge", Value: fp(50), Bad: fp(90)},
		{ID: "f", Name: "F", Type: "status", State: "bad", Stale: true},
		{ID: "g", Name: "G", Type: "status", State: "bad", Error: "exec-failed"},
		{ID: "h", Name: "H", Type: "text", Text: "bad"},
		{ID: "i", Name: "I", Type: "number", Value: fp(12.345), Bad: fp(10), Suffix: "kWh"},
		{ID: "j", Name: "J", Type: "number", Value: fp(99)},
		{ID: "k", Name: "K", Type: "gauge", Value: fp(3 << 30), Bad: fp(1 << 30), Unit: "bytes"},
		{ID: "l", Name: "L", Type: "number", Value: fp(2500000), Bad: fp(1000000), Unit: "bits_s"},
		{ID: "m", Name: "M", Type: "status", State: "ok", Stale: true},
	}
	got := tilesBad(tiles)
	want := []TileAlert{
		{ID: "a", Name: "A", Text: "down since 02:14"},
		{ID: "c", Name: "C", Text: "95 °C"},
		{ID: "d", Name: "D", Text: "10%"},
		{ID: "f", Name: "F", Hold: true},
		{ID: "g", Name: "G", Hold: true},
		{ID: "i", Name: "I", Text: "12.35 kWh"},
		{ID: "k", Name: "K", Text: "3 GB"},
		{ID: "l", Name: "L", Text: "2.5 Mbps"},
	}
	if len(got) != len(want) {
		t.Fatalf("bad tiles: %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("tile %d: %+v, want %+v", i, got[i], want[i])
		}
	}
	var many []Tile
	for i := 0; i < maxTileAlerts+8; i++ {
		many = append(many, Tile{ID: fmt.Sprintf("s%d", i), Name: "S", Type: "status", State: "bad"})
	}
	if n := len(tilesBad(many)); n != maxTileAlerts {
		t.Errorf("%d alerts in one push, want %d", n, maxTileAlerts)
	}
}

// Nothing counts an operator's tiles; a reading too large for its road goes
// with as many of them, from the first, as fit.
func TestFitTiles(t *testing.T) {
	var snap Snapshot
	for i := 0; i < 2000; i++ {
		snap.Custom = append(snap.Custom, Tile{ID: fmt.Sprintf("t%d", i), Name: strings.Repeat("n", 40), Type: "text", Text: strings.Repeat("x", 40), Source: "s"})
	}
	whole := len(dump(snap))
	if fit, left := fitTiles(snap, whole); left != 0 || len(fit.Custom) != 2000 {
		t.Fatalf("a reading that fits lost %d tiles", left)
	}
	const budget = 64 << 10
	fit, left := fitTiles(snap, budget)
	if left == 0 || len(fit.Custom)+left != 2000 {
		t.Fatalf("kept %d, left out %d", len(fit.Custom), left)
	}
	if n := len(dump(fit)); n > budget {
		t.Fatalf("the fitted reading is %d bytes, over %d", n, budget)
	}
	more := fit
	more.Custom = snap.Custom[:len(fit.Custom)+1]
	if n := len(dump(more)); n <= budget {
		t.Fatalf("one more tile would have fitted (%d bytes)", n)
	}
	if fit.Custom[0].ID != "t0" || len(snap.Custom) != 2000 {
		t.Fatal("the first tiles are the ones kept, and the reading itself is left whole")
	}
	if got := relayBody(snap); len(got) > relayBodyBudget {
		t.Fatalf("a push of %d bytes, over %d", len(got), relayBodyBudget)
	}
	// Nothing counts the files either: when their own lines alone do not
	// fit, the reading still goes.
	var wide Snapshot
	for i := 0; i < 3000; i++ {
		wide.CustomSources = append(wide.CustomSources, CustomSource{ID: fmt.Sprintf("file%d", i), Name: strings.Repeat("n", 40), OK: true})
	}
	wide.Custom = []Tile{{ID: "only", Name: "Only", Type: "text", Text: "x", Source: "file0"}}
	if got, left := fitTiles(wide, budget); left != 1 || len(got.CustomSources) == 0 || len(got.CustomSources) == 3000 || len(dump(got)) > budget {
		t.Fatalf("%d sources kept, %d tiles left out, %d bytes", len(got.CustomSources), left, len(dump(got)))
	}
	if got := relayBody(Beacon{Beacon: true}); !strings.Contains(string(got), "\"beacon\":true") {
		t.Fatalf("a beacon goes as it is: %s", got)
	}
}
