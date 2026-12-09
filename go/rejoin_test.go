package main

import (
	"encoding/json"
	"testing"
)

// The mark the installer leaves rides the push that follows, reading or
// beacon, and nothing says it otherwise.
func TestRejoinMark(t *testing.T) {
	setHome(t, t.TempDir())
	if rejoinDue() {
		t.Fatal("a mark before any was left")
	}
	said := func(rejoin bool) bool {
		b, err := json.Marshal(pushBodyWith(rejoin))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		v, _ := m["rejoin"].(bool)
		return v
	}
	if said(false) {
		t.Fatal("a push without the mark says rejoin")
	}
	if err := rejoinAsk(); err != nil {
		t.Fatal(err)
	}
	if !rejoinDue() || !said(rejoinDue()) {
		t.Fatal("the mark left is not carried")
	}
	rejoinDone()
	if rejoinDue() {
		t.Fatal("the mark stands after a push was accepted")
	}
	rejoinDone() // twice is nothing
}
