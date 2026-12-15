package main

// settings_sync_test.go — the primary's copy of out's settings: the newest of
// each entry is kept, and a Mac is handed what it has not seen.

import (
	"encoding/json"
	"io"
	"testing"
)

type settingsAnswer struct {
	ID      string                   `json:"id"`
	Rev     int64                    `json:"rev"`
	Entries map[string]settingsEntry `json:"entries"`
}

func settingsAsk(t *testing.T, id string, since int64, entries map[string]settingsEntry) settingsAnswer {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"id": id, "since": since, "entries": entries})
	a := settingsExchange(raw)
	if a.code != "" {
		t.Fatalf("exchange: %q", a.code)
	}
	defer a.body.Close()
	out, _ := io.ReadAll(a.body)
	var got settingsAnswer
	if err := json.Unmarshal(out, &got); err != nil || got.ID == "" {
		t.Fatalf("answer %q: %v", out, err)
	}
	return got
}

func TestSettingsKeepTheNewestOfEachEntry(t *testing.T) {
	f := newPrimaryFixture(t)
	hostReset(t)
	f.primaryOn(t)
	settingsWipe()
	a := settingsAsk(t, "", 0, map[string]settingsEntry{
		"w.Tokyo":    {T: 1000, V: json.RawMessage(`true`)},
		"p.shortcut": {T: 1000, V: json.RawMessage(`"fn"`)},
	})
	if a.Rev != 2 || len(a.Entries) != 2 {
		t.Fatalf("first: %+v", a)
	}
	// Another Mac: an older shortcut does not replace the newer, a removal
	// that is later does, and it is handed what it has not seen.
	b := settingsAsk(t, "", 0, map[string]settingsEntry{
		"p.shortcut": {T: 900, V: json.RawMessage(`"f5"`)},
		"w.Tokyo":    {T: 2000, V: json.RawMessage(`null`)},
	})
	if string(b.Entries["p.shortcut"].V) != `"fn"` || string(b.Entries["w.Tokyo"].V) != `null` || b.Rev != 3 {
		t.Fatalf("second: %+v", b)
	}
	// The first Mac asks from where it was: only the removal is new to it.
	c := settingsAsk(t, a.ID, a.Rev, nil)
	if len(c.Entries) != 1 || c.Entries["w.Tokyo"].T != 2000 {
		t.Fatalf("since: %+v", c)
	}
	// Read again from the disk, as after a restart; a Mac that knew another
	// copy is given all of it.
	settingsState.Lock()
	settingsState.path = ""
	settingsState.Unlock()
	if d := settingsAsk(t, "another", 3, nil); d.ID != a.ID || len(d.Entries) != 2 || d.Rev != 3 {
		t.Fatalf("after a restart: %+v", d)
	}
}
