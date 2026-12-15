//go:build linux

package main

// A phone runs on a battery, and until now this helper read it as it reads a
// server: the probe every minute, a position every five, the battery and the
// thermal service a few times a minute, whether or not anybody was looking
// and however little charge was left (user 2026-12-15).
//
// So the heavy readings go by one of three paces, chosen from what is already
// in hand:
//
//	full    the phone is on a charger, or a page has this machine's stream
//	        open (and for a few minutes after it closed): everything as before.
//	saving  on battery and nobody looking: the probe every ten minutes with no
//	        position and no catalog, the battery and the temperatures every
//	        two minutes.
//	asleep  on battery, nobody looking, and the charge is low or the phone's
//	        own Battery Saver is on: the probe not at all; the battery still
//	        every two minutes, or a charger would never be noticed.
//
// A page opening the stream, or a charger, ends a wait at once (paceKick).
// What is not paced: the one-second sampler (a few /proc reads, and the
// kernel does not run it while the phone is suspended) and the push to the
// relay, whose silence would read as the phone being down.
//
// Only where the battery service answers: a helper inside an app's sandbox
// has no battery reading, and keeps the pace it always had.
//
// And the owner may pause the readings from the Dashboard (runPhonePace): for
// a time, or until the phone is next on a charger. A pause is the asleep pace
// whoever is looking, kept in a file so it outlives a restart, and ended by
// its time, by the charger, or by Resume.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	paceFull = iota
	paceSaving
	paceAsleep
)

const (
	paceLowPercent      = 20.0
	paceViewerGrace     = 3 * time.Minute
	paceSavingEvery     = 10 * time.Minute // the probe, on battery with nobody looking
	paceSlowBattery     = 2 * time.Minute  // the battery service, off the full pace
	paceSlowTempsSec    = 120.0            // the thermal service, off the full pace
	paceRecheck         = time.Minute      // how long a wait goes before the pace is looked at again
	paceWordSaving      = "saving"
	paceWordAsleep      = "asleep"
	paceWordPaused      = "paused"
	paceWordFullOmitted = ""
	pacePauseFile       = "phone-pace.json"
	pacePauseMin        = 60        // seconds: the shortest pause that may be asked
	pacePauseMax        = 7 * 86400 // and the longest
)

var phonePace struct {
	sync.Mutex
	viewers  int
	lastView time.Time
	batt     *Battery
	gear     int
	// The owner's pause: until this moment (unix seconds), or until a
	// charger. paused says the last look found one in force.
	pauseLoaded  bool
	pauseUntil   int64
	pauseCharger bool
	paused       bool
}

// What the pause file holds.
type pacePauseDoc struct {
	Until   int64 `json:"until,omitempty"`
	Charger bool  `json:"charger,omitempty"`
}

func pacePausePath() string { return filepath.Join(configDir(), pacePauseFile) }

// pacePauseSave writes the pause as it stands, or takes the file away when
// there is none. Called without the lock held.
func pacePauseSave(until int64, charger bool) {
	if until == 0 && !charger {
		os.Remove(pacePausePath())
		return
	}
	if b, err := json.Marshal(pacePauseDoc{Until: until, Charger: charger}); err == nil {
		writeFileAtomic(pacePausePath(), b)
	}
}

// pacePlugged: the phone is on a charger. Power names what it is plugged
// into; a phone held at a charge limit says "idle" with a charger still in it.
func pacePlugged(b *Battery) bool {
	return b != nil && (b.Power != "" || b.State == "charging" || b.State == "full")
}

// One token: a wait that is under way ends, and one that has not begun ends
// as it starts.
var phonePaceWake = make(chan struct{}, 1)

func paceKick() {
	select {
	case phonePaceWake <- struct{}{}:
	default:
	}
}

// paceDecide is the rule, on its own so it can be tested: who is looking,
// the battery as last read, and the phone's Battery Saver.
func paceDecide(viewed bool, b *Battery, saver bool) int {
	if viewed || b == nil || pacePlugged(b) {
		return paceFull
	}
	if saver || b.Percent < paceLowPercent {
		return paceAsleep
	}
	return paceSaving
}

// paceGear is the pace now. A pace that rose since the last look ends the
// probe's wait.
func paceGear() int {
	if !onAndroid() {
		return paceFull
	}
	saver := false
	phoneNow.Lock()
	if p := phoneNow.stream; p != nil && p.State != nil && p.State.PowerSave != nil {
		saver = *p.State.PowerSave
	}
	phoneNow.Unlock()
	phonePace.Lock()
	defer phonePace.Unlock()
	viewed := phonePace.viewers > 0 || (!phonePace.lastView.IsZero() && time.Since(phonePace.lastView) < paceViewerGrace)
	g := paceDecide(viewed, phonePace.batt, saver)
	// The owner's pause, over all of that.
	if !phonePace.pauseLoaded {
		phonePace.pauseLoaded = true
		var d pacePauseDoc
		if b, err := os.ReadFile(pacePausePath()); err == nil && json.Unmarshal(b, &d) == nil {
			phonePace.pauseUntil, phonePace.pauseCharger = d.Until, d.Charger
		}
	}
	phonePace.paused = false
	if phonePace.pauseCharger || phonePace.pauseUntil > 0 {
		over := phonePace.pauseUntil > 0 && time.Now().Unix() >= phonePace.pauseUntil
		if phonePace.pauseCharger && pacePlugged(phonePace.batt) {
			over = true
		}
		if over {
			phonePace.pauseUntil, phonePace.pauseCharger = 0, false
			go pacePauseSave(0, false)
		} else {
			phonePace.paused = true
			g = paceAsleep
		}
	}
	if g < phonePace.gear {
		paceKick()
	}
	phonePace.gear = g
	return g
}

// paceBattery files the battery as just read and looks at the pace again: a
// charger found here is what wakes the probe.
func paceBattery(b *Battery) {
	phonePace.Lock()
	if b == nil {
		phonePace.batt = nil
	} else {
		c := *b
		phonePace.batt = &c
	}
	phonePace.Unlock()
	paceGear()
}

// paceViewer counts one open stream of a page for as long as it is open; the
// returned func is its close.
func paceViewer() func() {
	if !onAndroid() {
		return func() {}
	}
	phonePace.Lock()
	phonePace.viewers++
	phonePace.Unlock()
	paceGear()
	paceKick()
	var once sync.Once
	return func() {
		once.Do(func() {
			phonePace.Lock()
			if phonePace.viewers > 0 {
				phonePace.viewers--
			}
			phonePace.lastView = time.Now()
			phonePace.Unlock()
		})
	}
}

// paceWord is the pace as the reading says it: nothing at the full one. With
// "paused" comes the moment the pause ends, or zero for one that waits for a
// charger.
func paceWord() (string, int64) {
	g := paceGear()
	phonePace.Lock()
	paused, until := phonePace.paused, phonePace.pauseUntil
	phonePace.Unlock()
	switch {
	case paused:
		return paceWordPaused, until
	case g == paceSaving:
		return paceWordSaving, 0
	case g == paceAsleep:
		return paceWordAsleep, 0
	}
	return paceWordFullOmitted, 0
}

// runPhonePace is the Dashboard's pause: "pause:SECONDS", "pause:charger" or
// "resume". A pinned dashboard key's alone, over the tunnel alone (console.go
// mailboxRefusal, direct.go command).
func runPhonePace(c consoleCmd) consoleResult {
	res := consoleResult{ID: c.ID, Kind: "phone-pace", Code: -1}
	t := loadTrust()
	if !t.sealed {
		res.Error = "unpinned"
		return res
	}
	if commandSigner(c, agentID(), t) == nil {
		res.Error = "not-delegated"
		return res
	}
	if !onAndroid() {
		res.Error = "unsupported"
		return res
	}
	var until int64
	charger := false
	switch {
	case c.Cmd == "resume":
	case c.Cmd == "pause:charger":
		charger = true
	case strings.HasPrefix(c.Cmd, "pause:"):
		n, err := strconv.Atoi(strings.TrimPrefix(c.Cmd, "pause:"))
		if err != nil || n < pacePauseMin || n > pacePauseMax {
			res.Error = "bad-request"
			return res
		}
		until = time.Now().Unix() + int64(n)
	default:
		res.Error = "bad-request"
		return res
	}
	// The look loads the file first, so what is set here is not read over.
	paceGear()
	phonePace.Lock()
	phonePace.pauseUntil, phonePace.pauseCharger = until, charger
	phonePace.Unlock()
	pacePauseSave(until, charger)
	paceGear()
	paceKick()
	res.Code = 0
	res.Out, _ = paceWord()
	// The card says it at once, not at the next push.
	wakePush()
	return res
}

// paceBatteryEvery and paceTempsSec: how often the two services are asked.
func paceBatteryEvery() time.Duration {
	if paceGear() != paceFull {
		return paceSlowBattery
	}
	return androidBatteryEvery
}

func paceTempsSec() float64 {
	if paceGear() != paceFull {
		return paceSlowTempsSec
	}
	return tempsRefreshSec
}

// pacePhoneWait returns when the probe's next reading is due: a minute after
// the last at the full pace, ten at the saving one, and at the asleep one not
// until the pace changes. Looked at again every minute and at every kick.
func pacePhoneWait() {
	start := time.Now()
	for {
		left := paceRecheck
		due := time.Duration(-1)
		switch paceGear() {
		case paceFull:
			due = phoneEvery
		case paceSaving:
			due = paceSavingEvery
		}
		if due >= 0 {
			rest := due - time.Since(start)
			if rest <= 0 {
				return
			}
			if rest < left {
				left = rest
			}
		}
		select {
		case <-phonePaceWake:
		case <-time.After(left):
		}
	}
}
