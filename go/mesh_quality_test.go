package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"math"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
)

func within(a, b, by float64) bool { return math.Abs(a-b) <= by }

func TestMeshScoreParts(t *testing.T) {
	for _, tc := range []struct {
		name      string
		got, want float64
	}{
		{"latency 5 ms", meshLatencyPart(5), 1}, {"latency 20 ms", meshLatencyPart(20), 1},
		{"latency 150 ms", meshLatencyPart(150), 0.327}, {"latency 400 ms", meshLatencyPart(400), 0},
		{"latency 900 ms", meshLatencyPart(900), 0},
		{"loss none", meshLossPart(0), 1}, {"loss 0.5%", meshLossPart(0.005), 0.9},
		{"loss 1.25%", meshLossPart(0.0125), 0.7}, {"loss 2%", meshLossPart(0.02), 0.5},
		{"loss 5%", meshLossPart(0.05), 0.2}, {"loss a hair under 10%", meshLossPart(0.1 - 1e-17), 0}, {"loss 5 of 50", meshLossPart(float64(50-45) / 50), 0}, {"loss 10%", meshLossPart(0.10), 0}, {"loss 40%", meshLossPart(0.4), 0},
		{"jitter 2 ms", meshJitterPart(2), 1}, {"jitter 52.5 ms", meshJitterPart(52.5), 0.5}, {"jitter 300 ms", meshJitterPart(300), 0.2}, {"jitter 81 ms", meshJitterPart(81), 0.2}, {"jitter 70 ms", meshJitterPart(70), 0.316},
		{"steady, a clean day", meshSteadyPart(1440, 0, 0, 0), 1},
		{"steady, nothing yet", meshSteadyPart(0, 0, 0, 0), 1},
		{"steady, a tenth dead in two drops", meshSteadyPart(1000, 100, 2, 0), 0.81 / 1.3},
		{"steady, four changes of road", meshSteadyPart(1000, 0, 0, 4), 1 / 1.2},
	} {
		if !within(tc.got, tc.want, 0.001) {
			t.Errorf("%s: %.4f, want %.4f", tc.name, tc.got, tc.want)
		}
	}
	// Whole stretches: a road in the same town, one across an ocean, one that
	// loses packets in the evening, and one that answers nothing.
	for _, tc := range []struct {
		name     string
		s        meshStretch
		low, top float64
	}{
		{"near and clean", meshStretch{Rounds: 60, Sent: 300, Got: 300, Ms: 5, Jitter: 0.4}, 99, 100},
		{"far and clean", meshStretch{Rounds: 60, Sent: 300, Got: 300, Ms: 150, Jitter: 3}, 60, 72},
		{"lossy", meshStretch{Rounds: 60, Sent: 300, Got: 291, Ms: 80, Jitter: 12}, 45, 60},
		{"relayed and slow", meshStretch{Rounds: 60, Sent: 300, Got: 300, Ms: 250, Jitter: 20}, 35, 55},
		{"silent", meshStretch{Rounds: 5, Dead: 5, Sent: 25}, 0, 0},
	} {
		if got := tc.s.score(1); got < tc.low || got > tc.top {
			t.Errorf("%s: %.1f, want %.0f to %.0f", tc.name, got, tc.low, tc.top)
		}
	}
	if got := (meshStretch{}).score(1); got != -1 {
		t.Errorf("no rounds: %.1f, want -1", got)
	}
	// One bad part is a bad road, whatever the others say.
	if got := (meshStretch{Rounds: 60, Sent: 300, Got: 276, Ms: 5, Jitter: 0.4}).score(1); got > 45 {
		t.Errorf("5 ms with 8%% lost scores %.1f", got)
	}
}

func TestMeshRecordKeepsAnHourAndEightDays(t *testing.T) {
	var rec meshRecord
	t0 := int64(1_800_000_000) - int64(1_800_000_000)%3600
	good := func(at int64, road string) meshRound {
		return meshRound{At: at, Sent: 5, Got: 5, Ms: 30, Jitter: 2, Road: road}
	}
	// Ten days of rounds, one every ten minutes; one hour of them dead.
	n := 0
	for at := t0; at < t0+10*24*3600; at += 600 {
		r := good(at, "direct")
		if at >= t0+9*24*3600 && at < t0+9*24*3600+3600 {
			r = meshRound{At: at, Sent: 5}
		}
		rec.add(r)
		n++
	}
	if rec.Count != n || len(rec.Rounds) != meshQualityRounds {
		t.Fatalf("count %d of %d, %d rounds kept", rec.Count, n, len(rec.Rounds))
	}
	if len(rec.Hours) != meshQualityHours || rec.Hours[0].At != t0+10*24*3600-int64(meshQualityHours)*3600 {
		t.Fatalf("%d hours kept, the first at %d", len(rec.Hours), rec.Hours[0].At-t0)
	}
	var dead meshHour
	for _, h := range rec.Hours {
		if h.At == t0+9*24*3600 {
			dead = h
		}
	}
	if dead.Rounds != 6 || dead.Dead != 6 || dead.Drops != 1 || dead.Got != 0 || dead.MsSum != 0 {
		t.Fatalf("the dead hour: %+v", dead)
	}
	// A change of road is counted once, in the hour it happened.
	rec.add(good(t0+10*24*3600, "derp"))
	rec.add(good(t0+10*24*3600+60, "derp"))
	rec.add(good(t0+10*24*3600+120, "direct"))
	if h := rec.Hours[len(rec.Hours)-1]; h.Flips != 2 || h.Direct != 1 || h.Rounds != 3 {
		t.Fatalf("the last hour: %+v", h)
	}
}

func TestMeshScoreFallsAtOnceAndRisesSlowly(t *testing.T) {
	var rec meshRecord
	at := int64(1_800_000_000)
	step := func(r meshRound) meshScore {
		at += 60
		r.At = at
		rec.add(r)
		return rec.scoreAt(time.Unix(at, 0), true)
	}
	good := meshRound{Sent: 5, Got: 5, Ms: 10, Jitter: 1, Road: "direct"}
	var s meshScore
	for i := 0; i < 40; i++ {
		s = step(good)
	}
	if s.Score < 99 || s.Provisional || s.Road != "direct" || s.Week != -1 || s.Now < 99 || s.Hour < 99 {
		t.Fatalf("a clean road after forty rounds: %+v", s)
	}
	// Five dead minutes: the last five minutes score nothing, and the score
	// goes down with them at once.
	for i := 0; i < 5; i++ {
		s = step(meshRound{Sent: 5})
	}
	if s.Now != 0 || s.Score > 45 {
		t.Fatalf("after five dead rounds: %+v", s)
	}
	low := s.Score
	// Back, and clean: it climbs two points a round and no faster.
	s = step(good)
	if s.Score > low+meshScoreRise+0.01 {
		t.Fatalf("one good round took it from %.1f to %.1f", low, s.Score)
	}
	for i := 0; i < 4; i++ {
		s = step(good)
	}
	if s.Score > low+5*meshScoreRise+0.01 || s.Score <= low {
		t.Fatalf("five good rounds took it from %.1f to %.1f", low, s.Score)
	}
	// What is read between rounds is the score as last given, not a higher one.
	if got := rec.scoreAt(time.Unix(at+10, 0), false); got.Score > s.Score {
		t.Fatalf("read between rounds: %.1f over %.1f", got.Score, s.Score)
	}
	// Under thirty rounds a score is provisional.
	var fresh meshRecord
	fresh.add(meshRound{At: at, Sent: 5, Got: 5, Ms: 10, Road: "direct"})
	if got := fresh.scoreAt(time.Unix(at, 0), true); !got.Provisional || got.Score < 99 {
		t.Fatalf("one round: %+v", got)
	}
}

func TestMeshScoreKnowsTheHourOfTheDay(t *testing.T) {
	var rec meshRecord
	t0 := int64(1_800_000_000) - int64(1_800_000_000)%(24*3600)
	// Seven days: clean, but for the hour from 12:00, lossy every day.
	for at := t0; at < t0+7*24*3600; at += 300 {
		r := meshRound{At: at, Sent: 5, Got: 5, Ms: 40, Jitter: 2, Road: "direct"}
		if h := (at - t0) % (24 * 3600) / 3600; h == 12 {
			r.Got, r.Jitter = 4, 30
		}
		rec.add(r)
	}
	// The eighth day, clean so far: at 11:55 the week says the hour is good,
	// at 12:02 the week says what noon has been.
	day := t0 + 7*24*3600
	for at := day; at < day+12*3600+180; at += 60 {
		rec.add(meshRound{At: at, Sent: 5, Got: 5, Ms: 40, Jitter: 2, Road: "direct"})
	}
	before := rec.scoreAt(time.Unix(day+11*3600+55*60, 0), false)
	after := rec.scoreAt(time.Unix(day+12*3600+120, 0), false)
	if before.Week < 70 || after.Week > 30 || after.Now < 70 {
		t.Fatalf("before noon the week says %.1f, after %.1f (now %.1f)", before.Week, after.Week, after.Now)
	}
	if after.Score >= after.Now {
		t.Fatalf("the hour's history does not weigh: %.1f against now %.1f", after.Score, after.Now)
	}
}

// pingTunnel answers DiscoPing from a script: a result, or nil for a ping
// that does not come back.
type pingTunnel struct {
	mu     sync.Mutex
	script []*ipnstate.PingResult
	asked  int
}

func (p *pingTunnel) DialTCPPort(context.Context, uint16) (net.Conn, error) {
	return nil, context.Canceled
}

func (p *pingTunnel) DiscoPing(ctx context.Context) (*ipnstate.PingResult, error) {
	p.mu.Lock()
	var r *ipnstate.PingResult
	if p.asked < len(p.script) {
		r = p.script[p.asked]
	}
	p.asked++
	p.mu.Unlock()
	if r == nil {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return r, nil
}

func (p *pingTunnel) Close() error { return nil }

func TestMeshProbeRound(t *testing.T) {
	newMeshFixture(t)
	wasDial, wasGap, wasWait := meshDial, meshProbeGap, meshProbeWait
	meshProbeGap, meshProbeWait = time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { meshDial, meshProbeGap, meshProbeWait = wasDial, wasGap, wasWait })
	derp := func(ms float64) *ipnstate.PingResult {
		return &ipnstate.PingResult{LatencySeconds: ms / 1000, DERPRegionCode: "tok"}
	}
	direct := func(ms float64) *ipnstate.PingResult {
		return &ipnstate.PingResult{LatencySeconds: ms / 1000, Endpoint: "192.0.2.1:1"}
	}
	// The pings are read off the tunnel itself: a client kept by
	// meshClientFor takes pings of its own to learn its road (learnRoute).
	round := func(agent string, script ...*ipnstate.PingResult) meshRound {
		t.Helper()
		return meshProbePings5(&pingTunnel{script: script})
	}
	// Relayed all the way: the middle time, the gaps between, the region.
	r := round("box-a", derp(80), derp(90), derp(70), derp(100), derp(85))
	if r.Sent != 5 || r.Got != 5 || r.Road != "derp" || r.DERP != "tok" || !within(r.Ms, 85, 0.01) || !within(r.Jitter, 18.8, 0.11) {
		t.Fatalf("relayed: %+v", r)
	}
	// A direct path found in the middle: the relayed pings count as answered
	// and say nothing of the time.
	r = round("box-b", derp(200), derp(210), direct(12), direct(14), direct(13))
	if r.Got != 5 || r.Road != "direct" || r.DERP != "" || !within(r.Ms, 13, 0.01) || !within(r.Jitter, 1.5, 0.01) {
		t.Fatalf("direct found in the round: %+v", r)
	}
	// Two that did not come back.
	r = round("box-c", direct(10), nil, direct(12), nil, direct(11))
	if r.Sent != 5 || r.Got != 3 || !within(r.Ms, 11, 0.01) {
		t.Fatalf("two lost: %+v", r)
	}
	// None.
	r = round("box-d")
	if r.Sent != 5 || r.Got != 0 || r.Ms != 0 || r.Road != "" || r.At == 0 {
		t.Fatalf("none came back: %+v", r)
	}
	// One that came back in no time at all is not said to have taken none.
	r = round("box-e", direct(0), direct(0), direct(0), direct(0), direct(0))
	if r.Ms != 0.1 {
		t.Fatalf("an instant answer: %+v", r)
	}
}

func TestMeshMeasureSwitch(t *testing.T) {
	newMeshFixture(t)
	wasRead := powerRead
	t.Cleanup(func() {
		powerRead = wasRead
		meshPower.Lock()
		meshPower.primed = false
		meshPower.Unlock()
	})
	plugged, known := true, true
	powerRead = func() (bool, bool) { return plugged, known }
	meshPower.Lock()
	meshPower.primed = false
	meshPower.Unlock()

	if got := meshMeasureMode(); got != "auto" {
		t.Fatalf("with no file: %q", got)
	}
	now := time.Now()
	if !meshPlugged(now) {
		t.Fatal("on mains, the first reading is not taken")
	}
	// A plug pulled: nothing changes until it has stayed pulled.
	plugged = false
	if !meshPlugged(now.Add(2 * time.Minute)) {
		t.Fatal("two minutes on a battery turned it off")
	}
	if meshPlugged(now.Add(2*time.Minute + meshPowerHold + time.Minute)) {
		t.Fatal("still on after the battery held")
	}
	// Back for a moment, and gone again: the battery's time starts over only
	// for the switch back on.
	plugged = true
	if meshPlugged(now.Add(20 * time.Minute)) {
		t.Fatal("a moment on mains turned it on")
	}
	if !meshPlugged(now.Add(20*time.Minute + meshPowerHold + time.Minute)) {
		t.Fatal("still off after mains held")
	}
	// A machine that cannot say is taken to be on mains.
	meshPower.Lock()
	meshPower.primed = false
	meshPower.Unlock()
	plugged, known = false, false
	if !meshPlugged(now) {
		t.Fatal("a machine with nothing to ask is not measured")
	}

	// The file decides over the power.
	for _, mode := range []string{"off", "on", "auto"} {
		if err := setMeshMeasure(mode); err != nil {
			t.Fatal(err)
		}
		if got := meshMeasureMode(); got != mode {
			t.Fatalf("set %q, read %q", mode, got)
		}
	}
	if err := setMeshMeasure("off"); err != nil {
		t.Fatal(err)
	}
	if meshMeasuring() {
		t.Fatal("measuring with the switch off")
	}
	if err := setMeshMeasure("on"); err != nil {
		t.Fatal(err)
	}
	if !meshMeasuring() {
		t.Fatal("not measuring with the switch on and a key pinned")
	}
	t.Setenv(meshEnvVar, "off")
	if meshMeasuring() {
		t.Fatal("measuring with MON_MESH=off")
	}
}

func TestMeshQualityIsKeptOnDisk(t *testing.T) {
	newMeshFixture(t)
	reset := func() {
		meshQuality.Lock()
		meshQuality.loaded, meshQuality.m, meshQuality.dirty = false, nil, false
		meshQuality.Unlock()
	}
	reset()
	t.Cleanup(reset)
	now := time.Now()
	for i := 0; i < 3; i++ {
		meshQualityAdd("box-a", meshRound{At: now.Unix() - int64(120-60*i), Sent: 5, Got: 5, Ms: 20, Jitter: 1, Road: "direct"})
	}
	meshQualityAdd("box-old", meshRound{At: now.Add(-9 * 24 * time.Hour).Unix(), Sent: 5, Got: 5, Ms: 20, Road: "direct"})
	meshQualitySave(now)
	reset()
	names := map[string]string{"box-a": "A", "box-old": "Old", "box-none": "None"}
	v := meshQualityView(names, true, now)
	if len(v) != 1 || v[0].Agent != "box-a" || v[0].Name != "A" || len(v[0].Rounds) != 3 || len(v[0].Hours) == 0 || v[0].Score.Score < 99 || !v[0].Score.Provisional {
		t.Fatalf("read back: %+v", v)
	}
	if len(v) == 1 {
		if len(v[0].Curve) == 0 || len(v[0].Curve) > len(v[0].Hours) {
			t.Fatalf("an hour's score for each hour kept: %d of %d", len(v[0].Curve), len(v[0].Hours))
		}
		for _, p := range v[0].Curve {
			if math.IsNaN(p[1]) || p[1] < 0 || p[1] > 100 {
				t.Fatalf("an hour scored %v", p)
			}
		}
	}
	if v = meshQualityView(names, false, now); len(v) != 1 || v[0].Rounds != nil || v[0].Hours != nil || v[0].Curve != nil {
		t.Fatalf("without history: %+v", v)
	}
}

func TestNetEntriesOfComputersThatMeasure(t *testing.T) {
	dev := newNetDev()
	a, b, c, d := newNetBox("box-a"), newNetBox("box-b"), newNetBox("box-c"), newNetBox("box-d")
	h := &netHeld{}
	bundle := netBundle{Seq: 3, Policy: dev.policy(netPolicy{
		Rev:     1,
		Members: map[string]string{a.agent: b64(a.pub), b.agent: b64(b.pub), c.agent: b64(c.pub), d.agent: b64(d.pub)},
		Rules:   []netRule{{From: "box-c", To: "box-a", Svc: []string{"ssh"}}},
	})}
	measuring := func(m netBox, on bool, peers ...string) netSigned {
		s := m.card(100, false, peers...)
		var card netCard
		if json.Unmarshal([]byte(s.Doc), &card) != nil {
			t.Fatal("card")
		}
		card.Measure = on
		doc, _ := json.Marshal(card)
		return netSigned{Doc: string(doc), Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(m.priv, append([]byte(cardSigVersion+"\n"), doc...)))}
	}
	bundle.Cards = []netSigned{
		measuring(a, true, "box-b", "box-c", "box-d"), measuring(b, true, "box-a", "box-c", "box-d"),
		measuring(c, false, "box-a", "box-b", "box-d"), measuring(d, false, "box-a", "box-b", "box-c"),
	}
	netMerge(h, bundle, dev.judge())
	w := netRead(h, dev.judge())
	// a and b measure: they hold each other, with nothing either may ask.
	onB := netEntries(w, "box-b")
	if p, ok := entryFor(onB, "box-a"); !ok || !p.meas || len(p.In) != 0 {
		t.Fatalf("box-b's entry for box-a: %+v (%v)", p, ok)
	}
	// c is named by a rule and does not measure: it is held, and not one to measure.
	if p, ok := entryFor(onB, "box-c"); !ok || p.meas || len(p.In) != 0 {
		t.Fatalf("box-b's entry for box-c: %+v (%v)", p, ok)
	}
	if p, ok := entryFor(netEntries(w, "box-a"), "box-c"); !ok || p.meas || strings.Join(p.In, ",") != "ssh" {
		t.Fatalf("box-a's entry for box-c: %+v (%v)", p, ok)
	}
	// d measures nothing and no rule names it: it holds nobody and nobody holds it.
	if got := netEntries(w, "box-d"); got != nil {
		t.Fatalf("box-d holds %d entries", len(got))
	}
	if _, ok := entryFor(onB, "box-d"); ok {
		t.Fatal("box-b holds a computer that neither measures nor is named")
	}
}

// One ping lost in an hour of clean rounds is not a lossy road; jitter alone
// never brings a road that loses nothing to nothing.
func TestMeshScoreIsNotThrownByOnePingOrByJitter(t *testing.T) {
	var rec meshRecord
	at := int64(1_800_000_000)
	add := func(r meshRound) meshScore {
		at += 60
		r.At = at
		rec.add(r)
		return rec.scoreAt(time.Unix(at, 0), true)
	}
	good := meshRound{Sent: 5, Got: 5, Ms: 14, Jitter: 0.6, Road: "direct"}
	var s meshScore
	for i := 0; i < 40; i++ {
		s = add(good)
	}
	lost := good
	lost.Got = 4
	if s = add(lost); s.Now < 70 || s.Score < 85 {
		t.Fatalf("one lost ping: %+v", s)
	}
	// Loss that goes on is still seen within minutes.
	for i := 0; i < 4; i++ {
		s = add(lost)
	}
	if s.Now != 0 || s.Score > 40 {
		t.Fatalf("a ping lost in each of five rounds: %+v", s)
	}
	// The same with only four rounds in the five minutes (a round is kept
	// when it ends): a ping lost in each is still loss.
	var short meshRecord
	t0 := at
	for i := 0; i < 34; i++ {
		t0 += 75
		r := good
		if i >= 30 {
			r = lost
		}
		r.At = t0
		short.add(r)
	}
	if got := short.scoreAt(time.Unix(t0, 0), true); got.Now != 0 {
		t.Fatalf("a ping lost in each of four rounds: %+v", got)
	}
	// A relayed road, nothing lost, times swinging by 150 ms.
	var relay meshRecord
	for i := 0; i < 40; i++ {
		at += 60
		relay.add(meshRound{At: at, Sent: 5, Got: 5, Ms: 55, Jitter: 150, Road: "derp"})
	}
	if s = relay.scoreAt(time.Unix(at, 0), true); s.Score < 60 || s.Score > 80 {
		t.Fatalf("heavy jitter, no loss: %+v", s)
	}
}

func TestMeshHistoryOnlyKeepsOnePeers(t *testing.T) {
	h := func(a string) meshQualityLink {
		return meshQualityLink{Agent: a, Score: meshScore{Score: 90}, Rounds: []meshRound{{At: 1}}, Hours: []meshHour{{At: 1}}, Curve: [][2]float64{{1, 90}}}
	}
	links := []meshQualityLink{h("box-a"), h("box-b")}
	meshHistoryOnly(links, "box-b")
	if links[0].Rounds != nil || links[0].Hours != nil || links[0].Curve != nil || links[0].Score.Score != 90 {
		t.Fatalf("the other peer's history went with the answer: %+v", links[0])
	}
	if len(links[1].Rounds) != 1 || len(links[1].Hours) != 1 || len(links[1].Curve) != 1 {
		t.Fatalf("the peer asked for lost its history: %+v", links[1])
	}
}
