package main

import (
	"net"
	"os"
	"testing"
	"time"
)

// udpAutoClean leaves the automatic switch as a helper that just started
// has it, before the test and after it.
func udpAutoClean(t *testing.T) {
	t.Helper()
	udpClean(t)
	clear := func() {
		udpAuto.Lock()
		udpAuto.on, udpAuto.st, udpAuto.mod, udpAuto.looks, udpAuto.next = false, udpAutoState{}, time.Time{}, 0, nil
		udpAuto.Unlock()
		udpPressForget()
		udpAutoRuns.Store(false)
		udpAutoTook.Store(false)
		meshStreamsFree()
	}
	clear()
	t.Cleanup(clear)
}

func udpYes() bool { return true }

// udpAt is the moment so many milliseconds after the meter's own start.
func udpAt(ms int64) time.Time { return udpEpoch.Add(time.Duration(ms) * time.Millisecond) }

// udpPressSecs writes to the peer through each of the seconds from..to,
// held back for nine tenths of every one, n bytes in each.
func udpPressSecs(peer string, from, to int64, n int) {
	udpPressRoad(peer, udpYes)
	for s := from; s <= to; s++ {
		udpPressAdd(peer, udpAt(s*1000), udpAt(s*1000+900), n)
	}
}

func udpSeenOf(now time.Time, peer string) (udpSeen, bool) {
	for _, o := range udpPressSeen(now) {
		if o.peer == peer {
			return o, true
		}
	}
	return udpSeen{}, false
}

// A write that took longer than a second is each second's in the share it
// spent there.
func TestUDPPressSharesAWriteAmongItsSeconds(t *testing.T) {
	udpAutoClean(t)
	udpPressAdd("a", udpAt(10_500), udpAt(12_500), 2000)
	udpPressAdd("a", udpAt(12_600), udpAt(12_600), 7)
	udpPressAdd("", udpAt(12_600), udpAt(12_700), 7)
	udpPressAdd("a", udpAt(12_600), udpAt(12_700), 0)
	udpPress.Lock()
	p := udpPress.m["a"]
	udpPress.Unlock()
	if p == nil || len(udpPress.m) != 1 {
		t.Fatalf("peers kept: %v", udpPress.m)
	}
	for _, c := range []struct {
		sec, busy, n int64
	}{{10, 500, 500}, {11, 1000, 1000}, {12, 500, 507}} {
		sl := p.slots[udpSlot(c.sec)]
		if sl.sec != c.sec || sl.busy != c.busy*int64(time.Millisecond) || sl.n != c.n {
			t.Fatalf("second %d: %+v", c.sec, sl)
		}
	}
	// One longer than is kept: its end, with that share of its bytes.
	udpPressAdd("b", udpAt(0), udpAt(60_000), 60_000)
	udpPress.Lock()
	q := udpPress.m["b"]
	udpPress.Unlock()
	if sl := q.slots[udpSlot(59)]; sl.sec != 59 || sl.n != 1000 || sl.busy != int64(time.Second) {
		t.Fatalf("the end of a long write: %+v", sl)
	}
	if sl := q.slots[udpSlot(29)]; sl.sec == 29 {
		t.Fatalf("a second before what is kept was written: %+v", sl)
	}
}

// What is seen is the run of held-back seconds that ends at the last whole
// second, without its first.
func TestUDPPressSeenIsTheRunThatEndsNow(t *testing.T) {
	udpAutoClean(t)
	// A buffer filled at once, then the tunnel's pace.
	udpPressAdd("a", udpAt(100_000), udpAt(100_900), 4<<20)
	udpPressSecs("a", 101, 111, 100<<10)
	o, ok := udpSeenOf(udpAt(112_200), "a")
	if !ok || o.secs != 11 || o.rate != 100<<10 {
		t.Fatalf("eleven seconds at the tunnel's pace: %+v %v", o, ok)
	}
	// A second in which the program, not the tunnel, set the pace ends the
	// run before it.
	udpPressForget()
	udpPressSecs("a", 100, 104, 100<<10)
	udpPressAdd("a", udpAt(105_000), udpAt(105_100), 100<<10)
	udpPressSecs("a", 106, 111, 50<<10)
	if o, ok := udpSeenOf(udpAt(112_200), "a"); !ok || o.secs != 5 || o.rate != 50<<10 {
		t.Fatalf("after a second not held back: %+v %v", o, ok)
	}
	// Nothing in the second just over: nothing is seen, and one second
	// alone is its own first.
	if o, ok := udpSeenOf(udpAt(113_500), "a"); ok {
		t.Fatalf("a run that ended a second ago: %+v", o)
	}
	udpPressSecs("c", 112, 112, 100<<10)
	if o, ok := udpSeenOf(udpAt(113_500), "c"); ok {
		t.Fatalf("one second: %+v", o)
	}
	// A run longer than is kept is as long as is kept.
	udpPressForget()
	udpPressSecs("a", 100, 160, 10<<10)
	if o, ok := udpSeenOf(udpAt(161_000), "a"); !ok || o.secs != udpSlots-3 || o.rate != 10<<10 {
		t.Fatalf("a long run: %+v %v", o, ok)
	}
	// A peer not written to for a while is forgotten.
	udpPressSeen(udpAt(161_000 + int64(udpPressKept/time.Millisecond) + 2000))
	udpPress.Lock()
	n := len(udpPress.m)
	udpPress.Unlock()
	if n != 0 {
		t.Fatalf("%d peers kept after a minute of nothing", n)
	}
}

// The roads: UDP seen slow takes the relay, for twice as long each time;
// the relay seen no faster gives it up; its time up, UDP is tried again.
func TestUDPAutoRoads(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	slow := udpSeen{peer: "a", secs: udpSlowSecs, rate: 110 << 10, straight: true}
	st := udpAutoState{}
	for _, o := range []udpSeen{
		{peer: "a", secs: udpSlowSecs, rate: udpSlowRate, straight: true},
		{peer: "a", secs: udpSlowSecs - 1, rate: 110 << 10, straight: true},
		{peer: "a", secs: 30, rate: 5 << 20, straight: true},
		// Through the relay with UDP allowed: no way straight there was
		// found, and its pace says nothing of UDP.
		{peer: "a", secs: 30, rate: 110 << 10},
		// Next to nothing moving: the other end is not reading.
		{peer: "a", secs: 30, rate: udpDeadRate - 1, straight: true},
	} {
		if got, changed := st.seen(now, o); changed || got != st {
			t.Fatalf("%+v changed a state with nothing in it: %+v", o, got)
		}
	}
	st, changed := st.seen(now, slow)
	if !changed || !st.relay() || st.Peer != "a" || st.Direct != 110<<10 || st.Since != now.Unix() ||
		st.Until != now.Add(udpStayFirst).Unix() || st.Stay != int64(2*udpStayFirst/time.Second) {
		t.Fatalf("UDP seen slow: %+v %v", st, changed)
	}
	// Through the relay: another computer says nothing of this one; faster
	// is written down the first time and when it is a good deal more.
	if got, changed := st.seen(now, udpSeen{peer: "b", secs: 30, rate: 1 << 10}); changed || got != st {
		t.Fatalf("another computer: %+v", got)
	}
	if got, changed := st.seen(now, udpSeen{peer: "a", secs: udpFastSecs - 1, rate: 600 << 10}); changed || got != st {
		t.Fatalf("one fast second: %+v", got)
	}
	st, changed = st.seen(now, udpSeen{peer: "a", secs: udpFastSecs, rate: 600 << 10})
	if !changed || st.Relay != 600<<10 || !st.relay() {
		t.Fatalf("the relay seen faster: %+v %v", st, changed)
	}
	if got, changed := st.seen(now, udpSeen{peer: "a", secs: 5, rate: 650 << 10}); changed || got != st {
		t.Fatalf("a little more: %+v", got)
	}
	// Seen faster once, a slow stretch later is the relay's bad moment and
	// not the answer.
	if got, changed := st.seen(now, udpSeen{peer: "a", secs: 30, rate: 120 << 10}); changed || got != st {
		t.Fatalf("slow after fast: %+v", got)
	}
	// Its time up: UDP again, what was learned kept.
	if got, changed := st.due(now.Add(udpStayFirst - time.Second)); changed || got != st {
		t.Fatalf("before its time: %+v", got)
	}
	later := now.Add(udpStayFirst)
	st, changed = st.due(later)
	if !changed || st.relay() || st.Until != 0 || st.Since != later.Unix() || st.Stay != int64(2*udpStayFirst/time.Second) || st.Direct != 110<<10 {
		t.Fatalf("the relay's time up: %+v %v", st, changed)
	}
	if got, changed := st.due(later); changed || got != st {
		t.Fatalf("due on UDP: %+v", got)
	}
	// Still slow: the relay for twice as long, and so on up to the most.
	for want := 2 * udpStayFirst; ; want *= 2 {
		if want > udpStayMost {
			want = udpStayMost
		}
		st, changed = st.seen(later, slow)
		if !changed || !st.relay() || st.Until != later.Add(want).Unix() || st.Relay != 0 {
			t.Fatalf("slow again, wanting %v: %+v %v", want, st, changed)
		}
		later = later.Add(want)
		st, _ = st.due(later)
		if want == udpStayMost {
			break
		}
	}
	if st.Stay != int64(udpStayMost/time.Second) {
		t.Fatalf("the longest stay: %+v", st)
	}
	// UDP seen fast: the next stay starts from the first again.
	if got, changed := st.seen(later, udpSeen{peer: "c", secs: udpFastSecs, rate: udpSlowRate}); changed || got != st {
		t.Fatalf("fast through the relay taken for UDP fast: %+v", got)
	}
	st, changed = st.seen(later, udpSeen{peer: "c", secs: udpFastSecs, rate: udpSlowRate, straight: true})
	if !changed || st.Stay != 0 || st.relay() {
		t.Fatalf("UDP seen fast: %+v %v", st, changed)
	}
	// The relay no faster, to the same computer and for long enough: UDP at
	// once, and no relay for a while, twice as long each time.
	st, _ = st.seen(later, slow)
	if got, changed := st.seen(later, udpSeen{peer: "a", secs: udpSlowSecs - 1, rate: 120 << 10}); changed || got != st {
		t.Fatalf("no faster, not for long: %+v", got)
	}
	if got, changed := st.seen(later, udpSeen{peer: "a", secs: udpSlowSecs, rate: 165 << 10}); !changed || got != st.withRelay(165<<10) {
		t.Fatalf("half as fast again is faster: %+v %v", got, changed)
	}
	st, changed = st.seen(later, udpSeen{peer: "a", secs: udpSlowSecs, rate: 150 << 10})
	if !changed || st.relay() || st.Until != later.Add(udpWaitFirst).Unix() || st.Wait != int64(2*udpWaitFirst/time.Second) || st.Relay != 150<<10 {
		t.Fatalf("the relay no faster: %+v %v", st, changed)
	}
	if got, changed := st.seen(later.Add(udpWaitFirst-time.Second), slow); changed || got != st {
		t.Fatalf("the relay again before its wait is over: %+v", got)
	}
	later = later.Add(udpWaitFirst)
	st, changed = st.seen(later, slow)
	if !changed || !st.relay() || st.Wait != int64(2*udpWaitFirst/time.Second) {
		t.Fatalf("the relay again after the wait: %+v %v", st, changed)
	}
	// Nothing moving through the relay is not "no faster".
	if got, changed := st.seen(later, udpSeen{peer: "a", secs: 30, rate: udpDeadRate - 1}); changed || got != st {
		t.Fatalf("a stream nobody reads: %+v", got)
	}
	st, _ = st.seen(later, udpSeen{peer: "a", secs: udpSlowSecs, rate: 100 << 10})
	if st.relay() || st.Until != later.Add(2*udpWaitFirst).Unix() {
		t.Fatalf("no faster a second time: %+v", st)
	}
}

func (st udpAutoState) withRelay(v int64) udpAutoState { st.Relay = v; return st }

// The switch is two files: `udp-off` says always, `udp-auto` says while its
// road is the relay, and a file never read as on between two words.
func TestUDPAutoFiles(t *testing.T) {
	testHome(t)
	udpAutoClean(t)
	if udpAutoIs() {
		t.Fatal("automatic with no file")
	}
	if err := setUDPMode("sideways"); err == nil {
		t.Fatal("a word that is none of the three was taken")
	}
	if udpAutoWrite(udpAutoState{Road: udpRoadRelay}) {
		t.Fatal("the helper made a file that was not there")
	}
	if err := setUDPMode("auto"); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(meshPath(udpAutoFile)); err != nil || !permIs(st, 0o600) {
		t.Fatalf("the file: %v %v", st, err)
	}
	if !udpAutoIs() || udpSwitchOff() || udpWanted() {
		t.Fatalf("automatic with nothing learned: is %v, off %v", udpAutoIs(), udpSwitchOff())
	}
	if v := udpAutoView(false); v == nil || v.Road != udpRoadUDP {
		t.Fatalf("as a page is told: %+v", v)
	}
	want := udpAutoState{Road: udpRoadRelay, Since: 10, Until: 20, Peer: "a", Direct: 110 << 10, Stay: 43200}
	if !udpAutoWrite(want) {
		t.Fatal("not written")
	}
	if st, on, known := udpAutoRead(); st != want || !on || !known {
		t.Fatalf("read back: %+v %v %v", st, on, known)
	}
	if !udpSwitchOff() || !udpWanted() || !udpAutoIs() {
		t.Fatal("the relay's road does not say no UDP")
	}
	if v := udpAutoView(true); v == nil || v.Road != udpRoadRelay || v.Direct != 110<<10 || v.Until != 20 {
		t.Fatalf("as a page is told: %+v", v)
	}
	// Automatic already: what was learned is kept.
	if err := setUDPMode("auto"); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := udpAutoRead(); st != want {
		t.Fatalf("turned to automatic again: %+v", st)
	}
	// Always off wins, and takes the automatic file with it.
	if err := os.WriteFile(meshPath(udpOffFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if udpAutoIs() || !udpSwitchOff() || udpAutoView(true) != nil {
		t.Fatal("automatic beside always off")
	}
	if err := setUDPMode("off"); err != nil {
		t.Fatal(err)
	}
	if _, on, _ := udpAutoRead(); on || !udpSwitchOff() {
		t.Fatal("off left the automatic file")
	}
	if err := setUDPMode("auto"); err != nil {
		t.Fatal(err)
	}
	if !udpAutoIs() || udpSwitchOff() {
		t.Fatal("automatic after off")
	}
	// A file nobody's helper wrote is the switch with nothing learned.
	if err := os.WriteFile(meshPath(udpAutoFile), []byte("{\"road\":\"sideways\"}{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, on, known := udpAutoRead(); st != (udpAutoState{}) || !on || !known || udpSwitchOff() {
		t.Fatalf("a file that says nothing: %+v %v %v", st, on, known)
	}
	if err := setUDPMode("on"); err != nil {
		t.Fatal(err)
	}
	if udpAutoIs() || udpSwitchOff() {
		t.Fatal("on left a file")
	}
	// One that cannot be read is no answer: nothing starts again for it.
	if err := os.Mkdir(meshPath(udpAutoFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, known := udpSwitch(); known {
		t.Fatal("a file that cannot be read was an answer")
	}
	// And is not automatic: always off beside it stays.
	if err := os.WriteFile(meshPath(udpOffFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setUDPMode("auto"); err == nil || !udpSwitchOff() {
		t.Fatalf("automatic over something that is not a file: %v, off %v", err, udpSwitchOff())
	}
	os.Remove(meshPath(udpOffFile))
	udpWant.Store(true)
	if udpTurned() {
		t.Fatal("turned by a file that cannot be read")
	}
}

// The running helper: what is seen decides, and the file is written only
// once nothing is open; a file taken away meanwhile stays away.
func TestUDPAutoTick(t *testing.T) {
	testHome(t)
	udpAutoClean(t)
	idle := false
	asked := 0
	isIdle := func() bool { asked++; return idle }
	look := func(now time.Time) {
		udpAuto.Lock()
		udpAuto.looks = 0
		udpAuto.Unlock()
		udpAutoTick(now, isIdle)
	}
	pending := func() bool {
		udpAuto.Lock()
		defer udpAuto.Unlock()
		return udpAuto.next != nil
	}
	now := udpAt(200_000)

	// Not automatic: nothing is timed, nothing asked.
	udpApply()
	udpPressSecs("a", 180, 199, 100<<10)
	look(now)
	if udpAutoRuns.Load() || pending() || asked != 0 {
		t.Fatal("judged with the switch not automatic")
	}
	if err := setUDPMode("auto"); err != nil {
		t.Fatal(err)
	}
	look(now)
	if !udpAutoRuns.Load() || pending() {
		t.Fatalf("automatic, nothing written yet: runs %v pending %v", udpAutoRuns.Load(), pending())
	}
	// Slow, with a stream open: decided, not taken.
	udpPressSecs("a", 180, 199, 100<<10)
	look(now)
	if !pending() || udpSwitchOff() || asked == 0 {
		t.Fatalf("slow with a stream open: pending %v, file off %v", pending(), udpSwitchOff())
	}
	// Nothing open, a while later: the file says the relay from that
	// moment, and the watcher finds the switch turned.
	idle = true
	took := now.Add(90 * time.Second)
	look(took)
	st, _, _ := udpAutoRead()
	if pending() || !st.relay() || st.Since != took.Unix() || st.Until != took.Add(udpStayFirst).Unix() || st.Peer != "a" || st.Direct != 100<<10 {
		t.Fatalf("taken once idle: pending %v, %+v", pending(), st)
	}
	if !udpSwitchOff() || !udpTurned() {
		t.Fatal("the switch does not read as turned")
	}
	// Until this process has started again its sending is still over UDP,
	// and says nothing of the relay.
	udpPressSecs("a", 280, 299, 100<<10)
	look(udpAt(300_000))
	if got, _, _ := udpAutoRead(); got != st || pending() {
		t.Fatalf("judged on the wrong road: %+v", got)
	}
	// Started again, through the relay: faster is written down, the road
	// as it was.
	udpApply()
	if !udpOff() {
		t.Fatal("the process did not take the relay")
	}
	udpPressForget()
	udpPressSecs("a", 380, 399, 700<<10)
	look(udpAt(400_000))
	if got, _, _ := udpAutoRead(); got.Relay != 700<<10 || !got.relay() || pending() || udpTurned() {
		t.Fatalf("the relay seen faster: %+v", got)
	}
	// Its time up: UDP again once nothing is open.
	st, _, _ = udpAutoRead()
	st.Until = udpAt(400_000).Unix() - 1
	if !udpAutoWrite(st) {
		t.Fatal("not written")
	}
	udpPressForget()
	idle = false
	look(udpAt(401_000))
	if !pending() || !udpSwitchOff() {
		t.Fatal("the relay's time up with a stream open")
	}
	idle = true
	look(udpAt(402_000))
	if got, _, _ := udpAutoRead(); got.relay() || got.Until != 0 || got.Direct != 100<<10 || udpSwitchOff() || !udpTurned() {
		t.Fatalf("UDP again: %+v", got)
	}
	udpApply()

	// Decided, and the owner turns the switch on before it is taken: no
	// file comes back.
	udpPressForget()
	idle = false
	udpPressSecs("a", 480, 499, 100<<10)
	look(udpAt(500_000))
	if !pending() {
		t.Fatal("slow again, and nothing decided")
	}
	if err := setUDPMode("on"); err != nil {
		t.Fatal(err)
	}
	idle = true
	look(udpAt(501_000))
	if _, on, _ := udpAutoRead(); on || udpSwitchOff() || udpAutoRuns.Load() || pending() {
		t.Fatal("a file taken away came back")
	}
	// Always off beside it, or the environment's word: not this helper's
	// to turn.
	if err := setUDPMode("auto"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(meshPath(udpOffFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	look(udpAt(502_000))
	if udpAutoRuns.Load() {
		t.Fatal("timed beside always off")
	}
	os.Remove(meshPath(udpOffFile))
	os.Setenv(udpEnvVar, "off")
	look(udpAt(503_000))
	if udpAutoRuns.Load() {
		t.Fatal("timed under MON_UDP=off")
	}
	os.Unsetenv(udpEnvVar)
	look(udpAt(504_000))
	if !udpAutoRuns.Load() {
		t.Fatal("not timed with the switch automatic again")
	}
}

type udpNoHalf struct{ net.Conn }

// The meter times the writes of a stream while the switch is automatic, and
// passes on what the connection under it can do.
func TestUDPMeter(t *testing.T) {
	udpAutoClean(t)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if udpMetered(nil, "a", false, udpYes) != nil || udpMetered(a, "", false, udpYes) != a {
		t.Fatal("no peer, or no connection, and still a meter")
	}
	m := udpMetered(udpNoHalf{a}, "a", false, udpYes)
	if err := m.(interface{ CloseWrite() error }).CloseWrite(); err == nil {
		t.Fatal("a half close the connection does not have")
	}
	go func() {
		buf := make([]byte, 16)
		for {
			if _, err := b.Read(buf); err != nil {
				return
			}
		}
	}()
	if n, err := m.Write([]byte("hello")); n != 5 || err != nil {
		t.Fatalf("write: %d %v", n, err)
	}
	udpPress.Lock()
	kept := len(udpPress.m)
	udpPress.Unlock()
	if kept != 0 {
		t.Fatal("timed with the switch not automatic")
	}
	udpAutoRuns.Store(true)
	if n, err := m.Write([]byte("hello")); n != 5 || err != nil {
		t.Fatalf("write: %d %v", n, err)
	}
	udpPress.Lock()
	p, q := udpPress.m["i:a"], udpPress.m["o:a"]
	udpPress.Unlock()
	var got int64
	if p != nil {
		for _, sl := range p.slots {
			got += sl.n
		}
	}
	if got != 5 || p.open != 0 || q != nil {
		t.Fatalf("%d bytes noted of 5 under the door's name, %d writes open", got, p.open)
	}
	// One opened from here is another tunnel's, and is kept apart.
	if n, err := udpMetered(udpNoHalf{a}, "a", true, udpYes).Write([]byte("x")); n != 1 || err != nil {
		t.Fatalf("write: %d %v", n, err)
	}
	udpPress.Lock()
	q = udpPress.m["o:a"]
	udpPress.Unlock()
	if q == nil || q.straight == nil {
		t.Fatal("a stream opened from here has no record of its own")
	}
}

// Two streams waiting through the same moment wait once, and a write that
// has yet to return has been waiting since it began.
func TestUDPPressCountsWaitingOnce(t *testing.T) {
	udpAutoClean(t)
	udpPressRoad("a", udpYes)
	// Two streams, each held back for the same 350 ms of every second: the
	// second was waited through for 350 ms, not 700.
	for s := int64(100); s <= 115; s++ {
		udpPressAdd("a", udpAt(s*1000+100), udpAt(s*1000+450), 10<<10)
		udpPressAdd("a", udpAt(s*1000+100), udpAt(s*1000+450), 10<<10)
	}
	if o, ok := udpSeenOf(udpAt(116_200), "a"); ok {
		t.Fatalf("two short waits at once read as held back: %+v", o)
	}
	// One write that takes eleven seconds and more: seen while it is still
	// out, and its bytes once it is back.
	udpPressForget()
	udpPressRoad("b", udpYes)
	if !udpPressBegin("b", udpAt(200_000), nil) {
		t.Fatal("not noted")
	}
	o, ok := udpSeenOf(udpAt(212_100), "b")
	if !ok || o.secs != 11 || o.rate != 0 || !o.straight {
		t.Fatalf("a write still out after twelve seconds: %+v %v", o, ok)
	}
	udpPressEnd("b", udpAt(200_000), udpAt(212_400), 124<<10)
	if o, ok := udpSeenOf(udpAt(213_100), "b"); ok {
		t.Fatalf("back, and the second after it not held back: %+v", o)
	}
	udpPress.Lock()
	p := udpPress.m["b"]
	sl := p.slots[udpSlot(205)]
	open := p.open
	udpPress.Unlock()
	if open != 0 || sl.busy != int64(time.Second) || sl.n != (124<<10)*1000/12400 {
		t.Fatalf("after it returned: open %d, second 205 %+v", open, sl)
	}
	// And a road nobody can say is straight is not.
	udpPressForget()
	udpPressAdd("c", udpAt(300_000), udpAt(300_900), 1)
	udpPressAdd("c", udpAt(301_000), udpAt(301_900), 1)
	udpPressAdd("c", udpAt(302_000), udpAt(302_900), 1)
	if o, ok := udpSeenOf(udpAt(303_100), "c"); !ok || o.straight {
		t.Fatalf("no road said: %+v %v", o, ok)
	}
}

// What was decided and waits for the streams to end is given up when the
// same streams run fast meanwhile; and the watcher starts the helper again
// for a road the helper took itself only with nothing open.
func TestUDPAutoSecondThoughtsAndTheWatcher(t *testing.T) {
	testHome(t)
	udpAutoClean(t)
	udpApply()
	if err := setUDPMode("auto"); err != nil {
		t.Fatal(err)
	}
	idle := false
	isIdle := func() bool { return idle }
	pending := func() bool {
		udpAuto.Lock()
		defer udpAuto.Unlock()
		return udpAuto.next != nil
	}
	udpPressSecs("a", 180, 199, 100<<10)
	udpAutoTick(udpAt(200_000), isIdle)
	if !pending() {
		t.Fatal("slow, and nothing decided")
	}
	// The same streams, fast for a while now.
	udpPressSecs("a", 200, 209, 3<<20)
	udpAutoTick(udpAt(210_000), isIdle)
	if pending() || udpSwitchOff() {
		t.Fatal("fast since, and the relay still waited for")
	}
	// Slow through the relay is not UDP slow.
	udpPressForget()
	udpPressRoad("a", func() bool { return false })
	for s := int64(280); s <= 299; s++ {
		udpPressAdd("a", udpAt(s*1000), udpAt(s*1000+900), 100<<10)
	}
	udpAutoTick(udpAt(300_000), isIdle)
	if pending() {
		t.Fatal("slow through the relay taken for UDP slow")
	}
	// Taken by the helper itself: the watcher waits for nothing to be open,
	// and no stream is taken once it goes.
	udpPressForget()
	udpPressSecs("a", 380, 399, 100<<10)
	idle = true
	udpAutoTick(udpAt(400_000), isIdle)
	if !udpSwitchOff() || !udpTurned() || !udpAutoTook.Load() {
		t.Fatalf("not taken: off %v turned %v took %v", udpSwitchOff(), udpTurned(), udpAutoTook.Load())
	}
	if !meshStreamStart() {
		t.Fatal("no stream to open")
	}
	// The streams other tests ended a moment ago still count as open for a
	// while (mesh_live.go); here only this test's one does.
	was := udpAutoIdle
	udpAutoIdle = func() bool {
		meshStreams.Lock()
		defer meshStreams.Unlock()
		return meshStreams.n == 0
	}
	t.Cleanup(func() { udpAutoIdle = was })
	stop := make(chan struct{})
	restarted := make(chan bool, 4)
	go udpWatchLoop(stop, 5*time.Millisecond, time.Hour, func() { restarted <- meshStreamStart() })
	select {
	case <-restarted:
		close(stop)
		t.Fatal("started again with a stream open")
	case <-time.After(100 * time.Millisecond):
	}
	meshStreamEnd()
	select {
	case took := <-restarted:
		if took {
			t.Fatal("a stream was taken while the helper was starting again")
		}
	case <-time.After(5 * time.Second):
		close(stop)
		t.Fatal("did not start again with nothing open")
	}
	close(stop)
	// The owner's word after that is the owner's: the watcher waits for
	// nothing.
	if err := setUDPMode("on"); err != nil {
		t.Fatal(err)
	}
	if udpAutoTook.Load() {
		t.Fatal("the owner's word left the helper's mark")
	}
}

// The page's press: automatic is the third word, taken without starting
// again where UDP was on, and refused where the environment holds it off.
func TestMeshUDPCommandAuto(t *testing.T) {
	f := newMeshFixture(t)
	udpAutoClean(t)
	udpApply()
	res := f.command(t, "mesh-udp", "", "auto")
	if res.Code != 0 || res.Out != `{"udp_auto":true,"udp_off":false}` || !udpAutoIs() {
		t.Fatalf("auto: %d %q %q", res.Code, res.Error, res.Out)
	}
	if udpTurned() {
		t.Fatal("from on to automatic the helper would start again")
	}
	// On the relay's road it stays there, and says so.
	if !udpAutoWrite(udpAutoState{Road: udpRoadRelay, Until: time.Now().Add(time.Hour).Unix(), Peer: "a", Direct: 1}) {
		t.Fatal("not written")
	}
	if res := f.command(t, "mesh-udp", "", "auto"); res.Code != 0 || res.Out != `{"udp_auto":true,"udp_off":true}` {
		t.Fatalf("auto on the relay's road: %d %q %q", res.Code, res.Error, res.Out)
	}
	if res := f.command(t, "mesh-udp", "", "off"); res.Code != 0 || res.Out != `{"udp_auto":false,"udp_off":true}` || udpAutoIs() {
		t.Fatalf("off from automatic: %d %q %q", res.Code, res.Error, res.Out)
	}
	if res := f.command(t, "mesh-udp", "", "auto"); res.Code != 0 || res.Out != `{"udp_auto":true,"udp_off":false}` {
		t.Fatalf("auto from off: %d %q %q", res.Code, res.Error, res.Out)
	}
	if res := f.command(t, "mesh-udp", "", "on"); res.Code != 0 || res.Out != `{"udp_auto":false,"udp_off":false}` || udpAutoIs() {
		t.Fatalf("on from automatic: %d %q %q", res.Code, res.Error, res.Out)
	}
	os.Setenv(udpEnvVar, "off")
	udpApply()
	if res := f.command(t, "mesh-udp", "", "auto"); res.Code == 0 || res.Error != "held" || udpAutoIs() {
		t.Fatalf("auto under MON_UDP=off: %d %q", res.Code, res.Error)
	}
	// Automatic by the file and held off by the environment: not said to
	// be automatic, since no press would be taken.
	os.Unsetenv(udpEnvVar)
	if err := setUDPMode("auto"); err != nil {
		t.Fatal(err)
	}
	if udpAutoView(false) == nil {
		t.Fatal("automatic, and not said")
	}
	os.Setenv(udpEnvVar, "off")
	if !udpHeld() || udpAutoView(true) != nil {
		t.Fatal("held off by the environment and said to be automatic")
	}
}
