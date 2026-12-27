package main

// udp auto — the switch for UDP, turned by what this helper sees.
//
// 'subnsub-helper udp off' is for a machine whose network always holds its
// UDP back (udp.go). Automatic is for the owner who would rather not have to
// know: the helper uses UDP as every helper does, and takes the relay only
// for as long as UDP is seen to be the slow road.
//
// WHAT IT SEES. Nothing is sent to find out. A ping cannot tell (a network
// that shapes UDP answers a ping as fast as any), and a test of how much
// gets through would cost traffic on every machine, all day, to learn what
// only a machine that is sending needs to know. So the helper watches what
// it is asked to send anyway: every write into a stream to another of the
// owner's computers is timed (udpMeter), the ones still waiting to return
// counted too. A second in which writing was mostly waiting for the tunnel
// to take more is a second in which the tunnel, and not the program, set
// the pace; udpSlowSecs of those in a row at under udpSlowRate, on a path
// that goes straight to the peer, is UDP seen slow. The first second of
// such a run is left out of the count: it holds what went into an empty
// buffer at once. Writing that moves next to nothing (under udpDeadRate) is
// the other end not reading, or a path gone, and says nothing of the road.
// Streams taken from a peer and streams opened to it are two tunnels, and
// are judged apart ("i:" and "o:" before the peer's id).
//
// WHAT IT DOES. The library takes its sockets at start (udp.go), so the road
// is changed the only way there is: this file says "relay" and the helper
// starts again, which costs every connection it holds a few seconds. It
// therefore waits until nothing is open (udpAutoIdle), takes no stream from
// then until it has started again (udpAutoHold), and changes rarely:
//
//	UDP seen slow             the relay, for udpStayFirst; each time after
//	                          that twice as long, up to udpStayMost
//	the relay seen no faster  UDP at once, and no relay for udpWaitFirst;
//	(to the same computer)    each time after that twice as long
//	the relay's time is up    UDP again, to see whether it is still slow
//	UDP seen fast             the relay's time starts at udpStayFirst again
//
// "No faster" is under half as fast again as UDP was. A line that is slow
// is slow on either road, and the straight one is then the better of two.
// What is decided and waits for the streams to end is given up when the
// same peer is seen fast meanwhile.
//
// WHAT IT CANNOT SEE: a machine that only receives; sending that is over
// before the seconds are up; a program at the other end that reads slowly
// looks like a slow road until the relay is seen no faster. And a stream
// that never ends holds the change off for as long as it is open. On
// Windows the starting again is the service manager's, and takes about a
// minute (udp.go).
//
// THE FILE is `udp-auto` in the config directory. There, the switch is
// automatic, and the file holds what was learned; `udp-off` beside it wins
// (always off), and so does the environment.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const (
	udpAutoFile  = "udp-auto"
	udpRoadUDP   = "udp"
	udpRoadRelay = "relay"
	// Seconds of writing kept for each peer, and peers kept at once.
	udpSlots    = 32
	udpPeersMax = 256
	// A peer nothing was written to for this long is forgotten.
	udpPressKept = time.Minute
)

// What counts as slow, and how long each road is kept. A test changes them.
var (
	// Under this many bytes a second, with more waiting to go, UDP is slow
	// enough for the relay to be worth trying: the public relays gave
	// between one and seven times this when they were measured.
	udpSlowRate int64 = 200 << 10
	// Under this, nothing is judged: the other end is not reading.
	udpDeadRate int64 = 2 << 10
	// How much of a second writing must have spent waiting for that second
	// to count as held back by the tunnel.
	udpPressedFor = 600 * time.Millisecond
	// Seconds in a row for "slow", and for "fast".
	udpSlowSecs = 10
	udpFastSecs = 2
	// How long the relay is kept the first time, and at most.
	udpStayFirst = 6 * time.Hour
	udpStayMost  = 7 * 24 * time.Hour
	// How long UDP is kept after the relay was no faster.
	udpWaitFirst = 24 * time.Hour
	udpWaitMost  = 7 * 24 * time.Hour
	// How often the running helper looks at what was written, and at the
	// file (every udpAutoReread looks).
	udpAutoEvery  = time.Second
	udpAutoReread = 5
)

// udpAutoState is what the file holds.
type udpAutoState struct {
	// "relay", or nothing for UDP.
	Road string `json:"road,omitempty"`
	// When this road was taken, and until when it is kept (Unix seconds):
	// the relay until UDP is tried again, UDP until the relay may be.
	Since int64 `json:"since,omitempty"`
	Until int64 `json:"until,omitempty"`
	// The streams the slow sending was in ("i:" or "o:" and the computer's
	// id), and what was seen: bytes a second over UDP, and through the
	// relay since.
	Peer   string `json:"peer,omitempty"`
	Direct int64  `json:"direct,omitempty"`
	Relay  int64  `json:"relay,omitempty"`
	// Seconds the relay is kept the next time it is taken, and UDP the next
	// time the relay is no faster. 0: the first time.
	Stay int64 `json:"stay,omitempty"`
	Wait int64 `json:"wait,omitempty"`
}

func (st udpAutoState) relay() bool { return st.Road == udpRoadRelay }

// udpSeen is one peer's streams as last written to: seconds in a row the
// tunnel held the writing back, the bytes a second it took in them, and
// whether the tunnel's packets go straight to the peer.
type udpSeen struct {
	peer     string
	secs     int
	rate     int64
	straight bool
}

func udpTwice(have int64, first, most time.Duration) (now time.Duration, next int64) {
	now = time.Duration(have) * time.Second
	if now < first {
		now = first
	}
	if now > most {
		now = most
	}
	n := 2 * now
	if n > most {
		n = most
	}
	return now, int64(n / time.Second)
}

// fast: UDP seen fast, on a path that is UDP.
func (o udpSeen) fast() bool {
	return o.straight && o.secs >= udpFastSecs && o.rate >= udpSlowRate
}

// faster: through the relay, at least half as fast again as UDP was.
func (st udpAutoState) faster(o udpSeen) bool {
	return o.peer == st.Peer && st.Direct > 0 && o.secs >= udpFastSecs && 2*o.rate >= 3*st.Direct
}

// seen is the state after something was seen, and whether it is another.
func (st udpAutoState) seen(now time.Time, o udpSeen) (udpAutoState, bool) {
	if o.rate < udpDeadRate {
		return st, false
	}
	if !st.relay() {
		// Through the relay already, with UDP allowed: no way straight to
		// that peer was found, and its pace is not UDP's.
		if !o.straight {
			return st, false
		}
		switch {
		case o.secs >= udpSlowSecs && o.rate < udpSlowRate:
			if now.Unix() < st.Until {
				// The relay was no faster a while ago: not yet again.
				return st, false
			}
			stay, next := udpTwice(st.Stay, udpStayFirst, udpStayMost)
			return udpAutoState{
				Road: udpRoadRelay, Since: now.Unix(), Until: now.Add(stay).Unix(),
				Peer: o.peer, Direct: o.rate, Stay: next, Wait: st.Wait,
			}, true
		case o.fast() && st.Stay != 0:
			st.Stay = 0
			return st, true
		}
		return st, false
	}
	if o.peer != st.Peer || st.Direct <= 0 {
		return st, false
	}
	switch {
	case st.faster(o):
		// Written down the first time, and when it is a good deal more.
		if o.rate > st.Relay+st.Relay/4 {
			st.Relay = o.rate
			return st, true
		}
	case o.secs >= udpSlowSecs && st.Relay == 0:
		wait, next := udpTwice(st.Wait, udpWaitFirst, udpWaitMost)
		return udpAutoState{
			Since: now.Unix(), Until: now.Add(wait).Unix(),
			Peer: st.Peer, Direct: st.Direct, Relay: o.rate, Stay: st.Stay, Wait: next,
		}, true
	}
	return st, false
}

// due is the state once the relay's time is up: UDP again.
func (st udpAutoState) due(now time.Time) (udpAutoState, bool) {
	if !st.relay() || now.Unix() < st.Until {
		return st, false
	}
	return udpAutoState{Since: now.Unix(), Peer: st.Peer, Direct: st.Direct, Relay: st.Relay, Stay: st.Stay, Wait: st.Wait}, true
}

// ── what is written, second by second ────────────────────────────────────

type udpPressSlot struct {
	sec  int64 // which second since udpEpoch
	busy int64 // nanoseconds of it in which some write was waiting
	n    int64 // bytes the writes took in it
}

type udpPressed struct {
	slots [udpSlots]udpPressSlot
	// The last second anything was noted in.
	last int64
	// Up to when (nanoseconds since udpEpoch) waiting has been counted: two
	// streams waiting through the same moment wait once.
	covered int64
	// Writes that have not returned, and when the first of them began.
	open  int
	since int64
	// Whether the tunnel's packets to the peer go straight there now.
	straight func() bool
}

var (
	udpEpoch = time.Now()
	udpPress struct {
		sync.Mutex
		m map[string]*udpPressed
	}
	// The running helper's switch is automatic and UDP is its to use: the
	// writes are timed.
	udpAutoRuns atomic.Bool
)

const udpSec = int64(time.Second)

func udpSlot(sec int64) int { return int(((sec % udpSlots) + udpSlots) % udpSlots) }

func udpFloor(ns int64) int64 {
	q := ns / udpSec
	if ns%udpSec < 0 {
		q--
	}
	return q
}

func (p *udpPressed) slot(s int64) *udpPressSlot {
	sl := &p.slots[udpSlot(s)]
	if sl.sec != s {
		*sl = udpPressSlot{sec: s}
	}
	return sl
}

// udpPressPeer is the peer's record, made where there is none and room for
// one. Caller holds udpPress.
func udpPressPeer(peer string) *udpPressed {
	p := udpPress.m[peer]
	if p == nil {
		if len(udpPress.m) >= udpPeersMax {
			return nil
		}
		if udpPress.m == nil {
			udpPress.m = map[string]*udpPressed{}
		}
		p = &udpPressed{}
		udpPress.m[peer] = p
	}
	return p
}

// udpPressRoad says how to ask whether the tunnel goes straight to the peer
// (a stream says it with each write, udpPressBegin).
func udpPressRoad(peer string, straight func() bool) {
	if peer == "" || straight == nil {
		return
	}
	udpPress.Lock()
	defer udpPress.Unlock()
	if p := udpPressPeer(peer); p != nil {
		p.straight = straight
	}
}

// udpPressBegin notes a write to the peer that began at t0 and has yet to
// return; straight, where given, is how to ask about the peer's road from
// now on. Whether it was noted: only then is its end (udpPressEnd).
func udpPressBegin(peer string, t0 time.Time, straight func() bool) bool {
	if peer == "" {
		return false
	}
	udpPress.Lock()
	defer udpPress.Unlock()
	p := udpPressPeer(peer)
	if p == nil {
		return false
	}
	if straight != nil {
		p.straight = straight
	}
	a := int64(t0.Sub(udpEpoch))
	if p.open == 0 {
		p.since = a
	}
	p.open++
	if s := udpFloor(a); s > p.last {
		p.last = s
	}
	return true
}

// udpPressEnd notes that the write begun at t0 returned at t1 having taken n
// bytes: the waiting counted once, each second given its share of the bytes.
func udpPressEnd(peer string, t0, t1 time.Time, n int) {
	a, b := int64(t0.Sub(udpEpoch)), int64(t1.Sub(udpEpoch))
	if b < a {
		a = b
	}
	udpPress.Lock()
	defer udpPress.Unlock()
	p := udpPress.m[peer]
	if p == nil {
		return
	}
	if p.open > 0 {
		p.open--
	}
	// A write longer than is kept: its end, with its share of the bytes.
	bytes := int64(n)
	if bytes < 0 {
		bytes = 0
	}
	if span := int64(udpSlots-2) * udpSec; b-a > span {
		bytes = bytes * span / (b - a)
		a = b - span
	}
	// The waiting, where none was counted yet.
	if lo := max(a, p.covered); b > lo {
		for s := udpFloor(lo); s <= udpFloor(b); s++ {
			if d := min(b, (s+1)*udpSec) - max(lo, s*udpSec); d > 0 {
				p.slot(s).busy += d
			}
		}
		p.covered = b
	}
	// The bytes, over the time the write took.
	if total := b - a; total == 0 {
		p.slot(udpFloor(b)).n += bytes
	} else if bytes > 0 {
		for s := udpFloor(a); s <= udpFloor(b); s++ {
			if d := min(b, (s+1)*udpSec) - max(a, s*udpSec); d > 0 {
				p.slot(s).n += bytes * d / total
			}
		}
	}
	if s := udpFloor(b); s > p.last {
		p.last = s
	}
}

// udpPressAdd is a whole write at once: begun at t0, returned at t1.
func udpPressAdd(peer string, t0, t1 time.Time, n int) {
	if n > 0 && udpPressBegin(peer, t0, nil) {
		udpPressEnd(peer, t0, t1, n)
	}
}

// udpPressSeen is what each peer's streams showed up to the last whole
// second before now: the run of held-back seconds that ends there, without
// its first. A write that has yet to return has been waiting since it began.
func udpPressSeen(now time.Time) []udpSeen {
	at := int64(now.Sub(udpEpoch))
	end := udpFloor(at) - 1
	type found struct {
		o        udpSeen
		straight func() bool
	}
	var got []found
	udpPress.Lock()
	for peer, p := range udpPress.m {
		if p.open == 0 && end-p.last > int64(udpPressKept/time.Second) {
			delete(udpPress.m, peer)
			continue
		}
		busy := func(s int64) int64 {
			var v int64
			if sl := p.slots[udpSlot(s)]; sl.sec == s {
				v = sl.busy
			}
			if p.open > 0 {
				if d := min(at, (s+1)*udpSec) - max(p.since, p.covered, s*udpSec); d > 0 {
					v += d
				}
			}
			return v
		}
		run, bytes, first := 0, int64(0), int64(0)
		for s := end; run < udpSlots-2; s-- {
			if busy(s) < int64(udpPressedFor) {
				break
			}
			first = 0
			if sl := p.slots[udpSlot(s)]; sl.sec == s {
				first = sl.n
			}
			run++
			bytes += first
		}
		if run < 2 {
			continue
		}
		got = append(got, found{udpSeen{peer: peer, secs: run - 1, rate: (bytes - first) / int64(run-1)}, p.straight})
	}
	udpPress.Unlock()
	// Asked with nothing held: the answer is another lock's (the tunnel's
	// own, or the clients').
	out := make([]udpSeen, 0, len(got))
	for _, f := range got {
		f.o.straight = f.straight != nil && f.straight()
		out = append(out, f.o)
	}
	return out
}

func udpPressForget() {
	udpPress.Lock()
	udpPress.m = nil
	udpPress.Unlock()
}

// udpMeter is a stream to one of the owner's computers whose writes are
// timed. Nothing of what is written is looked at.
type udpMeter struct {
	net.Conn
	peer string
	// Whether the tunnel this stream is in sends straight to the peer now.
	straight func() bool
}

func (m *udpMeter) Write(p []byte) (int, error) {
	if !udpAutoRuns.Load() {
		return m.Conn.Write(p)
	}
	t0 := time.Now()
	noted := udpPressBegin(m.peer, t0, m.straight)
	n, err := m.Conn.Write(p)
	if noted {
		udpPressEnd(m.peer, t0, time.Now(), n)
	}
	return n, err
}

func (m *udpMeter) CloseWrite() error {
	if cw, ok := m.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("no half close")
}

// udpMetered is the tunnel's connection to the peer with its writes timed
// (mesh_stream.go). out: opened from here, not taken at the door: the two
// are different tunnels, with a road each, and straight says whether this
// one's packets go straight to the peer now.
func udpMetered(c net.Conn, agent string, out bool, straight func() bool) net.Conn {
	if c == nil || agent == "" {
		return c
	}
	peer := "i:" + agent
	if out {
		peer = "o:" + agent
	}
	return &udpMeter{Conn: c, peer: peer, straight: straight}
}

// ── the file ─────────────────────────────────────────────────────────────

// udpFiles keeps this process's readers of the switch away from a file one
// of its own goroutines is in the middle of writing: the watcher would take
// a half-written file for a switch turned (udpWatch).
var udpFiles sync.RWMutex

// udpAutoRead reads the file: what it holds, whether it is there, and
// whether there was an answer to read at all (udpSwitch says when there is
// none). A file that says nothing a helper wrote is the switch with nothing
// learned yet.
func udpAutoRead() (st udpAutoState, on, known bool) {
	path := meshPath(udpAutoFile)
	if path == "" {
		return st, false, false
	}
	udpFiles.RLock()
	b, err := os.ReadFile(path)
	udpFiles.RUnlock()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return st, false, false
		}
		if d, err := os.Stat(filepath.Dir(path)); err != nil || !d.IsDir() {
			return st, false, false
		}
		return st, false, true
	}
	if json.Unmarshal(b, &st) != nil {
		st = udpAutoState{}
	}
	if st.Road != udpRoadRelay {
		st.Road = ""
	}
	return st, true, true
}

// udpHeld: the environment this process started with keeps UDP off whatever
// the files say (MON_UDP, or the library's variable as somebody else set
// it): the switch is not this helper's to turn.
func udpHeld() bool { return udpEnvOff() || udpTheirs.Load() }

// udpAutoIs: the switch is automatic, and nothing beside it says always off.
func udpAutoIs() bool {
	if off, known := udpFileOff(); off || !known {
		return false
	}
	_, on, _ := udpAutoRead()
	return on
}

// setUDPMode writes the switch: "on" (UDP, always), "off" (the relay,
// always) or "auto". The files are written in the order that never reads as
// "on" on the way from one of the others to the other. Automatic that is
// automatic already keeps what it learned.
func setUDPMode(mode string) error {
	off, auto := meshPath(udpOffFile), meshPath(udpAutoFile)
	if off == "" || auto == "" {
		return errors.New("no config directory")
	}
	rm := func(p string) error {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	udpFiles.Lock()
	defer udpFiles.Unlock()
	// The owner's word: whatever this helper had decided by itself is over.
	defer udpAutoTook.Store(false)
	switch mode {
	case "on":
		if err := rm(auto); err != nil {
			return err
		}
		return rm(off)
	case "off":
		if err := os.MkdirAll(filepath.Dir(off), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(off, nil, 0o600); err != nil {
			return err
		}
		return rm(auto)
	case "auto":
		if err := os.MkdirAll(filepath.Dir(auto), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(auto, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		switch {
		case err == nil:
			_, werr := f.WriteString("{}\n")
			if cerr := f.Close(); werr == nil {
				werr = cerr
			}
			if werr != nil {
				return werr
			}
		case !errors.Is(err, os.ErrExist):
			return err
		default:
			// There already: a file, or the always-off beside it stays.
			if st, err := os.Lstat(auto); err != nil || !st.Mode().IsRegular() {
				return errors.New(udpAutoFile + " is there and is not a file")
			}
		}
		return rm(off)
	}
	return errors.New("neither on, off nor auto")
}

// ── the running helper ───────────────────────────────────────────────────

var udpAuto struct {
	sync.Mutex
	on bool
	st udpAutoState
	// The file's time as it was read: changed, somebody else wrote it.
	mod   time.Time
	looks int
	// A road decided on, kept until nothing is open.
	next *udpAutoState
}

// udpAutoTook: the file names another road than this process is on, and by
// this helper's own doing: the watcher starts again only with nothing open
// (udpAutoHold). The owner's word (setUDPMode) clears it.
var udpAutoTook atomic.Bool

// udpAutoIdle: nothing is open between this helper and the owner's other
// computers, nor was a moment ago (mesh_live.go lingers), and no answer to
// the page is on its way. A test swaps it.
var udpAutoIdle = func() bool {
	meshStreams.Lock()
	n := meshStreams.n
	meshStreams.Unlock()
	return n == 0 && len(liveNow()) == 0 && time.Now().UnixNano() >= udpAnswering.Load()
}

// udpAutoHold is the watcher's, before it starts this helper again for a
// road the helper took by itself: with nothing open, no stream is taken
// from here on (meshStreamsHold), and that is so until the start-again has
// happened or udpAutoFree is called. false: something is open, not now.
func udpAutoHold() bool {
	if !meshStreamsHold() {
		return false
	}
	if !udpAutoIdle() {
		meshStreamsFree()
		return false
	}
	return true
}

func udpAutoFree() { meshStreamsFree() }

func udpAutoMod() time.Time {
	st, err := os.Stat(meshPath(udpAutoFile))
	if err != nil {
		return time.Time{}
	}
	return st.ModTime()
}

// udpAutoWrite writes the state into the file that is there, and never
// makes one: a file somebody took away while this helper was deciding stays
// away. Whether it was written.
func udpAutoWrite(st udpAutoState) bool {
	path := meshPath(udpAutoFile)
	if path == "" {
		return false
	}
	b, err := json.Marshal(st)
	if err != nil {
		return false
	}
	b = append(b, '\n')
	udpFiles.Lock()
	defer udpFiles.Unlock()
	f, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		return false
	}
	// Over what is there and then cut to length: the file is never empty
	// on the way, to a reader in another process either.
	_, werr := f.WriteAt(b, 0)
	if werr == nil {
		werr = f.Truncate(int64(len(b)))
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr == nil
}

func udpRate(v int64) string { return fmt.Sprintf("%d KB/s", (v+512)>>10) }

// udpAutoTick is one look by the running helper: the file read again where
// it is time to, what was written since judged, and a road decided on taken
// once nothing is open. idle is asked only then.
func udpAutoTick(now time.Time, idle func() bool) {
	udpAuto.Lock()
	defer udpAuto.Unlock()
	// The file, every few looks and whenever its time says somebody else has
	// written it; taken where it is another than the one held.
	if udpAuto.looks%udpAutoReread == 0 || !udpAutoMod().Equal(udpAuto.mod) {
		st, on, known := udpAutoRead()
		if known {
			if mod := udpAutoMod(); on != udpAuto.on || st != udpAuto.st || !mod.Equal(udpAuto.mod) {
				udpAuto.on, udpAuto.st, udpAuto.mod, udpAuto.next = on, st, mod, nil
			}
		}
	}
	udpAuto.looks++
	// Automatic, and UDP this helper's to use: not always off by the file
	// beside it, nor held off by the environment (udp.go).
	forced, known := udpFileOff()
	runs := udpAuto.on && known && !forced && !udpHeld()
	udpAutoRuns.Store(runs)
	if !runs {
		udpAuto.next = nil
		udpPressForget()
		return
	}
	// The file ahead of this process: it is about to start again (udpWatch),
	// and what it sends now is not on the road the file names.
	if udpAuto.st.relay() != udpOff() {
		return
	}
	seen := udpPressSeen(now)
	if next := udpAuto.next; next != nil {
		// Decided, and waiting for the streams to end: given up where the
		// same streams have since shown the opposite.
		for _, o := range seen {
			if next.relay() && o.peer == next.Peer && o.fast() {
				warnf("udp: sending to %s over UDP runs at %s now; UDP is kept", o.peer, udpRate(o.rate))
				udpAuto.next = nil
				break
			}
			if !next.relay() && next.Until != 0 && udpAuto.st.faster(o) {
				warnf("udp: through the relay, sending to %s runs at %s now; the relay is kept", o.peer, udpRate(o.rate))
				udpAuto.next = nil
				break
			}
		}
	}
	if udpAuto.next == nil {
		for _, o := range seen {
			st, changed := udpAuto.st.seen(now, o)
			if !changed {
				continue
			}
			if st.relay() == udpAuto.st.relay() {
				// Something learned, the road as it was.
				if udpAutoWrite(st) {
					udpAuto.st, udpAuto.mod = st, udpAutoMod()
				}
				continue
			}
			if st.relay() {
				warnf("udp: sending to %s ran at %s over UDP with more waiting; the relay is tried once nothing is open", o.peer, udpRate(o.rate))
			} else {
				warnf("udp: through the relay, sending to %s ran at %s, and over UDP at %s; UDP again once nothing is open", o.peer, udpRate(o.rate), udpRate(udpAuto.st.Direct))
			}
			udpAuto.next = &st
			break
		}
		if udpAuto.next == nil {
			if st, changed := udpAuto.st.due(now); changed {
				warnf("udp: the relay has had its time; UDP is tried again once nothing is open")
				udpAuto.next = &st
			}
		}
	}
	if udpAuto.next == nil || !idle() {
		return
	}
	// Dated from now: the road is taken now, not when it was decided on.
	st := *udpAuto.next
	if d := now.Unix() - st.Since; d > 0 && st.Until != 0 {
		st.Until += d
	}
	st.Since = now.Unix()
	udpAuto.next = nil
	// Said before the file says it: the watcher that finds the switch
	// turned must know whose doing it was.
	udpAutoTook.Store(true)
	if udpAutoWrite(st) {
		// udpWatch finds the switch turned and starts this helper again.
		udpAuto.st, udpAuto.mod = st, udpAutoMod()
	} else {
		udpAutoTook.Store(false)
	}
}

// udpAutoLoop is the long-running helper's.
func udpAutoLoop() {
	for {
		time.Sleep(udpAutoEvery)
		udpAutoTick(time.Now(), udpAutoIdle)
	}
}

// udpAutoSays is the automatic switch as a page and the command line are
// told of it.
type udpAutoSays struct {
	// The road this helper is on: "udp" or "relay".
	Road string `json:"road"`
	// When the file's road was taken and until when it is kept, and what
	// was seen, in bytes a second (udpAutoState).
	Since  int64 `json:"since,omitempty"`
	Until  int64 `json:"until,omitempty"`
	Direct int64 `json:"direct,omitempty"`
	Relay  int64 `json:"relay,omitempty"`
}

// udpAutoView is the automatic switch as it stands, nil where the switch is
// not automatic or the environment holds UDP off whatever it says. off:
// whether the process asked about uses no UDP.
func udpAutoView(off bool) *udpAutoSays {
	if udpHeld() || !udpAutoIs() {
		return nil
	}
	st, _, _ := udpAutoRead()
	v := &udpAutoSays{Road: udpRoadUDP, Since: st.Since, Until: st.Until, Direct: st.Direct, Relay: st.Relay}
	if off {
		v.Road = udpRoadRelay
	}
	return v
}
