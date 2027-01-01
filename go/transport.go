package main

// Two ways to get readings out: a local listener for the demo page, and the
// outbound push that makes watching a remote machine possible.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Pages allowed to read from the local listener. A wide-open localhost port
// would let ANY page you happen to visit read your plan and quota.
var allowedOrigins = map[string]bool{
	"http://localhost:8124":     true,
	"http://127.0.0.1:8124":     true,
	"http://localhost:8125":     true,
	"http://127.0.0.1:8125":     true,
	"https://www.200000.live":   true,
	"https://200000.live":       true,
	"https://tools.subnsub.com": true,
	"https://tool.subnsub.com":  true,
}

// Concurrent /events streams, and why /events is stricter than /quota: a
// request with no Origin cannot READ the response cross-origin, but it can
// still hold a stream open, and enough of them starve the real page. /quota
// stays open to curl for debugging — it answers and hangs up.
const maxStreams = 8

var streams struct {
	sync.Mutex
	n int
}

func serve(port int) {
	mux := http.NewServeMux()

	mux.HandleFunc("/quota", func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && !allowedOrigins[origin] {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		cors(w, origin)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(dump(collectAll()))
	})

	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if !allowedOrigins[origin] {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		streams.Lock()
		if streams.n >= maxStreams {
			streams.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		streams.n++
		streams.Unlock()
		defer func() { streams.Lock(); streams.n--; streams.Unlock() }()

		cors(w, origin)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)

		/* A client that stops reading would otherwise block Fprintf forever,
		   holding a stream slot for good. A blanket WriteTimeout on the server
		   cannot express this — it would also kill healthy long-lived streams —
		   so the deadline is refreshed per write instead. */
		rc := http.NewResponseController(w)
		for {
			// Collect first, then arm the deadline: it bounds the WRITE, and
			// a collection that runs a vendor's CLI (agy 45 s)
			// would otherwise spend the window before the first byte went out
			// and close a healthy stream (direct.go's
			// stream already orders it this way).
			body := dump(collectAll())
			if err := rc.SetWriteDeadline(time.Now().Add(15 * time.Second)); err != nil {
				return
			}
			if _, err := fmt.Fprintf(w, "data: %s\n\n", body); err != nil {
				return // client went away or stopped reading
			}
			if err := rc.Flush(); err != nil {
				return
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(10 * time.Second):
			}
		}
	})

	// 127.0.0.1, never 0.0.0.0 — this must not be reachable from the network.
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	warnf("subnsub serving on http://%s  (/quota, /events)", addr)
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		// No WriteTimeout: /events is a long-lived stream and a global write
		// deadline would cut it off. That handler sets its own per-write
		// deadline instead.
		IdleTimeout: 60 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil {
		warnf("listener stopped: %v", err)
	}
}

func cors(w http.ResponseWriter, origin string) {
	if allowedOrigins[origin] {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
	}
}

// The push interval is FIXED at 30 s and is not a setting. `connect` takes no interval
// any more, no environment variable reads one, and the relay enforces the
// same floor on its side (a push inside 25 s of the
// last accepted one is answered 429 with Retry-After, and the loop below
// sleeps exactly that), so a rebuilt helper gains nothing by trying.
// Everything else the helper says to the relay already rides
// this push or its answer: the console polls only when the answer says the
// mailbox has something (hint.go), sessions sync sends nothing when nothing
// is new, and the version check is hourly.
//
// minInterval / maxInterval still bound `watch`, the local printer, which
// talks to nobody.
const (
	defaultInterval = 30.0
	minInterval     = 5.0
	maxInterval     = 60.0
	// The least time between two SENDS, whatever the period arithmetic says:
	// just under the period less its jitter, and over the relay's 25 s floor
	// with the network's variance to spare.
	minSendGap = 28 * time.Second
	// A dual-stack machine ordinarily lets Go choose between A and AAAA. That
	// is the right default for generic HTTP, but this particular connection is
	// also how the relay observes the machine's egress address. Give IPv4 a
	// short first attempt so the dashboard gets the useful NAT/public-v4
	// address when the machine has one, then fall back to the ordinary dual-
	// stack dial rather than taking an IPv6-only machine offline.
	relayIPv4Timeout = 3 * time.Second
)

// Wrap a dial function with the relay's address-family preference. Kept at
// the dial boundary — rather than asking a third-party "what is my IP" service
// and putting its answer in the payload — so the address remains an observation
// made by the relay, not a claim made by the helper. (The machine's IPv4 is the
// one exception, reported beside it as public_ipv4 for when this preference
// cannot work: see ipv4.go.)
func ipv4FirstDialContext(
	dial func(context.Context, string, string) (net.Conn, error),
	timeout time.Duration,
) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		// http.Transport asks for "tcp". Preserve an explicit tcp4/tcp6 (and
		// any non-TCP caller) rather than changing a choice already made above
		// this layer.
		if network != "tcp" {
			return dial(ctx, network, address)
		}

		v4ctx, cancel := context.WithTimeout(ctx, timeout)
		conn, err := dial(v4ctx, "tcp4", address)
		cancel()
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return dial(ctx, network, address)
	}
}

func relayTransport() *http.Transport {
	// Clone the standard transport instead of constructing a partial one: its
	// proxy support, HTTP/2 settings, pooling and timeouts should stay exactly
	// as Go ships them. Only address-family selection is special here.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = ipv4FirstDialContext(transport.DialContext, relayIPv4Timeout)
	return transport
}

// Dial out and push readings, forever.
//
// This is the shape that matters: the machine you want to watch is usually one
// you cannot reach — behind NAT, behind a cloud firewall, on a laptop that
// moves. Nothing here listens; it only makes outbound HTTPS, which is the one
// thing that works everywhere.
func connect(base, token string) {
	every := defaultInterval
	url := strings.TrimRight(base, "/") + "/push"
	// The token is not fixed for the life of the process: it expires, and it is
	// traded for a fresh one before it does. See renew.go for why that happens
	// against the site rather than against the relay, and why renewal never
	// trusts anything a relay answers. The push response — once discarded
	// unread by everyone — is now read on every machine, under the rule and
	// the bound in hint.go: two bits, whether to poll for work (acted on
	// only where an instruction switch is on) and whether this machine is
	// watched and set to refresh its quota on its own (pace.go, every
	// machine).
	renew := newRenewer(base)
	// The console runs beside this loop, not inside it: a held poll must never
	// delay a reading, and a command that takes 30 seconds must not make the
	// machine look silent for 30 seconds. It shares the token through a box
	// rather than a copy, because renewal rotates that string underneath it.
	relayRuns.Store(true)
	tok := &tokenBox{}
	tok.set(token)
	// The account keys on every reading are HMACs under this token's account
	// part (accountkey.go) — seeded once, because a renewal keeps that part.
	setAccountRoom(token)
	// This directory's lock, taken by the first helper to report from it
	// (twin.go twinAlone).
	twinAlone()
	// The Security tab's check from the internet asks the relay with the
	// same token (firewall.go).
	firewallRelay(base, tok)
	// A ticket for our own speed test is asked of it the same way
	// (speednet.go).
	speedNetRelay(base, tok)
	// The channel back: each push response may say whether /commands has
	// anything, and the console loop stretches its idle timer when the relay
	// has taken over the pacing. Written by this loop, read by that one.
	hints := newHintBox()
	go consoleLoop(base, tok, hints)
	// And the archive, on its own clock for the same reason: a backfill that
	// takes ten minutes must not delay a single reading, and a relay that is
	// refusing chunks must not be able to make this machine look silent. It
	// checks its own switch on every pass and does nothing at all while that
	// switch is off, which is every install until an operator says otherwise.
	go syncLoop(base, tok)
	// And the owner's network (net.go): which of the owner's computers this
	// one may reach and answer, fetched here and judged by signatures. Idle
	// on a machine with no key pinned, and where MON_MESH is off.
	go netLoop(base, tok)
	// And the roads between the owner's computers, measured once a minute
	// while this machine's switch says to (mesh_probe.go): on mains power
	// unless told otherwise, never on a phone unless told to.
	go meshProbeLoop()
	// And the update timer, which does nothing at all until an operator has
	// turned on both remote updates and autoupdate at the machine
	// (update.go), and re-reads both switches on every pass.
	startAutoUpdate()
	// And the direct tunnel, when this machine's operator switched it on:
	// independent of the push in every way — its own clock, its own peers,
	// its own switch — so a tunnel that misbehaves can cost nothing but its
	// own watchers. It is also the console's only road (console.go): commands
	// ride it from a pinned browser, never the relay's mailbox.
	// MON_TRANSPORT=relay keeps it down for a run without touching the switch
	// (see direct.go), and with it the console.
	if directEnabled() {
		ensureDirect()
	}
	// Started before the first collection, so no push ever measures the system
	// for itself — the first one to do that would take the baseline every
	// subsequent sample's delta is measured against (see sampler.go).
	startSysSampler()
	startProbes()
	startCustom()
	// put on this Mac and the owner's other Macs (put.go).
	startPutSocket()
	// And a command line here reaching the owner's other computers (mesh.go).
	startMeshSocket()
	startSpaces(base, tok)
	startIPv4()
	// And the reach record's probe (reach.go): idle until a push fails.
	go reachLoop()
	client := &http.Client{
		Timeout:   15 * time.Second,
		Transport: relayTransport(),
		// Refuse redirects here too. The relay token is a bearer secret — it
		// can push readings and read them — and Go's default client keeps
		// Authorization across a redirect to the same domain or a subdomain,
		// judging by host alone without checking the scheme. So an https→http
		// hop on the same host would put the token on the wire in clear. The
		// Claude collector already refuses; this path is no different.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	fails := 0
	removed := false // the relay said the owner removed this computer (rejoin.go)
	// The relay said another helper is already reporting from this computer,
	// or that this machine id is in use on another one (twin.go).
	held, apart := false, false
	greeted := false // a push was accepted in this process's life
	// When the previous push was SENT. The period is measured from the start
	// of a round (below), which keeps the cadence at `every` whatever the
	// collection costs — but it also means two sends can land closer than
	// `every` when one round's collection was slow and the next's was
	// instant (10 s of collecting, then a cached round,
	// is a 20 s gap on the wire). The relay's floor (25 s) judges arrivals,
	// so sends keep a floor of their own, just under the period.
	var lastSent time.Time
	// The entry the relay last took, and until when one that says the same
	// is not sent (quietPrint, hint.go Every). Everything else of a round
	// goes on as it does: the collection, the archive's sample, the renewal.
	// Cleared by any answer but a 200, so a relay that is failing is asked
	// again every round.
	sentPrint, quietUntil := "", time.Time{}

	for {
		// The period is measured from HERE, so collecting and sending are
		// inside it rather than added to it: a sleep of `every` after a push
		// that took eight seconds to collect made the real cadence `every`
		// plus eight, and the relay's offline line (90 s) and the presence
		// threshold (100 s) are set against the cadence, not the sleep.
		started := time.Now()
		// Before the push, not after: a token that expires between two pushes
		// would otherwise cost a failed report and a card that goes silent for
		// an interval, for a renewal that was already due.
		if renew.due(token, time.Now(), false) {
			token = renew.attempt(token, time.Now())
			tok.set(token)
		}

		// Installed again after the owner removed this computer: said in
		// this push, and until one is accepted (rejoin.go).
		rejoin := rejoinDue()
		shaped := twinStamp(pushBodyWith(rejoin), token)
		print, quietable := quietPrint(shaped)
		if quietable && print == sentPrint && time.Now().Before(quietUntil) {
			wait := every*(0.95+0.1*jitter()) - time.Since(started).Seconds()
			if wait < 1 {
				wait = 1
			}
			select {
			case <-pushWake:
			case <-time.After(time.Duration(wait * float64(time.Second))):
			}
			continue
		}
		if b, is := shaped.(Beacon); is && quietable && sentPrint != "" && print != sentPrint {
			b.New = true
			shaped = b
		}
		sentPrint, quietUntil = "", time.Time{}
		body := relayBody(shaped)
		if !lastSent.IsZero() {
			if gap := minSendGap - time.Since(lastSent); gap > 0 {
				time.Sleep(gap)
			}
		}
		lastSent = time.Now()
		req, err := http.NewRequest("POST", url, bytes.NewReader(body))
		if err != nil {
			warnf("cannot build request")
			return
		}
		req.Header.Set("Content-Type", "application/json")
		// Bearer, not a query parameter: a token in the URL ends up in the
		// relay's request logs and every proxy in between.
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("User-Agent", "subnsub")
		// And this computer's own signature (machine.go): the token is the
		// account's, the same on each of its computers.
		relaySign(req, agentID(), body)

		wait := every
		// A wait the relay dictated (Retry-After) counts from the response,
		// not from the start of the round: the subtraction below is for the
		// period, and taking this round's collection off a relay's number
		// would land the retry inside the same floor.
		fixedWait := false
		resp, err := client.Do(req)
		if err == nil {
			noteRelayDate(resp.Header)
		}
		switch {
		case err != nil:
			fails++
			warnf("push failed")
			reachRelayLost(time.Now())
			// No response, no hint — and the backoff below stretches the gap
			// past a shell command's whole lifetime. If anything is waiting,
			// only a poll can find it now, so the console loop is woken on
			// every path that fails to deliver a hint (see hint.go).
			hints.wakeNow()
			wait = every * math.Min(math.Pow(2, float64(fails)), 10)
		case resp.StatusCode == 200:
			reachRelayHeard(time.Now())
			absorbHint(hints, resp.Body)
			if quietable {
				sentPrint = print
				if e := relayEverySec.Load(); e > 0 {
					quietUntil = lastSent.Add(time.Duration(e)*time.Second - quietEarly)
				}
			}
			if fails > 0 {
				warnf("reconnected")
			}
			fails = 0
			removed = false
			if held || !greeted {
				twinAccepted()
			}
			held, apart, greeted = false, false, true
			if rejoin {
				rejoinDone()
			}
			token = renew.afterPush(200, token, time.Now())
		case resp.StatusCode == 429:
			// The relay is pacing the ROOM, not rejecting us: several machines
			// share one, and two that started together collide.
			//
			// Backing off by whole multiples of a fixed cadence is exactly the
			// wrong answer here — the phase between two helpers never changes,
			// so the pair that collided once collides on every subsequent
			// round, forever. A short RANDOM wait is what breaks the lock:
			// after it, the two are no longer in step.
			// The relay may say how long: its per-machine floor answers with
			// the seconds left until the next push it will accept (Retry-After),
			// and sleeping exactly that costs one request instead of a retry
			// every few seconds until the floor passes. Bounded, because the
			// header is the relay's word and the push loop is the machine's
			// heartbeat: never longer than the offline line.
			retryAfter := 0.0
			if v, err := strconv.ParseFloat(strings.TrimSpace(resp.Header.Get("Retry-After")), 64); err == nil && v > 0 && v <= 60 {
				retryAfter = v
			}
			resp.Body.Close()
			warnf("relay is pacing us; retrying shortly")
			hints.wakeNow() // a paced push carried no hint either
			if retryAfter > 0 {
				wait = retryAfter + jitter()
				fixedWait = true
			} else {
				wait = 2 + 3*jitter()
			}
		default:
			// 4xx means this client is wrong (bad token, room not enabled) and
			// retrying at speed won't fix it. Back off rather than hammer.
			code := resp.StatusCode
			// 409 is the relay saying the ROOM is full of machines that are all
			// still reporting — nothing wrong with this client or its token, and
			// the operator's fix is on the dashboard (forget one) or in the
			// plan. The body says so in words; a bounded slice of it goes to
			// the log, because "push rejected: 409" alone sends somebody
			// reading it to the token first.
			// 423 is the relay holding this machine id for another key (the
			// owner's network, machine.go): again not the token, and again
			// said in words.
			// 410 "machine removed" is the owner having removed this computer
			// from the Dashboard: nothing is wrong and nothing here mends it,
			// so it is said once and asked again seldom (rejoin.go).
			// 409 with one of twin.go's two sentences is the relay telling
			// two helpers apart: this machine id is in use on another
			// computer (this one makes itself a new identity and starts
			// over), or another helper is already reporting from this
			// computer (this one waits for it to stop). Each is said once.
			gone, split, second, again := false, false, false, false
			if code == 409 || code == http.StatusLocked || code == http.StatusGone {
				b, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
				resp.Body.Close()
				said := strings.Map(printableASCII, strings.TrimSpace(string(b)))
				gone = code == http.StatusGone && said == relayRemoved
				split = code == 409 && said == twinSplitWords
				second = code == 409 && said == twinSecondWords
				if !(gone && removed) && !(second && held) && !(split && apart) {
					warnf("push rejected: %d (%s)", code, said)
				}
				if gone && !removed {
					warnf("this computer was removed from the Dashboard; install subnsub again to bring it back")
				}
				if split && !apart {
					// Starts the helper over where it can; where it
					// cannot it has said why, and this one asks seldom.
					twinSplit()
				}
				if code == http.StatusLocked && joinedIDRefused() {
					// The id its voucher gave is another computer's by
					// now (the install line was run there first): this
					// one becomes a computer of its own, once.
					twinSplit()
				}
				if second {
					again = twinRefused(held)
				}
			} else {
				resp.Body.Close()
				warnf("push rejected: %d", code)
			}
			fails++
			if gone || split || second {
				// The relay answered, and as it means to: not an outage, and
				// nothing for the reach record or its probes.
				reachRelayHeard(time.Now())
			} else {
				reachRelayLost(time.Now())
			}
			hints.wakeNow() // rejected pushes carry no hint; see the err case
			// 401/403 is the relay saying this token is not (or is no longer)
			// one it will take — the other moment worth asking the site for a
			// new one. What that means for the renewal state lives in
			// afterPush, so the tests exercise the same path this does.
			token = renew.afterPush(code, token, time.Now())
			wait = every * math.Min(math.Pow(2, float64(fails)), 10)
			if gone {
				removed = true
			}
			switch {
			case split:
				apart = true
				wait, fixedWait = removedEvery*(0.9+0.2*jitter()), true
			case again:
				// The next push says something else (twin.go twinRefused),
				// and the refusal was no push the relay counted: the floor
				// between two sends does not apply to it.
				wait, fixedWait = 2+3*jitter(), true
				lastSent = time.Time{}
			case second:
				held = true
				wait, fixedWait = twinSecondEvery*(0.9+0.2*jitter()), true
			}
		}
		// Removed, and until a push is accepted: asked again seldom, whatever
		// this round came to (a relay that was busy, a network that dropped).
		if removed && wait < removedEvery*0.9 {
			wait = removedEvery * (0.9 + 0.2*jitter())
		}
		// Whatever the branch above did to the token, the console loop is
		// holding the old one until told. One line here rather than three
		// inside the switch: every path leaves through it.
		tok.set(token)
		// Spread the steady-state cadence too, by a few percent. Machines
		// installed in one sitting otherwise stay in lockstep for as long as
		// they run, and the collision that costs one of them a push is the same
		// collision every time.
		if wait == every {
			wait = every * (0.95 + 0.1*jitter())
		}
		// Less what this round already spent; never to zero (the relay's
		// per-machine gap is 2 s, and a hot loop is the one thing the sleep
		// must never become).
		if spent := time.Since(started).Seconds(); spent > 0 && !fixedWait {
			wait -= spent
		}
		if wait < 1 {
			wait = 1
		}
		// A refresh pressed on the page ends this sleep early (pushWake), so
		// the figures it asked for ride the next push now rather than up to
		// a minute later. One token, and only a sleep listens: a wake that
		// lands mid-push is banked and ends the following sleep at once.
		if removed || apart || held {
			// Nothing a page asks for is sent from here: the sleep is the
			// whole of it.
			time.Sleep(time.Duration(wait * float64(time.Second)))
			continue
		}
		select {
		case <-pushWake:
		case <-time.After(time.Duration(wait * float64(time.Second))):
		}
	}
}

// pushWake ends the push loop's current sleep. Holds one token; see the
// select above.
var pushWake = make(chan struct{}, 1)

func wakePush() {
	select {
	case pushWake <- struct{}{}:
	default:
	}
}

// A float in [0,1), from the system CSPRNG.
//
// crypto/rand rather than math/rand because this binary already imports it for
// the token and the machine id, and pulling in a second generator to seed for
// scheduling noise buys nothing. A failure falls back to no jitter, which is
// the pre-jitter behaviour rather than a hang.
func jitter() float64 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return float64(uint16(b[0])<<8|uint16(b[1])) / 65536.0
}

// A usable number of seconds, whatever was passed in.
//
// math.Min/Max propagate NaN rather than rejecting it, and a NaN or negative
// duration makes time.Sleep return immediately — turning the push loop into a
// hot loop against the relay. Anything that is not a finite positive number
// falls back to the default.
func clampInterval(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return defaultInterval
	}
	if v < minInterval {
		return minInterval
	}
	if v > maxInterval {
		return maxInterval
	}
	return v
}

// printableASCII keeps a relay's error body fit for a log line: one line, no
// control characters, nothing that a terminal would interpret. Anything else
// is dropped rather than escaped — the words are what matter.
func printableASCII(r rune) rune {
	if r >= 0x20 && r <= 0x7e {
		return r
	}
	return -1
}

// Beacon is what the relay push shrinks to once this machine's tunnel is up
// (user 2026-09-01: a machine on the direct road must not hold a relay seat).
// Enough for a dashboard to find the road — the address — and to know what
// the machine will do and whether it takes a signed enrolment; no reading, no
// history, a few hundred bytes. The relay files it outside the room's seats.
type Beacon struct {
	Beacon bool `json:"beacon"`
	// A sealed READING (seal.go): this machine has no tunnel, its readings
	// are kept on the relay, and the reading is in X. It holds a seat there
	// as a reading does; Beacon is then false.
	Sealed bool `json:"sealed,omitempty"`
	// Whether this machine's readings are kept on the relay (seal.go
	// relayStore): on or off.
	Store string `json:"st,omitempty"`
	// What only the allowed browsers read (seal.go): the name and the
	// machine's own addresses, or the whole reading under Sealed.
	X *sealBox `json:"x,omitempty"`
	// The archive's newest closed buckets, each sealed: [start, box].
	// What a notification is made of, in the clear, while the relay says
	// somebody has notifications on (seal.go AlertFacts).
	Alert  *AlertFacts `json:"alert,omitempty"`
	Rejoin bool        `json:"rejoin,omitempty"`
	// Which process and which installation this is, for the relay to tell a
	// copied disk from a restart (twin.go); set on a push to the relay alone.
	Run           string  `json:"run,omitempty"`
	Host          string  `json:"host,omitempty"`
	Second        bool    `json:"second,omitempty"`
	Split         bool    `json:"split,omitempty"`
	CapturedAt    float64 `json:"captured_at"`
	AgentID       string  `json:"agent_id,omitempty"`
	AgentLabel    string  `json:"agent_name,omitempty"`
	Rename        bool    `json:"rename"`
	HelperVersion string  `json:"helper_version,omitempty"`
	DirectAddr    string  `json:"direct_addr"`
	// The console's spare-road key (econ.go): carried here too, so a machine
	// whose own tunnel is up but whose WATCHER cannot reach it can still use
	// the sealed relay road.
	Econ string `json:"econ,omitempty"`
	// The terminal sessions running here (types.go Snapshot.Ptys).
	Ptys        *[]ptyListed `json:"ptys,omitempty"`
	Console     bool         `json:"exec"`
	Update      bool         `json:"upd"`
	AutoUpdate  bool         `json:"auto"`
	Diagnostics bool         `json:"diag"`
	Signed      bool         `json:"sgn"`
	// The passkeys that may vouch for a browser here and the keys pinned
	// (types.go Snapshot.Passkeys): on the direct road the beacon is what
	// tells the relay this machine takes an enrolment.
	Passkeys    []string `json:"pk"`
	TrustedKeys []string `json:"tk,omitempty"`
	// Whether a pinned browser may press this machine's tiles (tileaction.go).
	Act bool `json:"act"`
	// Whether this machine takes the `myip` command (myip.go).
	MyIP bool `json:"myip"`
	// The other namespaces' exits ride the beacon too (spaces.go): on the
	// direct road the beacon is the only thing of this machine's the relay
	// sees, and the relay is what turns a stamp into an address.
	Spaces []Space `json:"spaces,omitempty"`
	// And the last rebuild (types.go Wiped): the relay's record of a wiped
	// machine must not depend on which road it came back on.
	Wiped []int64 `json:"wiped,omitempty"`
	// And the record's unacknowledged rows (types.go Outages): on the
	// direct road the relay is still the record's one durable home.
	Outages      []outageRow `json:"outages,omitempty"`
	OutagesSince int64       `json:"outages_since,omitempty"`
	// And the reach record's (types.go Reach).
	Reach []outageRow `json:"reach,omitempty"`
	// And the archive's newest closed five-minute buckets, without process
	// names (history.go historyCoarseClosed): the relay files them, so a
	// browser that cannot reach the tunnel still has a trend to draw.
	Hist []histRow `json:"hist,omitempty"`
	// And the machine's own IPv4 (ipv4.go), for the card the beacon makes
	// before the tunnel connects.
	PublicIPv4 string      `json:"public_ipv4,omitempty"`
	PublicCC   string      `json:"public_cc,omitempty"`
	UpdateNext int64       `json:"update_next,omitempty"`
	UpdateLast *updateLast `json:"update_last,omitempty"`
	// And the operator's tiles that are bad now (custom.go tilesBad): their
	// names and a few words, never the tiles — the relay's alert is the one
	// thing a closed browser has, and on this road it sees no tile.
	TilesBad []TileAlert `json:"tiles_bad,omitempty"`
	// This entry says something the last one the relay took did not
	// (quietPrint): the relay keeps it at once, also where all that changed
	// is inside X, which it cannot read.
	New bool `json:"new,omitempty"`
	// What X says in the clear, for quietPrint alone: never sent.
	sealedSays string
}

// quietPrint is what of a push decides whether it is worth a request: a
// directory entry less what moves by itself (the stamp, the update timer,
// the terminals' leases, the other namespaces' probes, the archive's rows,
// the envelope's nonce). ok is false for what is always sent: a reading, a
// rejoin, and an entry carrying rows of the machine's own record, which
// ride until the relay acknowledges them.
func quietPrint(v any) (print string, ok bool) {
	b, is := v.(Beacon)
	if !is || !b.Beacon || b.Rejoin || len(b.Outages) > 0 || len(b.Reach) > 0 {
		return "", false
	}
	b.CapturedAt, b.X, b.Hist, b.Ptys, b.Spaces = 0, nil, nil, nil, nil
	b.UpdateNext, b.UpdateLast, b.New = 0, nil, false
	sum := sha256.Sum256(append(dump(b), b.sealedSays...))
	return hex.EncodeToString(sum[:12]), true
}

// quietEarly: how much before the relay's Every a round may already send.
// Rounds come every thirty seconds, so the send lands between Every less
// this and about Every plus fifteen: over the 270 s the relay keeps a stamp
// by, and two of them under its 660 s offline line.
const quietEarly = 15 * time.Second

// beaconHistRows: how many closed five-minute buckets ride each beacon.
// Four, the most the relay files from one: a machine told to push every
// five minutes (hint.go Every) loses no bucket to one push that failed.
const beaconHistRows = 4

// beaconMode: whether a machine with its tunnel up sends the relay a beacon
// instead of the reading. On by default; MON_BEACON=off keeps the full push
// for a fleet that wants the relay's history too.
func beaconMode() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("MON_BEACON"))) {
	case "0", "off", "false", "no":
		return false
	}
	return true
}

// relayBodyBudget is what one push may weigh. The relay refuses a body over
// 256 KB whole (monitor-worker MAX_BODY), and a refused push is a machine the
// dashboard hears nothing from. Nothing counts an operator's tiles any more
// (the user, 2026-11-30: no limit on tiles or files), so their size is what is left
// to hold: the reading always goes, and the last tiles are left out when they
// do not fit beside it. directBodyBudget is the same for the tunnel's
// snapshot frame (transport.Limits, 512 KB with its envelope).
const (
	relayBodyBudget  = 240 << 10
	directBodyBudget = 480 << 10
)

// fitTiles is snap with as many of the operator's tiles, from the first, as
// keep its JSON within budget bytes, and how many were left out — none, on
// any machine whose tiles do not run to hundreds of kilobytes.
func fitTiles(snap Snapshot, budget int) (Snapshot, int) {
	all := snap.Custom
	if len(dump(snap)) <= budget {
		return snap, 0
	}
	lo, hi := 0, len(all)-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		snap.Custom = all[:mid]
		if len(dump(snap)) <= budget {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	snap.Custom = all[:lo]
	// Not even the files' own lines fit — nothing counts the files either:
	// as many of those, from the first, as do, so that the reading goes.
	if src := snap.CustomSources; lo == 0 && len(src) > 0 && len(dump(snap)) > budget {
		a, b := 0, len(src)-1
		for a < b {
			mid := (a + b + 1) / 2
			snap.CustomSources = src[:mid]
			if len(dump(snap)) <= budget {
				a = mid
			} else {
				b = mid - 1
			}
		}
		snap.CustomSources = src[:a]
	}
	return snap, len(all) - lo
}

// tilesLeftOut says in the log that a road carried fewer tiles than the
// machine has: once, and again only when the number moves. said is that
// road's last count.
func tilesLeftOut(said *int, road string, left, total, budget int) {
	if left == *said {
		return
	}
	*said = left
	if left > 0 {
		warnf("%s: the last %d of %d tiles are left out, which do not fit the %d KB one reading may take", road, left, total, budget>>10)
	}
}

// The push's last count, read and written only by the push loop. The
// tunnel's is its handler's own (direct.go snap.left), under that lock.
var relayTrimSaid int

// relayBody is the bytes of one push, within relayBodyBudget.
func relayBody(v any) []byte {
	body := dump(v)
	snap, ok := v.(Snapshot)
	if !ok || len(body) <= relayBodyBudget {
		tilesLeftOut(&relayTrimSaid, "push", 0, 0, relayBodyBudget)
		return body
	}
	fit, left := fitTiles(snap, relayBodyBudget)
	tilesLeftOut(&relayTrimSaid, "push", left, len(snap.Custom), relayBodyBudget)
	return dump(fit)
}

// pushBody is one relay push: the whole reading while the machine has no
// tunnel, the beacon once it does. The reading is collected either way — the
// collection is what records history and feeds the sampler.
func pushBody() any { return pushBodyWith(false) }

// pushBodyWith is pushBody, saying where rejoin is set that the helper was
// installed again on a computer the owner had removed (rejoin.go).
func pushBodyWith(rejoin bool) any {
	snap := collectAll()
	snap.Rejoin = rejoin
	// What this push carries of the outage record, for the answer that
	// acknowledges it (outages.go outageAcked), and of the reach record.
	outageSent(snap.Outages)
	reachSent(snap.Reach)
	// One answer to "are readings kept" for the whole push: the one the
	// snapshot was collected under, which is the one it says in `st`.
	store := relayStore()
	if snap.Store == "on" || snap.Store == "off" {
		store = snap.Store == "on"
	}
	return pushShape(snap, rejoin, directAddress(), store, newSealer(), relayAlerts())
}

// pushShape is what one push is, by the three things that decide it: whether
// the tunnel is up (addr), whether the owner keeps readings on the relay
// (store), and whether there is anybody to seal for (box, seal.go).
//
//   - tunnel up, or readings not kept: a directory entry. Sealed, its name
//     and addresses are in X; unsealed it carries them as it always did when
//     readings are kept, and leaves them out when they are not.
//   - no tunnel and readings kept: the reading. Sealed, it is in X and the
//     entry around it says Sealed; unsealed it is the reading as it always
//     was.
//
// alerts is the relay saying somebody has notifications on: a sealed push
// then carries the facts an alert is made of, and no other does.
func pushShape(snap Snapshot, rejoin bool, addr string, store bool, box *sealer, alerts bool) any {
	tunnel := addr != "" && beaconMode()
	if tunnel || !store || box != nil {
		b := Beacon{Beacon: tunnel || !store, Sealed: !tunnel && store, Rejoin: rejoin, CapturedAt: snap.CapturedAt, AgentID: snap.AgentID,
			HelperVersion: helperVersion, DirectAddr: addr, Store: "off",
			Rename: snap.Rename, Econ: snap.Econ,
			Console: snap.Console, Update: snap.Update, AutoUpdate: snap.AutoUpdate, Diagnostics: snap.Diagnostics, Signed: snap.Signed, Act: snap.Act, MyIP: snap.MyIP,
			Passkeys: snap.Passkeys, TrustedKeys: snap.TrustedKeys,
			Spaces: snap.Spaces, Wiped: snap.Wiped, Outages: snap.Outages, OutagesSince: snap.OutagesSince, Reach: snap.Reach}
		if !tunnel {
			b.DirectAddr = ""
		}
		if store {
			b.Store = "on"
		}
		switch {
		case box != nil && b.Sealed:
			// The whole reading, less the phone's names and places as on
			// the plain road, and within what a sealed body may weigh.
			if snap.System != nil && snap.System.Phone != nil {
				sys := *snap.System
				sys.Phone = sys.Phone.forRelay()
				snap.System = &sys
			}
			facts := snap
			snap.TilesBad, snap.Outages, snap.Reach = nil, nil, nil
			fit, left := fitTiles(snap, sealedBodyBudget)
			tilesLeftOut(&relayTrimSaid, "push", left, len(snap.Custom), sealedBodyBudget)
			b.X = box.box(fit)
			if alerts {
				b.Alert = alertFacts(facts, true)
				// The facts ride beside the envelope: not if the two
				// together are more than one push may weigh.
				if len(dump(b)) > pushBodyBudget {
					b.Alert = nil
				}
			}
		case box != nil:
			entry := sealedEntry{AgentLabel: snap.AgentLabel, Ptys: snap.Ptys,
				PublicIPv4: snap.PublicIPv4, PublicCC: snap.PublicCC,
				UpdateNext: snap.UpdateNext, UpdateLast: snap.UpdateLast}
			// The relay drops an entry's envelope past its limit, and the
			// card would lose its name with it: the list of terminals is
			// what can be long, and it goes first.
			if len(dump(entry)) > sealedEntryBudget {
				entry.Ptys = nil
			}
			if len(dump(entry)) > sealedEntryBudget {
				entry.UpdateNext, entry.UpdateLast = 0, nil
			}
			b.X = box.box(entry)
			b.sealedSays = entry.AgentLabel + "\x00" + entry.PublicIPv4 + "\x00" + entry.PublicCC
			if alerts {
				b.Alert = alertFacts(snap, false)
			}
		case store:
			// Nobody to seal for yet, and readings are kept: the entry as
			// it always was.
			b.AgentLabel, b.Ptys = snap.AgentLabel, snap.Ptys
			b.Hist = historyCoarseClosed(beaconHistRows)
			b.PublicIPv4, b.PublicCC = snap.PublicIPv4, snap.PublicCC
			b.UpdateNext, b.UpdateLast, b.TilesBad = snap.UpdateNext, snap.UpdateLast, snap.TilesBad
		}
		if b.X == nil && box != nil {
			// Sealing failed where it was due: say less, never more.
			b.Beacon, b.Sealed, b.Alert = true, false, nil
		}
		return b
	}
	// No tunnel: the whole reading goes by the relay, less what of the
	// phone names or places it (phone.go forRelay).
	if snap.System != nil && snap.System.Phone != nil {
		sys := *snap.System
		sys.Phone = sys.Phone.forRelay()
		snap.System = &sys
	}
	return snap
}
