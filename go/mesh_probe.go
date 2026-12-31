package main

// mesh probe — the measuring behind mesh_quality.go: once a minute, a few
// pings over the tunnel to each of the owner's other computers that measure
// too, and the round kept.
//
// WHO MEASURES. A computer whose switch says so:
//
//	subnsub-helper measure          how it stands
//	subnsub-helper measure on|off   always, or never
//	subnsub-helper measure auto     the default: while on mains power, and
//	                                not on a phone
//
// On a battery the pings would keep a radio and a tunnel awake for a number;
// a phone is on a battery, or on a connection that is counted, most of the
// time. A machine that is paid for by the hour it is awake is its owner's to
// switch off: nothing here can tell one from another.
//
// WHOM. The switch is said on this computer's card (net.go, measure), the
// way carrying is, and the computers that say it hold one another as those
// that carry do: an entry with no service in it, which lets the other come to
// the door and be pinged, and gives it nothing else. Only a peer whose card
// says it measures is pinged: one that does not has not asked to be kept
// awake. Computers whose entries a page sent (no signed network) are not
// measured: nothing says which of them would be.
//
// WHAT IT COSTS. A ping is a disco message of some tens of bytes over the
// tunnel, magicsock's own; a round is five. The tunnel client to each peer
// that mesh_stream.go would let go after ten idle minutes stays up, which is
// what a road that is ready costs. mesh-links, which measures when a page
// asks, is as it was.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	meshMeasureFile = "mesh-measure"
	// Pings in a round, and peers measured at once.
	meshProbePings  = 5
	meshProbeAtOnce = 4
	// Rounds between two writes of the record.
	meshProbeSaveEvery = 10
	// How long mains power, or a battery, must have held before the automatic
	// switch follows it: a plug pulled for a moment changes no card.
	meshPowerHold = 10 * time.Minute
	// What an answer to a page may weigh: under a result frame's 256 KiB.
	meshQualityRoom = 200 << 10
)

// Between rounds, between pings, and how long one ping is waited for. A test
// shortens them.
var (
	meshProbeEvery = time.Minute
	meshProbeGap   = time.Second
	meshProbeWait  = 2 * time.Second
)

// meshMeasureMode is what the switch file says: "on", "off", or "auto" where
// there is none or it says anything else.
func meshMeasureMode() string {
	path := meshPath(meshMeasureFile)
	if path == "" {
		return "auto"
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 16 {
		return "auto"
	}
	b, _ := os.ReadFile(path)
	switch strings.TrimSpace(string(b)) {
	case "on":
		return "on"
	case "off":
		return "off"
	}
	return "auto"
}

func setMeshMeasure(mode string) error {
	path := meshPath(meshMeasureFile)
	if path == "" {
		return errors.New("no config directory")
	}
	if mode == "auto" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(mode+"\n"), 0o600)
}

// powerRead says whether this machine is on mains power, and whether that
// could be told. A test puts its own in its place.
var powerRead = powerOnMains

var meshPower struct {
	sync.Mutex
	read   time.Time // when the source was last asked
	seen   bool      // what it said
	since  time.Time // since when it has said that
	held   bool      // what the switch goes by
	primed bool
}

// meshPlugged is mains power as the automatic switch goes by it: what the
// machine says, once it has said it for meshPowerHold. Where it cannot be
// told (a server, a desktop with no battery to ask) it is mains.
func meshPlugged(now time.Time) bool {
	meshPower.Lock()
	defer meshPower.Unlock()
	if meshPower.primed && now.Sub(meshPower.read) < time.Minute {
		return meshPower.held
	}
	on, known := powerRead()
	if !known {
		on = true
	}
	meshPower.read = now
	if !meshPower.primed {
		meshPower.primed, meshPower.seen, meshPower.held, meshPower.since = true, on, on, now
		return on
	}
	if on != meshPower.seen {
		meshPower.seen, meshPower.since = on, now
	}
	if meshPower.seen != meshPower.held && now.Sub(meshPower.since) >= meshPowerHold {
		meshPower.held = meshPower.seen
	}
	return meshPower.held
}

// meshMeasuring: this computer measures the roads to its peers, and says so
// on its card.
func meshMeasuring() bool {
	if !meshOn() {
		return false
	}
	switch meshMeasureMode() {
	case "on":
		return true
	case "off":
		return false
	}
	return !onAndroid() && meshPlugged(time.Now())
}

// meshProbeRound pings one peer a few times and says what came back.
func meshProbeRound(p meshPeer) meshRound {
	pc, _, err := meshClientFor(p)
	if err != nil {
		return meshRound{Sent: meshProbePings, At: time.Now().Unix()}
	}
	defer pc.release()
	return meshProbePings5(pc.cl)
}

// meshProbePings5 is the round itself, over one tunnel.
func meshProbePings5(cl putTunnel) meshRound {
	out := meshRound{Sent: meshProbePings}
	type pong struct {
		ms   float64
		road string
		derp string
	}
	var got []pong
	for i := 0; i < meshProbePings; i++ {
		if i > 0 {
			time.Sleep(meshProbeGap)
		}
		ctx, cancel := context.WithTimeout(context.Background(), meshProbeWait)
		r, err := cl.DiscoPing(ctx)
		cancel()
		if err != nil || r == nil || r.Err != "" {
			continue
		}
		g := pong{ms: r.LatencySeconds * 1000, road: "derp", derp: r.DERPRegionCode}
		if r.Endpoint != "" {
			g.road, g.derp = "direct", ""
		}
		got = append(got, g)
	}
	out.At, out.Got = time.Now().Unix(), len(got)
	if len(got) == 0 {
		return out
	}
	// The road is the one it ended on; a direct path found in the middle of
	// a round is the road from then on, and the relayed pings before it say
	// nothing of how long it takes.
	last := got[len(got)-1]
	out.Road, out.DERP = last.road, last.derp
	var ms []float64
	for _, g := range got {
		if g.road == last.road {
			ms = append(ms, g.ms)
		}
	}
	gaps := 0.0
	for i := 1; i < len(ms); i++ {
		d := ms[i] - ms[i-1]
		if d < 0 {
			d = -d
		}
		gaps += d
	}
	if len(ms) > 1 {
		out.Jitter = float64(int(10*gaps/float64(len(ms)-1)+0.5)) / 10
	}
	sort.Float64s(ms)
	mid := ms[len(ms)/2]
	if len(ms)%2 == 0 {
		mid = (ms[len(ms)/2-1] + mid) / 2
	}
	// A ping that came back is never said to have taken nothing (mesh_links.go).
	if out.Ms = float64(int(10*mid+0.5)) / 10; out.Ms < 0.1 {
		out.Ms = 0.1
	}
	return out
}

// meshProbeTargets are the peers measured now: in the signed network, with
// an address, their entry in force, and measuring themselves.
func meshProbeTargets() []meshPeer {
	var out []meshPeer
	live := meshLive()
	for _, p := range meshPeers() {
		if meshReleasePeer(p) && p.Addr != "" && live(p) {
			out = append(out, p)
		}
	}
	return out
}

// meshProbeOnce is one round to every target, a few at a time.
func meshProbeOnce() int {
	targets := meshProbeTargets()
	sem := make(chan struct{}, meshProbeAtOnce)
	var wg sync.WaitGroup
	for _, p := range targets {
		wg.Add(1)
		go func(p meshPeer) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			// Looked at again when its turn comes: taken away or moved
			// while this waited, it is not measured.
			if cur, ok := meshPeerByAgent(p.Agent); !ok || cur.Addr != p.Addr || cur.Key != p.Key || cur.ID != p.ID || !meshReleasePeer(cur) || !cur.live() {
				return
			}
			meshQualityAdd(p.Agent, meshProbeRound(p))
		}(p)
	}
	wg.Wait()
	return len(targets)
}

// meshProbeLoop measures for as long as the helper runs and the switch says
// to. Each machine starts its minute at its own moment.
func meshProbeLoop() {
	if !meshSupported {
		return
	}
	time.Sleep(time.Duration(rand.Int63n(int64(meshProbeEvery))))
	rounds := 0
	for {
		began := time.Now()
		measured := meshMeasuring() && meshProbeOnce() > 0
		// The road new streams take follows the scores (mesh_route.go), every
		// path looked at; with nothing measured there is no road to keep.
		var scored []meshQualityLink
		if measured {
			scored = meshQualityNow(false, false).Links
			meshPathsFill(scored, time.Now(), 0)
		}
		meshRouteUpdate(scored)
		// And, for out's streams, how the tailnet gets to the peers that
		// have a chosen road (put_route.go).
		putRouteRound(scored)
		if measured {
			if rounds++; rounds%meshProbeSaveEvery == 0 {
				meshQualitySave(time.Now())
			}
			// And what the peers make of their own roads (mesh_paths.go):
			// at the second round, then every few.
			if rounds%meshFarEvery == 2 {
				meshFarStart()
			}
		}
		if wait := meshProbeEvery - time.Since(began); wait > 0 {
			time.Sleep(wait)
		}
	}
}

// meshQualityAnswer is what mesh-quality and the socket's "quality" answer.
type meshQualityAnswer struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// The switch: "on", "off" or "auto", and whether it measures now.
	Mode      string            `json:"mode"`
	Measuring bool              `json:"measuring"`
	Links     []meshQualityLink `json:"links"`
	// Peers that are held and do not measure, so are not measured.
	Silent []string `json:"silent,omitempty"`
	// With "net" asked for: each peer's own scores as it last said them,
	// the whole of what this computer knows of the network's roads.
	Far map[string]map[string]meshFarBrief `json:"far,omitempty"`
	// Far does not hold every peer: the answer had no room for more.
	FarCut bool `json:"far_cut,omitempty"`
}

// paths: with the roads through other computers worked out as well.
func meshQualityNow(history, paths bool) meshQualityAnswer {
	out := meshQualityAnswer{OK: true, Mode: meshMeasureMode(), Measuring: meshMeasuring()}
	names := map[string]string{}
	live := meshLive()
	for _, p := range meshPeers() {
		if !live(p) || p.Addr == "" {
			continue
		}
		if !meshReleasePeer(p) {
			out.Silent = append(out.Silent, p.Agent)
			continue
		}
		names[p.Agent] = p.Name
	}
	sort.Strings(out.Silent)
	out.Links = meshQualityView(names, history, time.Now())
	if paths {
		meshPathsFill(out.Links, time.Now(), meshPathsMost)
		for i := range out.Links {
			if p, ok := meshPeerByAgent(out.Links[i].Agent); ok && len(p.Via) == 0 {
				out.Links[i].Using = meshRouteAuto(p.Agent)
			}
		}
	}
	return out
}

// meshHistoryOnly leaves the history of one peer and takes the others'; the
// scores stay.
func meshHistoryOnly(links []meshQualityLink, peer string) {
	for i := range links {
		if links[i].Agent != peer {
			links[i].Rounds, links[i].Hours, links[i].Curve = nil, nil, nil
		}
	}
}

// runMeshQuality answers a page with the score of the road to each peer:
// {"mode","measuring","links":[{agent,name,score{…},rounds,hours}],"silent"}.
// Cmd is "" or {"history":true} for the rounds, the hours and each hour's
// score as well ({"history":true,"peer":"<agent>"} for one peer's), {"net":true}
// for what each peer said of its own roads. It reads
// and changes nothing.
func runMeshQuality(c consoleCmd) consoleResult {
	res := consoleResult{ID: c.ID, Kind: c.Kind, Code: -1}
	if !meshCommandGate(&res) {
		return res
	}
	var ask struct {
		History bool `json:"history"`
		Net     bool `json:"net"`
		// With history: only this peer's, since the history of every peer
		// can be more than a frame holds.
		Peer string `json:"peer"`
	}
	if c.Cmd != "" && json.Unmarshal([]byte(c.Cmd), &ask) != nil {
		res.Error = "bad-args"
		return res
	}
	ans := meshQualityNow(ask.History, true)
	if ask.History && ask.Peer != "" {
		meshHistoryOnly(ans.Links, ask.Peer)
	}
	b, _ := json.Marshal(ans)
	if ask.Net {
		// What is left of the frame after this computer's own roads.
		ans.Far, ans.FarCut = meshFarForPage(time.Now(), meshQualityRoom-len(b))
		b, _ = json.Marshal(ans)
	}
	if len(b) > meshQualityRoom && ask.History {
		// The history of many peers does not fit either: said, not cut short.
		res.Error = "too-large"
		return res
	}
	res.Code, res.Out = 0, string(b)
	return res
}

// meshCLIQuality asks the running helper, which holds the entries and takes
// the rounds; with none running there is the record on disk and no peer to
// name in it.
func meshCLIQuality() (meshQualityAnswer, bool) {
	c, err := meshDialSock()
	if err != nil {
		return meshQualityAnswer{}, false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(putAskWait))
	io.WriteString(c, `{"op":"quality"}`+"\n")
	var v meshQualityAnswer
	if json.NewDecoder(c).Decode(&v) != nil || !v.OK {
		return meshQualityAnswer{}, false
	}
	return v, true
}

func meshMeasureSays(mode string, measuring bool) string {
	switch {
	case mode == "on":
		return "on: this machine measures the roads to your other computers that measure too"
	case mode == "off":
		return "off: this machine measures no road, and is not measured"
	case measuring:
		return "auto, measuring now: on mains power"
	case onAndroid():
		return "auto, not measuring: a phone measures only when switched on ('subnsub measure on')"
	}
	return "auto, not measuring now: on a battery, or nothing is pinned here yet"
}

// runMeasureCLI is 'measure [on|off|auto]'.
func runMeasureCLI(args []string) int {
	if !meshSupported {
		warnf("not on this system")
		return 1
	}
	switch {
	case len(args) == 0:
		fmt.Println(meshMeasureSays(meshMeasureMode(), meshMeasuring()))
		return 0
	case len(args) == 1 && (args[0] == "on" || args[0] == "off" || args[0] == "auto"):
		if err := setMeshMeasure(args[0]); err != nil {
			warnf("could not write the switch: %v", err)
			return 1
		}
		fmt.Println(meshMeasureSays(args[0], meshMeasuring()))
		fmt.Println("your other computers learn of it within a few minutes")
		return 0
	}
	warnf("say: subnsub measure [on|off|auto]")
	return 2
}

// runLinksCLI is 'links': the score of the road to each other computer.
func runLinksCLI(args []string) int {
	if len(args) > 0 {
		warnf("say: subnsub links")
		return 2
	}
	if !meshSupported {
		fmt.Println("not on this system")
		return 0
	}
	v, ok := meshCLIQuality()
	if !ok {
		fmt.Println("subnsub is not running here, so nothing is being measured")
		return 1
	}
	fmt.Println("measuring: " + meshMeasureSays(v.Mode, v.Measuring))
	if len(v.Links) == 0 {
		fmt.Println("no road has been measured yet")
	} else {
		fmt.Printf("\n  %-18s %5s  %8s %6s %7s  %-10s %s\n", "to", "score", "ms", "loss", "jitter", "road", "now / hour / week")
	}
	part := func(v float64) string {
		if v < 0 {
			return "-"
		}
		return fmt.Sprintf("%.0f", v)
	}
	for _, l := range v.Links {
		s := l.Score
		road := s.Road
		if road == "derp" && s.DERP != "" {
			road += ":" + s.DERP
		}
		if road == "" {
			road = "no answer"
		}
		name := l.Name
		if name == "" {
			name = l.Agent
		}
		mark := ""
		if s.Provisional {
			mark = "  (provisional)"
		}
		fmt.Printf("  %-18s %5.0f  %8.1f %5.1f%% %7.1f  %-10s %s / %s / %s%s\n", name, s.Score, s.Ms, s.LossPct, s.JitterMs, road, part(s.Now), part(s.Hour), part(s.Week), mark)
	}
	named := func(via []string) string {
		out := make([]string, len(via))
		for i, agent := range via {
			out[i] = agent
			for _, o := range v.Links {
				if o.Agent == agent && o.Name != "" {
					out[i] = o.Name
				}
			}
		}
		return strings.Join(out, " then ")
	}
	for _, l := range v.Links {
		if len(l.Using) > 0 {
			name := l.Name
			if name == "" {
				name = l.Agent
			}
			fmt.Printf("\nnew connections to %s go through %s now\n", name, named(l.Using))
		}
		for _, p := range l.Paths {
			if !p.Better || slices.Equal(p.Via, l.Using) {
				continue
			}
			name := l.Name
			if name == "" {
				name = l.Agent
			}
			// The computers in between by name: each is one of the lines above.
			via := make([]string, len(p.Via))
			for i, agent := range p.Via {
				via[i] = agent
				for _, o := range v.Links {
					if o.Agent == agent && o.Name != "" {
						via[i] = o.Name
					}
				}
			}
			fmt.Printf("\n%s would score %.0f through %s (%.1f ms, %.1f%% lost) against %.0f straight there\n",
				name, p.Score, strings.Join(via, " then "), p.Ms, p.LossPct, l.Score.Score)
			break
		}
	}
	if n := len(v.Silent); n > 0 {
		fmt.Printf("\nnot measured, because they do not measure: %d of your computers\n", n)
	}
	return 0
}
