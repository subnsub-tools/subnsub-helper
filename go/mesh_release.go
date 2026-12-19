package main

// mesh release — this helper's own update, fetched through another of the
// owner's computers when this one's own way to the release hosts is out or
// slow (user 2026-12-20: the first use of the measured roads; a machine that
// reaches only our site, or reaches it slowly, takes the fastest road its
// other computers give it).
//
// WHAT THE OTHER COMPUTER DOES. It opens a TCP connection to a release host
// and passes bytes. The TLS session is between the updating machine and the
// release host: the computer in between sees what any network on the way
// sees, can change nothing that the certificate check and the checksum would
// not catch, and decides nothing. update.go's sentence stands as it was: the
// release host decides what.
//
// WHICH HOSTS. The ones update.go downloads from, by name, port 443, and no
// other: constants here, never a value from a peer or the environment. It is
// not a proxy.
//
// WHO MAY ASK, AND OF WHOM. Computers of the owner's signed network that
// measure (mesh_probe.go) do this for one another, while both do: the same
// switch, the same card. A machine on a battery, a phone, and one switched
// off neither asks nor is asked. No rule is needed and none is widened: the
// entry names no service, and this is not one a rule can name.
//
// WHICH ROAD. Before a download: this machine's own roads as roads.go
// measured them. Where the best of them moves less than updatePeerSlow, or
// none answered, the three peers with the best line score are each asked for
// the same quarter megabyte sample roads.go takes, and every road, own and
// peers', is tried in the order of what it measured. Where its own road is
// good the peers are only what is tried after it. A peer the owner's rules
// reach through another computer is reached that way here too; a road of
// several computers that no rule drew is not made up yet.

import (
	"context"
	"errors"
	"net"
	"sort"
	"sync"
	"time"
)

const (
	meshSvcRelease    = "release"
	releaseRoadPrefix = "peer:"
	// Peers sampled for a download, and the own-road speed (kB/s) under
	// which they are.
	updatePeerMost = 3
	updatePeerSlow = 300.0
	// A peer scoring under this is not asked.
	updatePeerScore = 30.0
)

// The release hosts, as update.go names them (updateGitHubHostOK, updateBase).
var meshReleaseHosts = map[string]bool{
	"github.com:443": true,
	"release-assets.githubusercontent.com:443": true,
	"objects.githubusercontent.com:443":        true,
	"tools.subnsub.com:443":                    true,
}

// meshReleasePeer: a computer of the signed network whose card says it
// measures. A test puts its own in its place.
var meshReleasePeer = func(p meshPeer) bool { return p.net && p.meas }

// meshReleaseOut dials a release host from this machine. A test puts its own
// in its place.
var meshReleaseOut = func(ctx context.Context, host string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	return ipv4FirstDialContext(d.DialContext, relayIPv4Timeout)(ctx, "tcp", host)
}

// meshAnswerRelease is this computer between a peer and a release host.
func meshAnswerRelease(tc net.Conn, raw net.Conn, origin, door meshPeer, host string) {
	fail := func(code string) { meshWriteLine(tc, meshSvcAnswer{Error: code}) }
	ok := func() bool {
		o, has := meshPeerByAgent(origin.Agent)
		if !has || !o.live() || o.ID != origin.ID || !meshReleasePeer(o) || !meshMeasuring() {
			return false
		}
		_, has = meshPeerForNode(door.node)
		return has
	}
	if !ok() || !meshReleaseHosts[host] {
		fail("not-allowed")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	out, err := meshReleaseOut(ctx, host)
	cancel()
	if err != nil {
		fail("unreachable")
		return
	}
	defer out.Close()
	untrack := meshTrack(ok, []string{origin.Agent, door.Agent}, tc, out)
	defer untrack()
	if !ok() {
		fail("not-allowed")
		return
	}
	if meshWriteLine(tc, meshSvcAnswer{OK: true}) != nil {
		return
	}
	raw.SetDeadline(time.Time{})
	meshPipe(tc, out)
}

// releaseConn lets the tunnel go when the connection is closed.
type releaseConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *releaseConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// meshReleaseDial is a connection to a release host through the peer.
func meshReleaseDial(ctx context.Context, agent, host string) (net.Conn, error) {
	if !meshReleaseHosts[host] {
		return nil, errors.New("not a release host")
	}
	p, ok := meshPeerByAgent(agent)
	if !ok || !meshReleasePeer(p) || !p.live() || !meshMeasuring() {
		return nil, errors.New("that computer does not fetch for this one")
	}
	if !meshStreamStart() {
		return nil, errors.New("too many streams open here")
	}
	type opened struct {
		o    *meshOpened
		code string
		via  []string // the road it is on
	}
	done := make(chan opened, 1)
	// By the road a stream to that computer takes: a rule's, the scores'
	// choice, or straight; straight when a chosen one does not open.
	via, auto := meshRouteFor(p)
	go func() {
		o, code, used := meshOpenRouted(p, via, auto, meshSvcAsk{Svc: meshSvcRelease, Host: host})
		done <- opened{o, code, used}
	}()
	select {
	case r := <-done:
		if r.o == nil {
			meshStreamEnd()
			return nil, errors.New("through " + agent + ": " + r.code)
		}
		// A stream like any other this machine opens: ended when the
		// entries it stands on change, or this machine stops measuring.
		still := func() bool {
			now, ok := meshPeerByAgent(agent)
			return ok && meshReleasePeer(now) && meshMeasuring() && r.o.still()
		}
		first := agent
		if len(r.via) > 0 {
			first = r.via[0]
		}
		untrack := meshTrack(still, []string{agent, first}, r.o.conn)
		c := &releaseConn{Conn: r.o.conn, release: func() { untrack(); r.o.release(); meshStreamEnd() }}
		if !still() {
			c.Close()
			return nil, errors.New("that computer does not fetch for this one")
		}
		return c, nil
	case <-ctx.Done():
		go func() {
			if r := <-done; r.o != nil {
				r.o.conn.Close()
				r.o.release()
			}
			meshStreamEnd()
		}()
		return nil, ctx.Err()
	}
}

// meshPeerLabel is a peer's name where it has one.
func meshPeerLabel(agent string) string {
	if p, ok := meshPeerByAgent(agent); ok && p.Name != "" {
		return p.Name
	}
	return agent
}

// updatePeerRoads are the peers a download may go through, best line first.
func updatePeerRoads() []string {
	if !meshSupported || !meshMeasuring() {
		return nil
	}
	names := map[string]string{}
	live := meshLive()
	for _, p := range meshPeers() {
		if meshReleasePeer(p) && p.Addr != "" && len(p.id) > 0 && live(p) {
			names[p.Agent] = p.Name
		}
	}
	links := meshQualityView(names, false, time.Now())
	sort.SliceStable(links, func(i, j int) bool { return links[i].Score.Score > links[j].Score.Score })
	var out []string
	for _, l := range links {
		if l.Score.Score >= updatePeerScore && len(out) < updatePeerMost {
			out = append(out, releaseRoadPrefix+l.Agent)
		}
	}
	return out
}

// roadSample measures a road; a test puts its own in its place.
var roadSample = roadMeasureWithin

// updateRoads are the roads a download tries, in order: this machine's own
// as measured, and its peers' — sampled now and ranked among them where its
// own are slow or out, after them where they are not.
func updateRoads(ctx context.Context, say func(string, ...any)) []string {
	memo, _ := ctx.Value(updateRoadsKey{}).(*updateRoadsMemo)
	if memo != nil && memo.roads != nil {
		return append([]string(nil), memo.roads...)
	}
	out := updateRoadsNow(ctx, say)
	if memo != nil {
		memo.roads = append([]string(nil), out...)
	}
	return out
}

// updateRoadsKey holds one update's choice of roads in its context.
type updateRoadsKey struct{}

type updateRoadsMemo struct{ roads []string }

func updateRoadsNow(ctx context.Context, say func(string, ...any)) []string {
	// One reading of this machine's own roads, for the order and the speeds.
	snap := roadsSnapshot()
	own := roadsRankedOf(snap)
	// MON_ROADS=off: nothing is sampled, here or through anybody.
	if updateBaseOverridden() || roadsOff() {
		return own
	}
	peers := updatePeerRoads()
	if len(peers) == 0 {
		return own
	}
	speed := map[string]float64{}
	best := 0.0
	for _, r := range snap {
		if r.OK && r.KBps != nil {
			speed[r.Name] = *r.KBps
			if *r.KBps > best {
				best = *r.KBps
			}
		}
	}
	if best >= updatePeerSlow {
		return append(own, peers...)
	}
	// Each peer fetches the sample at the same time.
	got := make([]*Road, len(peers))
	var wg sync.WaitGroup
	for i, name := range peers {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			got[i] = roadSample(ctx, updateBase, name)
		}(i, name)
	}
	wg.Wait()
	var late []string
	for i, name := range peers {
		if r := got[i]; r != nil && r.OK && r.KBps != nil {
			speed[name] = *r.KBps
			say("through %s: %.0f kB/s", roadLabel(name), *r.KBps)
		} else {
			// Not a road now; still one to try when every other has failed.
			late = append(late, name)
			say("through %s: no answer", roadLabel(name))
		}
	}
	if best > 0 {
		say("this machine's own road: %.0f kB/s", best)
	} else {
		say("this machine's own road has not answered")
	}
	var fast, rest []string
	for _, name := range append(append([]string(nil), own...), peers...) {
		if _, ok := speed[name]; ok {
			fast = append(fast, name)
		} else if !contains(late, name) {
			rest = append(rest, name)
		}
	}
	sort.SliceStable(fast, func(i, j int) bool { return speed[fast[i]] > speed[fast[j]] })
	return append(append(fast, rest...), late...)
}

// updateBaseOverridden: this machine's environment names a release base of
// its own (a test's, a local copy). No peer would fetch from it.
func updateBaseOverridden() bool { return updateBaseURL() != updateBase }
