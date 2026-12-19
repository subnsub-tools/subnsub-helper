package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// releaseFixture: a peer that is this machine's own door, counted as one that
// measures, and a release host that is a test's server.
func releaseFixture(t *testing.T) (*meshFixture, *httptest.Server) {
	t.Helper()
	f := newMeshFixture(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "from "+r.Host+r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	wasPeer, wasOut, wasRead := meshReleasePeer, meshReleaseOut, powerRead
	meshReleasePeer = func(p meshPeer) bool { return p.Agent == "macOther01" }
	meshReleaseOut = func(ctx context.Context, host string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	t.Cleanup(func() { meshReleasePeer, meshReleaseOut, powerRead = wasPeer, wasOut, wasRead })
	if err := setMeshMeasure("on"); err != nil {
		t.Fatal(err)
	}
	for _, agent := range []string{"macOther01", "macQuiet001"} {
		entry := meshPeerArgs{Name: "Other", Addr: testPutAddr(t), Key: f.dialKey(t, agent), ID: f.selfID(t)}
		if agent == "macQuiet001" {
			break
		}
		if r := f.peer(t, agent, entry); r.Code != 0 {
			t.Fatal(r)
		}
	}
	return f, srv
}

func TestReleaseRoadThroughAPeer(t *testing.T) {
	_, srv := releaseFixture(t)
	// The road's client, trusting the test server's certificate as the real
	// one trusts the release host's: the session is with that host.
	c := roadClient(releaseRoadPrefix+"macOther01", 10*time.Second)
	tr := c.Transport.(*http.Transport)
	tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tr.TLSClientConfig.ServerName = "example.com"
	resp, err := c.Get("https://tools.subnsub.com/monitor/VERSION")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "from tools.subnsub.com/monitor/VERSION" {
		t.Fatalf("got %q", b)
	}
	tr.CloseIdleConnections()

	// Any other host, or port, is not dialed for anybody.
	for _, host := range []string{"example.com:443", "tools.subnsub.com:80", "127.0.0.1:22", "github.com:22"} {
		if _, err := meshReleaseDial(context.Background(), "macOther01", host); err == nil {
			t.Errorf("%s was dialed", host)
		}
		o, code := meshOpenAsk("macOther01", nil, meshSvcAsk{Svc: meshSvcRelease, Host: host})
		if o != nil || code != "not-allowed" {
			t.Errorf("asked of the far end, %s: %v %q", host, o != nil, code)
		}
	}
	// A computer that is not one that measures is not asked.
	if _, err := meshReleaseDial(context.Background(), "macNobody1", "github.com:443"); err == nil {
		t.Error("dialed through a computer that is not held")
	}
	// With this machine's switch off it neither asks nor answers.
	if err := setMeshMeasure("off"); err != nil {
		t.Fatal(err)
	}
	if _, err := meshReleaseDial(context.Background(), "macOther01", "github.com:443"); err == nil {
		t.Error("asked with the switch off")
	}
	if o, code := meshOpenAsk("macOther01", nil, meshSvcAsk{Svc: meshSvcRelease, Host: "github.com:443"}); o != nil || code != "not-allowed" {
		t.Errorf("answered with the switch off: %v %q", o != nil, code)
	}
	// And the far end, switched on, still answers nobody its card does not name.
	if err := setMeshMeasure("on"); err != nil {
		t.Fatal(err)
	}
	meshReleasePeer = func(meshPeer) bool { return false }
	if o, code := meshOpenAsk("macOther01", nil, meshSvcAsk{Svc: meshSvcRelease, Host: "github.com:443"}); o != nil || code != "not-allowed" {
		t.Errorf("answered a computer that does not measure: %v %q", o != nil, code)
	}
	noStreamsSoon(t)
	// "release" is not a service a command line or a page can ask for.
	if o, code := meshOpen("macOther01", nil, meshSvcRelease); o != nil || code != "bad-service" {
		t.Errorf("meshOpen release: %q", code)
	}
	if meshSvcOK(meshSvcRelease) {
		t.Error("an entry may name release")
	}
}

func TestUpdateRoadsRankPeersWhenOwnRoadIsSlow(t *testing.T) {
	releaseFixture(t)
	reset := func() {
		meshQuality.Lock()
		meshQuality.loaded, meshQuality.m, meshQuality.dirty = false, nil, false
		meshQuality.Unlock()
		roads.Lock()
		roads.list = nil
		roads.Unlock()
	}
	reset()
	wasSample := roadSample
	t.Cleanup(func() { roadSample = wasSample; reset() })
	var said []string
	say := func(f string, a ...any) { said = append(said, f) }
	kb := func(v float64) *float64 { return &v }
	asked := 0
	roadSample = func(_ context.Context, base, name string) *Road {
		asked++
		if base != updateBase {
			t.Errorf("sampled %s", base)
		}
		return &Road{Name: name, OK: true, KBps: kb(2000)}
	}
	setOwn := func(v float64) {
		roads.Lock()
		roads.list = []Road{{Name: "", OK: v > 0, KBps: kb(v)}}
		if v <= 0 {
			roads.list[0].KBps = nil
		}
		roads.Unlock()
	}
	peer := releaseRoadPrefix + "macOther01"

	// No line measured yet: nobody to go through.
	setOwn(20)
	if got := updateRoads(context.Background(), say); strings.Join(got, ",") != "" || asked != 0 {
		t.Fatalf("with no score: %q, %d sampled", got, asked)
	}
	now := time.Now().Unix()
	meshQualityAdd("macOther01", meshRound{At: now, Sent: 5, Got: 5, Ms: 30, Jitter: 1, Road: "direct"})
	// Own road slow: the peer is sampled and, faster, goes first.
	if got := updateRoads(context.Background(), say); strings.Join(got, ",") != peer+"," || asked != 1 {
		t.Fatalf("own road slow: %q, %d sampled", got, asked)
	}
	// Own road out: the same.
	setOwn(0)
	if got := updateRoads(context.Background(), say); len(got) != 2 || got[0] != peer || got[1] != "" {
		t.Fatalf("own road out: %q", got)
	}
	// A peer slower than the own road stays behind it.
	setOwn(100)
	roadSample = func(_ context.Context, base, name string) *Road { return &Road{Name: name, OK: true, KBps: kb(40)} }
	if got := updateRoads(context.Background(), say); len(got) != 2 || got[0] != "" || got[1] != peer {
		t.Fatalf("peer slower: %q", got)
	}
	// A peer that did not answer the sample is the last thing tried.
	roadSample = func(_ context.Context, base, name string) *Road { return &Road{Name: name, Error: "timeout"} }
	if got := updateRoads(context.Background(), say); len(got) != 2 || got[0] != "" || got[1] != peer {
		t.Fatalf("peer silent: %q", got)
	}
	// Own road good: nothing is sampled, the peer is only what comes after.
	asked = 0
	roadSample = func(_ context.Context, base, name string) *Road { asked++; return nil }
	setOwn(5000)
	if got := updateRoads(context.Background(), say); len(got) != 2 || got[0] != "" || got[1] != peer || asked != 0 {
		t.Fatalf("own road good: %q, %d sampled", got, asked)
	}
	// One update chooses its roads once, whichever source it then asks.
	setOwn(20)
	asked = 0
	roadSample = func(_ context.Context, base, name string) *Road {
		asked++
		return &Road{Name: name, OK: true, KBps: kb(2000)}
	}
	one := context.WithValue(context.Background(), updateRoadsKey{}, &updateRoadsMemo{})
	if a, b := updateRoads(one, say), updateRoads(one, say); asked != 1 || len(a) != 2 || a[0] != peer || strings.Join(a, ",") != strings.Join(b, ",") {
		t.Fatalf("chosen twice: %q %q, %d sampled", a, b, asked)
	}
	// With the roads switched off, or a release base of this machine's own,
	// nothing is sampled and nobody is gone through.
	asked = 0
	t.Setenv(roadsEnvVar, "off")
	if got := updateRoads(context.Background(), say); len(got) != 1 || asked != 0 {
		t.Fatalf("roads off: %q, %d sampled", got, asked)
	}
	t.Setenv(roadsEnvVar, "")
	if got := updateRoads(context.Background(), say); len(got) != 2 || asked != 1 {
		t.Fatalf("roads back on: %q, %d sampled", got, asked)
	}
	asked = 0
	t.Setenv(updateBaseEnv, "http://127.0.0.1:1/x")
	if got := updateRoads(context.Background(), say); len(got) != 1 || asked != 0 {
		t.Fatalf("own base: %q, %d sampled", got, asked)
	}
	t.Setenv(updateBaseEnv, "")
	// A line that scores badly is not one to download through.
	setOwn(5000)
	for i := 0; i < 6; i++ {
		meshQualityAdd("macOther01", meshRound{At: now + int64(60*(i+1)), Sent: 5})
	}
	if got := updateRoads(context.Background(), say); len(got) != 1 || got[0] != "" {
		t.Fatalf("dead line: %q", got)
	}
}
