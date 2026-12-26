package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"subnsubmonitor/transport"
)

// ── what a computer's answer says ──────────────────────────────────────

func TestNamesHear(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	self := &tsNamesNode{ID: "n1", IP: "100.64.0.1", Name: "Alpha"}
	cases := []struct {
		name  string
		v     *tsNamesView
		state string
		check func(e *namesEntry) bool
	}{
		{"nothing", nil, "", nil},
		{"no state", &tsNamesView{V: 1}, "", nil},
		{"on a tailnet: its node, lower case, and those it sees, each once",
			&tsNamesView{V: 1, State: "ok", Net: "Tail1.ts.net.", Self: self, Nodes: []tsNamesNode{{ID: "n2", IP: "100.64.0.2", Name: "M", On: true}, {ID: "n2", IP: "100.64.0.9", Name: "dup"}, {ID: "", IP: "100.64.0.3", Name: "noid"}, {ID: "n1", IP: "100.64.0.1", Name: "alpha"}}},
			"on", func(e *namesEntry) bool {
				return e.net == "tail1.ts.net" && e.self == (namesNode{id: "n1", ip: "100.64.0.1", name: "alpha", on: true}) &&
					reflect.DeepEqual(e.nodes, []namesNode{{id: "n2", ip: "100.64.0.2", name: "m", on: true}})
			}},
		{"may not read the rules: the devices count the same", &tsNamesView{V: 1, State: "denied", Net: "t.ts.net", Self: self}, "on", nil},
		{"says ok and names no node of its own", &tsNamesView{V: 1, State: "ok", Net: "t.ts.net"}, "error", nil},
		{"no Tailscale answered, and none on the machine", &tsNamesView{V: 1, State: "absent", Has: "no"}, "none", nil},
		{"no Tailscale answered, and there is one", &tsNamesView{V: 1, State: "absent", Has: "yes"}, "absent", nil},
		{"no Tailscale answered, and whether there is one is not said", &tsNamesView{V: 1, State: "absent"}, "absent", nil},
		{"none answered, and its hello puts it on a tailnet: on, naming no node",
			&tsNamesView{V: 1, State: "absent", Has: "yes", Road: &tsNamesRoad{Net: "T.ts.net", IP: "100.64.0.7", Name: "Muse"}},
			"on", func(e *namesEntry) bool {
				return e.net == "t.ts.net" && e.self == (namesNode{ip: "100.64.0.7", name: "muse", on: true}) && len(e.nodes) == 0
			}},
		{"on a tailnet that has no name of its own: not judged", &tsNamesView{V: 1, State: "ok", Self: self}, "error", nil},
		{"its hello names no tailnet: as if it said nothing of one", &tsNamesView{V: 1, State: "absent", Road: &tsNamesRoad{IP: "100.64.0.7", Name: "muse"}}, "absent", nil},
		{"more devices than the answer names", &tsNamesView{V: 1, State: "ok", Net: "t.ts.net", Self: self, Cut: true}, "on", func(e *namesEntry) bool { return e.cut }},
		{"stopped", &tsNamesView{V: 1, State: "stopped"}, "stopped", nil},
		{"anything else", &tsNamesView{V: 1, State: "weird"}, "error", nil},
	}
	for _, c := range cases {
		e := namesHear(c.v, now)
		if c.state == "" {
			if e != nil {
				t.Errorf("%s: heard %+v", c.name, e)
			}
			continue
		}
		if e == nil || e.state != c.state || !e.at.Equal(now) || (c.check != nil && !c.check(e)) {
			t.Errorf("%s: %+v", c.name, e)
		}
	}
}

func TestTSNamesOf(t *testing.T) {
	b := &tsViewBody{V: 1, State: "ok", Net: "t.ts.net", Self: &tsViewNode{ID: "n1", Name: "alpha", IP: "100.64.0.1", OS: "linux", Tags: []string{"tag:x"}},
		Peers: []tsViewNode{{ID: "n2", Name: "m", IP: "100.64.0.2", On: true, OS: "macOS"}}, Rules: []tsViewRule{{}}}
	v := tsNamesOf(b, &transport.TailnetRoad{Host: "Alpha.T.ts.net", IP: "100.64.0.1", Port: 8126, Key: "k"})
	raw, _ := json.Marshal(v)
	want := `{"v":1,"state":"ok","net":"t.ts.net","self":{"id":"n1","ip":"100.64.0.1","name":"alpha","on":true},"nodes":[{"id":"n2","ip":"100.64.0.2","name":"m","on":true}],"road":{"net":"t.ts.net","ip":"100.64.0.1","name":"alpha"}}`
	if string(raw) != want {
		t.Fatalf("names, addresses and ids, and nothing else of the view:\n got %s\nwant %s", raw, want)
	}
	for _, r := range []*transport.TailnetRoad{nil, {Host: "alpha", IP: "100.64.0.1"}, {Host: "alpha.t.ts.net", IP: "fd7a::1"}, {Host: "al pha.t.ts.net", IP: "100.64.0.1"}, {Host: ".t.ts.net", IP: "100.64.0.1"}} {
		if got := tsNamesRoadOf(r); got != nil {
			t.Errorf("a road that says no tailnet name: %+v gave %+v", r, got)
		}
	}
	many := &tsViewBody{V: 1, State: "ok", Self: b.Self}
	for i := 0; i < namesNodesMax+5; i++ {
		many.Peers = append(many.Peers, tsViewNode{ID: "p" + itoa(i), Name: "p" + itoa(i), IP: "100.64.1.1"})
	}
	if v := tsNamesOf(many, nil); len(v.Nodes) != namesNodesMax || !v.Cut || v.Road != nil {
		t.Fatalf("more devices than one answer names: %d, cut %v", len(v.Nodes), v.Cut)
	}
	if v := tsNamesOf(nil, nil); v.State != "error" {
		t.Fatalf("no view: %+v", v)
	}
}

func TestNamesNext(t *testing.T) {
	used := map[string]bool{"m": true, "m-2": true}
	if v := namesNext("m", used); v != "m-3" {
		t.Fatalf("the first not in use: %q", v)
	}
	if v := namesNext("M", map[string]bool{"m-2": true}); v != "M-3" {
		t.Fatalf("whatever the case: %q", v)
	}
	long := strings.Repeat("长", 30)
	if v := namesNext(long, map[string]bool{}); len([]rune(v)) != 24 || !strings.HasSuffix(v, "-2") {
		t.Fatalf("24 characters at most, counted as characters: %q", v)
	}
	if v := namesNext("abcdefghijklmnopqrstu  xyz", map[string]bool{}); v != "abcdefghijklmnopqrstu-2" {
		t.Fatalf("no space left before the number: %q", v)
	}
}

// ── the rules ──────────────────────────────────────────────────────────

type namesRig struct {
	t    *testing.T
	now  time.Time
	room *namesRoom
	st   *namesState
	mem  *namesMem
}

func newNamesRig(t *testing.T) *namesRig {
	return &namesRig{t: t, now: time.Unix(1_800_000_000, 0),
		room: &namesRoom{OK: true, Names: map[string]string{}, Why: map[string]namesWhy{}},
		st:   &namesState{V: 1, Seen: map[string]string{}}, mem: newNamesMem()}
}

func (r *namesRig) machine(id, own string, first float64) {
	r.room.Machines = append(r.room.Machines, namesMachine{ID: id, Own: own, First: first})
}

// on puts a computer on tailnet net as node id, seeing the others given.
func (r *namesRig) on(agent, net, id, ip, name string, sees ...tsNamesNode) {
	r.hear(agent, &tsNamesView{V: 1, State: "ok", Net: net, Self: &tsNamesNode{ID: id, IP: ip, Name: name}, Nodes: sees})
}

func (r *namesRig) hear(agent string, v *tsNamesView) { r.mem.said[agent] = namesHear(v, r.now) }

func (r *namesRig) decide() []string {
	r.t.Helper()
	var out []string
	for _, d := range namesDecide(namesOwnOf(r.room), r.room, r.st, r.mem, r.now) {
		s := d.set.Agent + "=" + d.set.Name
		if d.set.Was != nil {
			s += " was " + *d.set.Was
		}
		switch {
		case d.set.Net == namesWord("net t.ts.net"):
			s += " [t.ts.net]"
		case d.set.Net != "":
			s += " [" + d.set.Net + "]"
		}
		if d.clash != (d.set.Was != nil) {
			s += " ?"
		}
		if d.free {
			s += " free"
		}
		out = append(out, s)
	}
	return out
}

// after moves the clock and hears every computer again as it stood.
func (r *namesRig) after(d time.Duration) {
	r.now = r.now.Add(d)
	for _, e := range r.mem.said {
		e.at = r.now
	}
}

func (r *namesRig) want(what string, got []string, want ...string) {
	r.t.Helper()
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		r.t.Fatalf("%s:\n got %q\nwant %q", what, got, want)
	}
}

// gave applies a decision as the round does once the room has kept it: net
// is the tailnet the other device is on, "" for a record that does not say.
func (r *namesRig) gave(agent, name, was, net string) {
	r.room.Names[agent] = name
	if was != "" {
		w := namesWhy{Was: was, Now: name}
		if net != "" {
			w.Net = namesWord("net " + net)
		}
		r.room.Why[agent] = w
	} else {
		delete(r.room.Why, agent)
	}
	r.mem.gave[agent] = r.now
}

func TestNamesSameName(t *testing.T) {
	r := newNamesRig(t)
	r.machine("alpha001", "m", 100)
	r.machine("beta0001", "m", 200)
	r.machine("gamma001", "other", 300)
	r.want("first seen: nothing yet", r.decide())
	r.after(10 * time.Second)
	r.want("ten seconds on: not yet", r.decide())
	r.after(15 * time.Second)
	r.want("the same ones a round later: the later one is numbered", r.decide(), "beta0001=m-2")

	r = newNamesRig(t)
	r.machine("alpha001", "m", 100)
	r.machine("beta0001", "x", 200)
	r.room.Names["beta0001"] = "M"
	r.decide()
	r.after(time.Minute)
	r.want("the one the room itself has under the name keeps it, though the relay heard it later", r.decide(), "alpha001=M-2")

	r = newNamesRig(t)
	r.machine("alpha001", "m", 100)
	r.machine("beta0001", "m", 0)
	r.decide()
	r.after(time.Minute)
	r.want("one the relay has not said its first hearing of: left alone", r.decide())

	r = newNamesRig(t)
	r.machine("alpha001", "m", 100)
	r.machine("beta0001", "m", 200)
	r.machine("gamma001", "m", 300)
	r.machine("delta001", "m-2", 50)
	r.on("alpha001", "t.ts.net", "n1", "100.64.0.1", "m", tsNamesNode{ID: "n9", IP: "100.64.0.9", Name: "m-3"})
	r.decide()
	r.after(time.Minute)
	r.want("three of one name: numbers not in use among the computers or on the tailnet", r.decide(), "beta0001=m-4", "gamma001=m-5")

	r = newNamesRig(t)
	r.machine("alpha001", "m", 100)
	r.machine("beta0001", "m", 200)
	r.mem.gave["beta0001"] = r.now
	r.decide()
	r.after(time.Minute)
	r.want("named a moment ago: not again within ten minutes", r.decide())
	r.after(10 * time.Minute)
	r.decide()
	r.after(time.Minute)
	r.want("and then", r.decide(), "beta0001=m-2")

	r = newNamesRig(t)
	r.machine("alpha001", "m", 100)
	r.machine("beta0001", "m", 200)
	r.room.Names["beta0001"] = ""
	r.decide()
	r.after(time.Minute)
	r.want("one whose name the owner took away has none to clash", r.decide())
}

func TestNamesTailnetClash(t *testing.T) {
	// m has no Tailscale; myserver sees a device m on the tailnet, long offline.
	base := func() *namesRig {
		r := newNamesRig(t)
		r.machine("mmmm0001", "m", 100)
		r.machine("serv0001", "myserver", 50)
		r.on("serv0001", "t.ts.net", "ns", "100.64.0.1", "myserver", tsNamesNode{ID: "nm", IP: "100.64.0.5", Name: "M"})
		return r
	}
	r := base()
	r.hear("mmmm0001", &tsNamesView{V: 1, State: "absent", Has: "no"})
	r.want("first seen: nothing yet", r.decide())
	r.after(9 * time.Minute)
	r.want("nine minutes: not yet", r.decide())
	r.after(time.Minute)
	r.want("stood ten minutes: numbered, with the device behind it", r.decide(), "mmmm0001=m-2 was m [t.ts.net]")
	if r.st.Seen["serv0001"] != "ns t.ts.net" {
		t.Fatalf("the node a computer named: %+v", r.st.Seen)
	}

	for _, c := range []struct {
		name string
		v    *tsNamesView
	}{
		{"none answered and there is a Tailscale", &tsNamesView{V: 1, State: "absent", Has: "yes"}},
		{"none answered and nothing said of it", &tsNamesView{V: 1, State: "absent"}},
		{"stopped, and the device is offline", &tsNamesView{V: 1, State: "stopped"}},
		{"an answer that makes no sense", &tsNamesView{V: 1, State: "error"}},
	} {
		r = base()
		r.hear("mmmm0001", c.v)
		r.decide()
		r.after(11 * time.Minute)
		r.want(c.name+": not known to be another device, left alone", r.decide())
	}

	r = base()
	r.want("never asked: left alone", r.decide())
	r.after(11 * time.Minute)
	r.want("never asked: left alone", r.decide())

	r = base()
	r.on("serv0001", "t.ts.net", "ns", "100.64.0.1", "myserver", tsNamesNode{ID: "nm", IP: "100.64.0.5", Name: "m", On: true})
	r.hear("mmmm0001", &tsNamesView{V: 1, State: "stopped"})
	r.decide()
	r.after(11 * time.Minute)
	r.want("stopped, and the device is online meanwhile: another", r.decide(), "mmmm0001=m-2 was m [t.ts.net]")

	r = base()
	r.on("mmmm0001", "t.ts.net", "nm", "100.64.0.5", "m")
	r.decide()
	r.after(11 * time.Minute)
	r.want("the device is this computer: its name is its own", r.decide())
	// … and stays so once its Tailscale no longer answers
	r.hear("mmmm0001", &tsNamesView{V: 1, State: "absent", Has: "no"})
	r.decide()
	r.after(11 * time.Minute)
	r.want("named its node once: that node from then on", r.decide())

	r = base()
	r.on("mmmm0001", "other.ts.net", "nx", "100.70.0.5", "m")
	r.decide()
	r.after(11 * time.Minute)
	r.want("on another tailnet than the device: not known", r.decide())

	r = base()
	r.on("mmmm0001", "t.ts.net", "nq", "100.64.0.77", "m-renamed-there")
	r.decide()
	r.after(11 * time.Minute)
	r.want("on the same tailnet as another node: another", r.decide(), "mmmm0001=m-2 was m [t.ts.net]")

	r = base()
	r.hear("mmmm0001", &tsNamesView{V: 1, State: "absent", Road: &tsNamesRoad{Net: "t.ts.net", IP: "100.64.0.5", Name: "m"}})
	r.decide()
	r.after(11 * time.Minute)
	r.want("its hello puts it at the device's address: the same", r.decide())
	if r.st.Seen["mmmm0001"] != "nm t.ts.net" {
		t.Fatalf("the node the others see at its address is the one it is kept as: %+v", r.st.Seen)
	}

	r = base()
	r.hear("mmmm0001", &tsNamesView{V: 1, State: "absent", Has: "no"})
	r.decide()
	r.after(5 * time.Minute)
	r.hear("mmmm0001", &tsNamesView{V: 1, State: "absent"})
	r.decide()
	r.after(6 * time.Minute)
	r.hear("mmmm0001", &tsNamesView{V: 1, State: "absent", Has: "no"})
	r.want("a clash that did not stand the whole time is counted from when it came back", r.decide())

	r = base()
	r.hear("mmmm0001", &tsNamesView{V: 1, State: "absent", Has: "no"})
	for i := 0; i < namesWhyMax; i++ {
		r.room.Why["fill"+itoa(1000+i)] = namesWhy{Was: "a", Now: "a-2"}
	}
	r.decide()
	r.after(11 * time.Minute)
	r.want("the room has no room to say why: no name is given", r.decide())

	r = base()
	r.machine("mmmm0002", "myserver-twin", 120)
	r.on("serv0001", "t.ts.net", "ns", "100.64.0.1", "myserver", tsNamesNode{ID: "nm", IP: "100.64.0.5", Name: "m"}, tsNamesNode{ID: "nt", IP: "100.64.0.8", Name: "myserver-twin"})
	r.hear("mmmm0001", &tsNamesView{V: 1, State: "absent", Has: "no"})
	r.hear("mmmm0002", &tsNamesView{V: 1, State: "absent", Has: "no"})
	for i := 0; i < namesWhyMax-1; i++ {
		r.room.Why["fill"+itoa(1000+i)] = namesWhy{Was: "a", Now: "a-2"}
	}
	r.decide()
	r.after(11 * time.Minute)
	r.want("room for one more, and two that clash: one is named, the other waits", r.decide(), "mmmm0001=m-2 was m [t.ts.net]")

	r = base()
	r.hear("mmmm0001", &tsNamesView{V: 1, State: "absent", Has: "no"})
	r.decide()
	r.after(21 * time.Minute)
	r.mem.said["serv0001"].at = r.now.Add(-21 * time.Minute)
	r.want("what was heard twenty minutes ago no longer counts", r.decide())
}

func TestNamesTailnetFree(t *testing.T) {
	given := func(net string) *namesRig {
		r := newNamesRig(t)
		r.machine("mmmm0001", "m", 100)
		r.machine("serv0001", "myserver", 50)
		r.hear("mmmm0001", &tsNamesView{V: 1, State: "absent", Has: "no"})
		r.gave("mmmm0001", "m-2", "m", net)
		r.mem.gave["mmmm0001"] = r.now.Add(-time.Hour)
		return r
	}
	r := given("t.ts.net")
	r.on("serv0001", "t.ts.net", "ns", "100.64.0.1", "myserver", tsNamesNode{ID: "nm", IP: "100.64.0.5", Name: "m"})
	r.decide()
	r.after(11 * time.Minute)
	r.want("the device still has the name: nothing", r.decide())

	r = given("t.ts.net")
	r.on("serv0001", "t.ts.net", "ns", "100.64.0.1", "myserver")
	r.want("the device is gone: not at once", r.decide())
	r.after(10 * time.Minute)
	r.want("gone ten minutes, on a tailnet heard from: the name before, again", r.decide(), "mmmm0001=m free")

	r = given("t.ts.net")
	r.want("nobody on that tailnet is heard from: not known to be gone", r.decide())
	r.after(11 * time.Minute)
	r.want("nobody on that tailnet is heard from: not known to be gone", r.decide())

	r = given("t.ts.net")
	r.on("serv0001", "other.ts.net", "ns", "100.70.0.1", "myserver")
	r.decide()
	r.after(11 * time.Minute)
	r.want("another tailnet is heard from, the device's is not: not known to be gone", r.decide())

	r = given("t.ts.net")
	r.hear("serv0001", &tsNamesView{V: 1, State: "ok", Net: "t.ts.net", Self: &tsNamesNode{ID: "ns", IP: "100.64.0.1", Name: "myserver"}, Cut: true})
	r.decide()
	r.after(11 * time.Minute)
	r.want("the tailnet has more devices than the answer named: not known to be gone", r.decide())

	r = given("t.ts.net")
	r.hear("serv0001", &tsNamesView{V: 1, State: "absent", Road: &tsNamesRoad{Net: "t.ts.net", IP: "100.64.0.1", Name: "myserver"}})
	r.decide()
	r.after(11 * time.Minute)
	r.want("heard only from a computer that sees no devices: not known to be gone", r.decide())

	r = given("t.ts.net")
	r.on("serv0001", "t.ts.net", "ns", "100.64.0.1", "myserver")
	r.machine("late0001", "m", 400)
	r.hear("late0001", &tsNamesView{V: 1, State: "absent"})
	r.decide()
	r.after(11 * time.Minute)
	r.want("another computer of the account has the name meanwhile: not taken back", r.decide())

	r = given("t.ts.net")
	r.on("serv0001", "t.ts.net", "ns", "100.64.0.1", "myserver", tsNamesNode{ID: "nm", IP: "100.64.0.5", Name: "m"}, tsNamesNode{ID: "n2", IP: "100.64.0.6", Name: "m-2"})
	r.decide()
	r.after(11 * time.Minute)
	r.want("the name it was given is another device's too: numbered again from the name it had first, for the same tailnet", r.decide(), "mmmm0001=m-3 was m [t.ts.net]")

	// two computers numbered from one name: when it is free, one takes it and the other keeps its number
	r = given("t.ts.net")
	r.machine("mmmm0002", "m", 150)
	r.hear("mmmm0002", &tsNamesView{V: 1, State: "absent", Has: "no"})
	r.gave("mmmm0002", "m-3", "m", "t.ts.net")
	r.mem.gave["mmmm0002"] = r.now.Add(-time.Hour)
	r.on("serv0001", "t.ts.net", "ns", "100.64.0.1", "myserver")
	r.decide()
	r.after(11 * time.Minute)
	r.want("the name before is free, and two computers had it: one takes it", r.decide(), "mmmm0001=m free")

	// a record that does not say which tailnet (one a page or an earlier relay kept): any tailnet's
	r = given("")
	r.on("serv0001", "t.ts.net", "ns", "100.64.0.1", "myserver", tsNamesNode{ID: "nm", IP: "100.64.0.5", Name: "m"})
	r.decide()
	r.after(11 * time.Minute)
	r.want("no tailnet on record, the device still there: nothing", r.decide())
	r = given("")
	r.on("serv0001", "t.ts.net", "ns", "100.64.0.1", "myserver")
	r.decide()
	r.after(11 * time.Minute)
	r.want("no tailnet on record, every computer certain of what it sees and none sees the device: the name before, again", r.decide(), "mmmm0001=m free")
	r = given("")
	r.on("serv0001", "t.ts.net", "ns", "100.64.0.1", "myserver")
	r.machine("away0001", "laptop", 300)
	r.decide()
	r.after(11 * time.Minute)
	r.want("no tailnet on record, and one computer was not heard from: not known to be gone", r.decide())
	r = given("")
	r.on("serv0001", "t.ts.net", "ns", "100.64.0.1", "myserver")
	r.machine("away0001", "laptop", 300)
	r.hear("away0001", &tsNamesView{V: 1, State: "absent"})
	r.decide()
	r.after(11 * time.Minute)
	r.want("no tailnet on record, and one computer could not ask its Tailscale: not known to be gone", r.decide())
}

func TestNamesWord(t *testing.T) {
	// what monitor.js nameTsWord gives for the same text
	for text, want := range map[string]string{
		"net t.ts.net":        "539019ee3bf32311",
		"net tail1234.ts.net": "c8f77eacd6865a67",
		"":                    "811c9dc59747b28c",
		"net 长名字.ts.net":      "d43ea6a93ec72276",
		"net 😀.x":             "a47e8ae327b700ac",
	} {
		if got := namesWord(text); got != want {
			t.Errorf("%q: %s, the page says %s", text, got, want)
		}
	}
}

// ── the round ──────────────────────────────────────────────────────────

type namesConn struct {
	agent string
	caps  []string
	view  *tsNamesView
	mu    sync.Mutex
	cmds  []fakeCmd
}

func (c *namesConn) hello(ctx context.Context) (string, []string, error) { return c.agent, c.caps, nil }

func (c *namesConn) command(ctx context.Context, kind, target, cmd string) (consoleResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cmds = append(c.cmds, fakeCmd{kind, target, cmd})
	switch kind {
	case "ts-names":
		b, _ := json.Marshal(c.view)
		return consoleResult{Code: 0, Out: string(b)}, nil
	case "rename":
		// as a machine does: what it calls itself from here on
		c.view.Own = cmd
	}
	return consoleResult{Code: 0, Out: "{}"}, nil
}

func (c *namesConn) sent(kind string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, x := range c.cmds {
		if x.kind == kind {
			out = append(out, x.cmd)
		}
	}
	return out
}

func TestPrimaryNamesRound(t *testing.T) {
	f := newPrimaryFixture(t)
	f.primaryOn(t)
	self := agentID()
	f.command(t, "primary-roster", "", rosterJSON(t,
		rosterMember(self, "This Mac", testPutAddr(t)),
		rosterMember("memberMM", "m", testPutAddr(t)),
		rosterMember("memberOld", "old", testPutAddr(t))))
	conns := map[string]*namesConn{
		"memberMM":  {agent: "memberMM", caps: []string{transport.CapTSNames, transport.CapRename}, view: &tsNamesView{V: 1, Own: "m", State: "absent", Has: "no"}},
		"memberOld": {agent: "memberOld", caps: []string{transport.CapRename}, view: &tsNamesView{V: 1, State: "absent", Has: "no"}},
	}
	oldDial := primaryDialFor
	primaryDialFor = func(ctx context.Context, m primaryMember, s ed25519.PrivateKey) (memberConn, error) {
		return conns[m.Agent], nil
	}
	oldLocal := tsNamesLocal
	tsNamesLocal = func() *tsNamesView {
		return &tsNamesView{V: 1, State: "ok", Net: "t.ts.net", Self: &tsNamesNode{ID: "ns", IP: "100.64.0.1", Name: "this-mac"},
			Nodes: []tsNamesNode{{ID: "nm", IP: "100.64.0.5", Name: "m"}, {ID: "no", IP: "100.64.0.6", Name: "old"}}}
	}
	room := &namesRoom{OK: true, Names: map[string]string{"memberOld": "old", self: "this-mac"}, Why: map[string]namesWhy{},
		// the relay cannot read what this machine and m call themselves: their readings are sealed
		Machines: []namesMachine{{ID: self, Own: "", First: 1}, {ID: "memberMM", Own: "", First: 2}, {ID: "memberOld", Own: "old", First: 3}}}
	var calls [][]namesSet
	status := 200
	oldRelay := namesRelayDo
	namesRelayDo = func(ctx context.Context, sets []namesSet) (*namesRoom, int) {
		if status != 200 {
			return nil, status
		}
		calls = append(calls, sets)
		done := []bool{}
		for _, s := range sets {
			room.Names[s.Agent] = s.Name
			if s.Was != nil {
				room.Why[s.Agent] = namesWhy{Was: *s.Was, Now: s.Name, Net: s.Net}
			} else {
				delete(room.Why, s.Agent)
			}
			done = append(done, true)
		}
		// a fresh answer each time, as one read off the wire is
		cp := *room
		cp.Done = done
		cp.Machines = append([]namesMachine(nil), room.Machines...)
		return &cp, 200
	}
	primaryNames.Lock()
	primaryNames.mem = nil
	primaryNames.Unlock()
	t.Cleanup(func() {
		primaryDialFor, tsNamesLocal, namesRelayDo = oldDial, oldLocal, oldRelay
		primaryNames.Lock()
		primaryNames.mem = nil
		primaryNames.Unlock()
		primaryConnsReset()
	})

	now := time.Unix(1_800_000_000, 0)
	status = 403
	primaryNamesRound(context.Background(), now)
	if len(calls) != 0 || len(conns["memberMM"].cmds) != 0 {
		t.Fatalf("not this machine's to keep: nobody asked, nothing sent")
	}
	status = 200
	primaryNamesRound(context.Background(), now)
	if got := conns["memberMM"].sent("ts-names"); len(got) != 1 {
		t.Fatalf("a member that answers ts-names is asked: %v", conns["memberMM"].cmds)
	}
	if got := conns["memberOld"].sent("ts-names"); len(got) != 0 {
		t.Fatalf("a member from before ts-names is not asked: %v", got)
	}
	if len(calls) != 1 || calls[0] != nil {
		t.Fatalf("first round: the room read, nothing given: %+v", calls)
	}
	// the room's name for this machine is written to it: it said another of itself
	if got := agentLabel(); got != "this-mac" {
		t.Fatalf("this machine's own name after the round: %q", got)
	}

	// two minutes on: asked again only when due, nothing given yet
	now = now.Add(namesRoundEvery)
	primaryNamesRound(context.Background(), now)
	if got := conns["memberMM"].sent("ts-names"); len(got) != 1 {
		t.Fatalf("asked again before five minutes were up: %d", len(got))
	}
	for i := 0; i < 5; i++ {
		now = now.Add(namesRoundEvery)
		primaryNamesRound(context.Background(), now)
	}
	if got := conns["memberMM"].sent("ts-names"); len(got) != 3 {
		t.Fatalf("asked every five minutes: %d", len(got))
	}
	var gave []namesSet
	for _, c := range calls {
		gave = append(gave, c...)
	}
	if len(gave) != 1 || gave[0].Agent != "memberMM" || gave[0].Name != "m-2" || gave[0].Was == nil || *gave[0].Was != "m" || gave[0].Net != namesWord("net t.ts.net") {
		t.Fatalf("m, which has no Tailscale, gives up the name of the tailnet's device once it stood ten minutes; old, which could not be asked, keeps its name: %+v", gave)
	}
	// what goes to the relay of the tailnet is a word that does not spell it
	if sent, _ := json.Marshal(gave); strings.Contains(string(sent), "ts.net") || strings.Contains(string(sent), "100.64") {
		t.Fatalf("the tailnet is spelled in what the relay is sent: %s", sent)
	}
	// kept on this machine: the node it named
	raw, err := os.ReadFile(primaryPath(namesFile))
	if err != nil {
		t.Fatal(err)
	}
	var st namesState
	if json.Unmarshal(raw, &st) != nil || st.Seen[self] != "ns t.ts.net" {
		t.Fatalf("the record: %s", raw)
	}
	// Windows has no such bits: there a file that can be written always reads as open to all, and
	// who may read it is the folder's own list
	if info, err := os.Stat(primaryPath(namesFile)); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the record is this user's alone: %v", info.Mode())
	}
	// the name is written to the machine itself, which still says the one it came with
	if got := conns["memberMM"].sent("rename"); !reflect.DeepEqual(got, []string{"m-2"}) {
		t.Fatalf("the rename sent to the member: %v", got)
	}

	// the tailnet's device is deleted: the name comes back ten minutes on
	tsNamesLocal = func() *tsNamesView {
		return &tsNamesView{V: 1, State: "ok", Net: "t.ts.net", Self: &tsNamesNode{ID: "ns", IP: "100.64.0.1", Name: "this-mac"}}
	}
	calls = nil
	for i := 0; i < 12; i++ {
		now = now.Add(namesRoundEvery)
		primaryNamesRound(context.Background(), now)
	}
	gave = nil
	for _, c := range calls {
		gave = append(gave, c...)
	}
	if len(gave) != 1 || gave[0].Agent != "memberMM" || gave[0].Name != "m" || gave[0].Was != nil {
		t.Fatalf("the name before, given back: %+v", gave)
	}
	got := conns["memberMM"].sent("rename")
	sort.Strings(got)
	if !reflect.DeepEqual(got, []string{"m", "m-2"}) {
		t.Fatalf("and written to the machine: %v", got)
	}
}

func TestTSNamesKind(t *testing.T) {
	if !delegatedKind("ts-names") {
		t.Fatal("a primary may ask ts-names")
	}
	if got := mailboxRefusal(consoleCmd{Kind: "ts-names"}); got != "tunnel-only" {
		t.Fatalf("never through the relay: %q", got)
	}
}
