package main

// mesh on this machine: the unix socket a command line reaches the running
// helper through, and the command lines themselves (nc, peers, carry).
//
// WHY A SOCKET: the tunnels to the other computers are the running helper's,
// one client per peer under one key each (mesh.go). A second process dialing
// under the same key would push the first off the relay, so 'nc' asks the
// helper that is already running, and the socket then IS the stream. It is
// mesh.sock in the config directory (0600 in a 0700 directory), like
// put.sock: only this user's programs reach it, and what they can ask is
// what this machine's entries allow anyway.
//
//	{"op":"peers"}  → {"ok":true,"self":{…},"peers":[{"agent","name","dial","in"}],…}
//	{"op":"open","agent":"…","svc":"ssh","via":["…"]}
//	                → {"ok":true,"route":"direct|derp|carried|"} then the port's bytes,
//	                  or {"ok":false,"error":"<code>"}

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"subnsubmonitor/transport"
)

const meshSockName = "mesh.sock"

var meshLocal struct {
	sync.Mutex
	on bool
}

func meshSockPath() string { return meshPath(meshSockName) }

// startMeshSocket opens mesh.sock; started with the daemon and with the
// tunnel, and once.
func startMeshSocket() {
	if !meshSupported {
		return
	}
	meshLocal.Lock()
	if meshLocal.on {
		meshLocal.Unlock()
		return
	}
	meshLocal.on = true
	meshLocal.Unlock()
	path := meshSockPath()
	if path == "" {
		return
	}
	if c, err := sockDial(path, 300*time.Millisecond); err == nil {
		// Another helper process answers there already.
		c.Close()
		return
	}
	// The directory is the socket's gate: owner only, or no socket.
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	// Whose it is: the mode's bits, and on Windows, where a mode says
	// nothing, the owner and the access list (transport.OwnerOnly).
	closed := func() bool {
		fi, err := os.Stat(dir)
		return err == nil && transport.OwnerOnly(dir, fi)
	}
	if !closed() {
		err := os.Chmod(dir, 0o700)
		if !closed() {
			warnf("mesh: %s is open to other users and could not be closed: %v; no socket for nc", dir, err)
			return
		}
	}
	// What an earlier helper left under the name: nobody answered there.
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		os.Remove(path)
	}
	ln, _, err := sockListen(path)
	if err != nil {
		warnf("mesh: no socket at %s: %v", path, err)
		return
	}
	// On Windows who may connect is the socket's own access list, which it
	// took from the folder's: looked at too, since what a folder hands down
	// to new files is not in what was checked above.
	if runtime.GOOS == "windows" {
		if !transport.OwnerOnlyEntry(path) {
			ln.Close()
			os.Remove(path)
			warnf("mesh: %s is open to other users; no socket for nc", path)
			return
		}
	} else if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		os.Remove(path)
		warnf("mesh: could not make %s owner-only: %v; no socket for nc", path, err)
		return
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				time.Sleep(time.Second)
				continue
			}
			go serveMeshLocal(c)
		}
	}()
}

type meshAskLocal struct {
	Op    string   `json:"op"`
	Agent string   `json:"agent,omitempty"`
	Svc   string   `json:"svc,omitempty"`
	Via   []string `json:"via,omitempty"`
	// Straight there, whatever road the page chose for that computer.
	Direct bool `json:"direct,omitempty"`
}

// meshWho is a peer as a command line is told of it: no address and no key.
type meshWho struct {
	Agent string   `json:"agent"`
	Name  string   `json:"name"`
	Dial  bool     `json:"dial"`
	In    []string `json:"in"`
	// The road the page chose to it (agent ids), none when straight.
	Via []string `json:"via,omitempty"`
}

type meshPeersAnswer struct {
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
	Self    meshWho   `json:"self"`
	Peers   []meshWho `json:"peers"`
	On      bool      `json:"on"`
	Serving bool      `json:"serving"`
	Carry   bool      `json:"carry"`
	// This helper uses no UDP (udp.go).
	UDPOff bool `json:"udp_off,omitempty"`
	// Its switch for UDP is automatic, and where that stands (udp_auto.go).
	UDPAuto *udpAutoSays `json:"udp_auto,omitempty"`
	Tunnel  bool         `json:"tunnel"`
	Version string       `json:"version"`
	// MON_MESH=off where this view was made: the running helper's, when it
	// answered.
	Off bool `json:"off,omitempty"`
	// The owner's signed network as held here (net.go).
	Net netView `json:"net"`
}

// meshLocalView is what this machine holds, as its own command line may see
// it: the entries that count, without their addresses and keys.
func meshLocalView() meshPeersAnswer {
	out := meshPeersAnswer{
		OK: true, Self: meshWho{Agent: agentID(), Name: agentLabel()}, Peers: []meshWho{},
		On: meshOn(), Serving: meshServing(), Carry: meshCarrying(), UDPOff: udpOff(), UDPAuto: udpAutoView(udpOff()),
		Tunnel: directAddress() != "", Version: helperVersion,
		Off: meshOff(),
		Net: netViewNow(),
	}
	live := meshLive()
	for _, p := range meshPeers() {
		if !live(p) {
			continue
		}
		in := p.In
		if in == nil {
			in = []string{}
		}
		out.Peers = append(out.Peers, meshWho{Agent: p.Agent, Name: p.Name, Dial: p.Addr != "", In: in, Via: p.Via})
	}
	return out
}

// meshCLIView is what `peers` prints. The running helper answers where it
// runs: the entries worked out from the owner's signed rules are its own and
// in no file. Where it does not, this process reads the files.
func meshCLIView() meshPeersAnswer {
	if c, err := meshDialSock(); err == nil {
		c.SetDeadline(time.Now().Add(putAskWait))
		io.WriteString(c, `{"op":"peers"}`+"\n")
		var v meshPeersAnswer
		err = json.NewDecoder(c).Decode(&v)
		c.Close()
		if err == nil && v.OK {
			return v
		}
	}
	return meshLocalView()
}

func serveMeshLocal(c net.Conn) {
	c.SetReadDeadline(time.Now().Add(putAskWait))
	r := bufio.NewReaderSize(c, 256)
	line, err := putReadLine(r)
	if err != nil {
		c.Close()
		return
	}
	c.SetReadDeadline(time.Time{})
	var ask meshAskLocal
	if json.Unmarshal(line, &ask) != nil {
		putAnswer(c, map[string]any{"ok": false, "error": "bad-frame"})
		c.Close()
		return
	}
	switch ask.Op {
	case "peers":
		putAnswer(c, meshLocalView())
		c.Close()
	case "quality":
		putAnswer(c, meshQualityNow(false, true))
		c.Close()
	case "open":
		meshLocalOpen(c, r, ask)
	default:
		putAnswer(c, map[string]any{"ok": false, "error": "unknown-op"})
		c.Close()
	}
}

// meshLocalOpen opens a port on another computer for a program on this one
// and, once the other end has given it, carries the stream.
func meshLocalOpen(c net.Conn, r *bufio.Reader, ask meshAskLocal) {
	fail := func(code string) {
		putAnswer(c, map[string]any{"ok": false, "error": code})
		c.Close()
	}
	if !meshStreamStart() {
		fail("busy")
		return
	}
	defer meshStreamEnd()
	// With no road named, the one the page chose for that computer.
	via, auto := ask.Via, false
	d, held := meshPeerByAgent(ask.Agent)
	if len(via) == 0 && !ask.Direct && held && d.live() {
		via, auto = meshRouteFor(d)
	}
	var o *meshOpened
	var code string
	if auto && meshSvcOpens(ask.Svc) {
		// The road the scores chose; straight there if it does not open.
		o, code, via = meshOpenRouted(d, via, true, meshSvcAsk{Svc: ask.Svc})
	} else {
		o, code = meshOpen(ask.Agent, via, ask.Svc)
	}
	if code != "" {
		fail(code)
		return
	}
	defer o.release()
	defer o.conn.Close()
	first := ask.Agent
	if len(via) > 0 {
		first = via[0]
	}
	untrack := liveWith(meshTrack(o.still, []string{ask.Agent, first}, c, o.conn), ask.Agent, liveMeshRoad(ask.Agent, first == ask.Agent), true)
	defer untrack()
	// An entry changed while the stream was being opened found nothing to
	// end (meshCut): looked at again now that there is, and before the
	// program here is told it may send.
	if !o.still() {
		fail("unknown-peer")
		return
	}
	if putAnswer(c, map[string]any{"ok": true, "route": o.route}) != nil {
		c.Close()
		return
	}
	meshPipe(&meshBuf{Conn: c, r: r}, o.conn)
}

// ── the command lines ────────────────────────────────────────────────────

// meshRefusal says a code in words, for the person at the command line.
func meshRefusal(code string) string {
	switch code {
	case "mesh-off":
		return "this machine takes no part: no dashboard key is pinned here, or MON_MESH=off"
	case "unknown-peer":
		return "this machine holds no entry for that computer; the Monitor page says which computers reach which"
	case "no-identity", "no-route":
		return "this machine may not reach that computer, or the first one on the way to it; the Monitor page says which computers reach which"
	case "bad-route":
		return "that route cannot be taken: at most " + strconv.Itoa(meshMaxCarriers) + " computers in between, each named once, and not this one"
	case "bad-service":
		return "that is not a service: say ssh, or a port number"
	case "unreachable":
		return "no answer over the tunnel; the computer, or one on the way, may be off or asleep"
	case "not-allowed":
		return "the other computer does not give this one that"
	case "console-off":
		return "the console is off on that computer; there: subnsub-helper console on"
	case "carry-off":
		return "a computer on the way does not carry for others; there: subnsub-helper carry on"
	case "refused":
		return "nothing listens on that port there"
	case "bad-identity":
		return "the computer that answered is not the one named; nothing was sent to it"
	case "busy":
		return "too many connections are open at once; try again when one has ended"
	case "unavailable":
		return "this machine could not make its keys; see that its config directory can be written"
	}
	return "refused (" + code + ")"
}

func meshDialSock() (net.Conn, error) {
	path := meshSockPath()
	if path == "" {
		return nil, errors.New("no config directory")
	}
	return sockDial(path, 2*time.Second)
}

// meshFind finds a computer by its id, then by its name (any case, a space
// and a hyphen alike), then by a prefix of either, and refuses to choose
// between two.
func meshFind(peers []meshWho, q string) (meshWho, error) {
	norm := func(s string) string { return strings.ReplaceAll(strings.ToLower(s), " ", "-") }
	label := func(p meshWho) string {
		if p.Name != "" {
			return p.Name
		}
		return p.Agent
	}
	for _, p := range peers {
		if p.Agent == q {
			return p, nil
		}
	}
	var hit []meshWho
	nq := norm(q)
	for _, p := range peers {
		if q != "" && p.Name != "" && norm(p.Name) == nq {
			hit = append(hit, p)
		}
	}
	if len(hit) == 0 {
		for _, p := range peers {
			if q != "" && (strings.HasPrefix(norm(p.Name), nq) || strings.HasPrefix(p.Agent, q)) {
				hit = append(hit, p)
			}
		}
	}
	if len(hit) == 1 {
		return hit[0], nil
	}
	var names []string
	for _, p := range peers {
		names = append(names, label(p))
	}
	if len(hit) > 1 {
		return meshWho{}, fmt.Errorf("%q matches more than one computer: %s", q, strings.Join(names, ", "))
	}
	if len(names) == 0 {
		return meshWho{}, fmt.Errorf("no computer %q: this machine holds no entries yet", q)
	}
	return meshWho{}, fmt.Errorf("no computer %q; this machine knows: %s", q, strings.Join(names, ", "))
}

// meshSvcArg reads the service a command line names: ssh, a port number, or
// tcp:<port>.
func meshSvcArg(s string) (string, bool) {
	if s == meshSvcSSH {
		return s, true
	}
	if n, err := strconv.Atoi(s); err == nil {
		s = "tcp:" + strconv.Itoa(n)
	}
	_, ok := meshTCPPort(s)
	return s, ok
}

// meshOpenCLI asks the helper running on this machine for a service on
// another computer, each named as a command line names it: the stream, the
// reader that holds what came after the answer, and the computer's name.
func meshOpenCLI(machine, svc string, via []string, direct bool) (net.Conn, *bufio.Reader, string, error) {
	c, err := meshDialSock()
	if err != nil {
		return nil, nil, "", fmt.Errorf("the helper is not running on this machine, so there is no tunnel to ask: %v", err)
	}
	io.WriteString(c, `{"op":"peers"}`+"\n")
	var view meshPeersAnswer
	err = json.NewDecoder(c).Decode(&view)
	c.Close()
	if err != nil || !view.OK {
		return nil, nil, "", errors.New("the helper on this machine did not answer")
	}
	dst, err := meshFind(view.Peers, machine)
	if err != nil {
		return nil, nil, "", err
	}
	ask := meshAskLocal{Op: "open", Agent: dst.Agent, Svc: svc, Direct: direct}
	for _, v := range via {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		hop, err := meshFind(view.Peers, v)
		if err != nil {
			return nil, nil, "", fmt.Errorf("--via: %v", err)
		}
		ask.Via = append(ask.Via, hop.Agent)
	}
	c, err = meshDialSock()
	if err != nil {
		return nil, nil, "", fmt.Errorf("the helper on this machine stopped answering: %v", err)
	}
	b, _ := json.Marshal(ask)
	if _, err := c.Write(append(b, '\n')); err != nil {
		c.Close()
		return nil, nil, "", fmt.Errorf("the helper on this machine stopped answering: %v", err)
	}
	r := bufio.NewReader(c)
	line, err := putReadLine(r)
	if err != nil {
		c.Close()
		return nil, nil, "", fmt.Errorf("the helper on this machine stopped answering: %v", err)
	}
	name := dst.Name
	if name == "" {
		name = dst.Agent
	}
	var ans struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if json.Unmarshal(line, &ans) != nil || !ans.OK {
		c.Close()
		return nil, nil, "", fmt.Errorf("%s: %s", name, meshRefusal(ans.Error))
	}
	return c, r, name, nil
}

// runNcCLI is 'nc MACHINE SERVICE [--via A,B]': standard input and output
// joined to a port on another computer. Made for ssh's ProxyCommand; it
// prints nothing on standard output but the port's own bytes.
func runNcCLI(args []string) int {
	var pos, via []string
	direct := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--direct":
			direct = true
		case a == "--via" && i+1 < len(args):
			i++
			via = append(via, strings.Split(args[i], ",")...)
		case strings.HasPrefix(a, "--via="):
			via = append(via, strings.Split(strings.TrimPrefix(a, "--via="), ",")...)
		case strings.HasPrefix(a, "-"):
			warnf("say: subnsub-helper nc MACHINE SERVICE [--via MACHINE,… | --direct]")
			return 2
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) != 2 || (direct && len(via) > 0) {
		warnf("say: subnsub-helper nc MACHINE SERVICE [--via MACHINE,… | --direct] — SERVICE is ssh or a port number")
		return 2
	}
	svc, ok := meshSvcArg(pos[1])
	if !ok {
		warnf("%s", meshRefusal("bad-service"))
		return 2
	}
	c, r, _, err := meshOpenCLI(pos[0], svc, via, direct)
	if err != nil {
		warnf("%v", err)
		return 1
	}
	defer c.Close()
	var sent atomic.Int64
	up := make(chan error, 1)
	go func() {
		_, err := io.Copy(meshCountWriter{c, &sent}, os.Stdin)
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		up <- err
	}()
	_, derr := io.Copy(os.Stdout, r)
	// The port has said all it will. What is still on its way to it goes on
	// for as long as it moves: a port may finish its answer and go on
	// reading. An input that has nothing more to say (ssh's, once the other
	// side has gone) holds this up for half a second and no longer.
	last := sent.Load()
	for {
		select {
		case uerr := <-up:
			if uerr != nil || derr != nil {
				return 1
			}
			return 0
		case <-time.After(500 * time.Millisecond):
			now := sent.Load()
			if now == last {
				if derr != nil {
					return 1
				}
				return 0
			}
			last = now
		}
	}
}

// meshCountWriter counts what has been written through it.
type meshCountWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (m meshCountWriter) Write(p []byte) (int, error) {
	n, err := m.w.Write(p)
	m.n.Add(int64(n))
	return n, err
}

// runPeersCLI is 'peers': the owner's other computers as this machine holds
// them, read from its own files, so it answers with no helper running.
func runPeersCLI(args []string) int {
	if len(args) > 0 {
		warnf("say: subnsub-helper peers")
		return 2
	}
	if !meshSupported {
		fmt.Println("not on this system")
		return 0
	}
	view := meshCLIView()
	onOff := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	fmt.Printf("this machine: %s (%s)\n", view.Self.Name, view.Self.Agent)
	switch {
	case view.Off:
		fmt.Println("reaching other computers: off (MON_MESH=off)")
	case !view.On:
		fmt.Println("reaching other computers: off (no dashboard key is pinned here)")
	default:
		fmt.Printf("ports here, for the computers below: %s (given while the console is on)\n", onOff(view.Serving))
		fmt.Printf("carrying for other computers: %s ('subnsub-helper carry on' or 'off')\n", onOff(view.Carry))
	}
	switch {
	case view.UDPAuto != nil && view.UDPOff:
		fmt.Println("UDP: automatic, and through the relay now: UDP was seen to be the slow road ('subnsub-helper udp')")
	case view.UDPAuto != nil:
		fmt.Println("UDP: automatic, and in use now ('subnsub-helper udp')")
	case view.UDPOff:
		fmt.Println("UDP: off; everything this helper sends goes through the relay, over TCP ('subnsub-helper udp on')")
	}
	if view.On && view.Net.Print != "" {
		switch {
		case view.Net.Rev == 0:
			fmt.Printf("this machine's key: %s\n", view.Net.Print)
		case view.Net.Member:
			fmt.Printf("this machine's key: %s, in your network (rules as of change %d)\n", view.Net.Print, view.Net.Rev)
		default:
			fmt.Printf("this machine's key: %s, not in your network yet (rules as of change %d); approve it in the Dashboard\n", view.Net.Print, view.Net.Rev)
		}
	}
	if len(view.Peers) == 0 {
		fmt.Println("no other computer is named here yet; the Monitor page says which computers reach which")
		return 0
	}
	fmt.Println()
	for _, p := range view.Peers {
		reach := "this machine may not dial it"
		if p.Dial {
			reach = "this machine may dial it"
		}
		may := "asks nothing here"
		if len(p.In) > 0 {
			may = "may ask here: " + strings.Join(p.In, ", ")
		}
		name := p.Name
		if name == "" {
			name = p.Agent
		}
		if len(p.Via) > 0 {
			var hops []string
			for _, a := range p.Via {
				hop := a
				for _, q := range view.Peers {
					if q.Agent == a && q.Name != "" {
						hop = q.Name
					}
				}
				hops = append(hops, hop)
			}
			reach += ", through " + strings.Join(hops, ", then ")
		}
		fmt.Printf("  %s (%s): %s; %s\n", name, p.Agent, reach, may)
	}
	return 0
}

// runCarryCLI is 'carry [on|off]': whether this machine carries connections
// between the owner's other computers.
func runCarryCLI(args []string) int {
	if !meshSupported {
		warnf("not on this system")
		return 1
	}
	switch {
	case len(args) == 0:
		if meshCarryOn() {
			fmt.Println("on: this machine carries connections between your other computers, for those the Monitor page lets ask")
		} else {
			fmt.Println("off: this machine carries only as 'measure' has it: between your computers that measure, while it measures ('subnsub-helper measure')")
		}
		return 0
	case len(args) == 1 && (args[0] == "on" || args[0] == "off"):
		if err := setMeshCarry(args[0] == "on"); err != nil {
			warnf("could not write the switch: %v", err)
			return 1
		}
		if args[0] == "on" {
			fmt.Println("on: the traffic carried is counted on this machine's connection; what goes through stays encrypted between the two ends")
		} else {
			fmt.Println("off; connections carried by this switch end within a few seconds. While this machine measures it still carries between your computers that measure: 'subnsub-helper measure off' ends that")
		}
		return 0
	}
	warnf("say: subnsub-helper carry [on|off]")
	return 2
}
