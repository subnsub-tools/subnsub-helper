package main

// firewall.go — the Security tab's firewall (security-app.js): what of this
// computer the internet and its local network can reach, and through what.
//
// WHAT IS READ. The system firewall's state and, where they can be read, its
// rules (firewall_rules.go), evaluated for a made-up new connection to every
// port something listens on here; the listening ports themselves, TCP and
// UDP, with the program behind each where the system names it; where the
// computer sits (a cloud's machine, a public address of its own, Wi-Fi, a
// tunnel the default route leaves by). Each system's reader is in
// firewall_<os>.go. On Linux the rules of ufw, nftables and iptables need
// root: a helper that runs as root reads them, and one that does not reads
// what "firewall-read on" (firewallread_linux.go) leaves for it, never by
// itself.
//
// THE CHECK FROM THE INTERNET. Only when a page asks (POST
// /v1/firewall/check), this helper asks the relay to try its TCP ports from
// outside: the relay connects back to the address this request came from and
// to no other, on the ports listed here and no others, and says which
// answered (monitor-worker/src/index.js, /probe). Once over IPv4 and, where
// this computer has a global IPv6 address, once over IPv6. Not where the
// default route leaves through a tunnel: the relay would be trying the
// tunnel's far end. The last result is kept in the config directory, without
// the address.
//
// WHO MAY. A browser on the allowlist, as logins.go: reads only, and the
// check only says which of this computer's ports answer from outside.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"subnsubmonitor/transport"
)

const (
	fwTTL       = 15 * time.Second
	fwReadTime  = 6 * time.Second
	fwPortsMax  = 200
	fwCheckMax  = 40
	fwCheckGap  = 20 * time.Second
	fwCheckTime = 90 * time.Second
	fwAskWait   = 2500 * time.Millisecond
	fwCheckFile = "firewall-check.json"
)

type fwBody struct {
	V     int      `json:"v"`
	OS    string   `json:"os"`
	At    int64    `json:"at"`
	Wall  fwWall   `json:"wall"`
	Rules []fwRule `json:"rules,omitempty"`
	Rest  *fwRule  `json:"rest,omitempty"`
	Ports []fwPort `json:"ports"`
	Cut   bool     `json:"cut,omitempty"`
	Net   fwNet    `json:"net"`
	Check *fwCheck `json:"check,omitempty"`
	// Read: how the rules were read — root (this helper runs as root),
	// job (what firewall-read leaves; ReadAt says when), user (they need no
	// root here) — or "" (not read). Job: on (firewall-read is set up), off
	// (it can be), once (read once, by hand), "" (not on this system).
	Read   string `json:"read,omitempty"`
	ReadAt int64  `json:"readAt,omitempty"`
	Job    string `json:"job,omitempty"`
	// Cmd: how this binary is run again on the computer, for the page to
	// show with firewall-read on and off.
	Cmd string `json:"cmd,omitempty"`
	// Docker: user where the DOCKER-USER chain holds rules of its own (the
	// one place that stops what Docker publishes).
	Docker string `json:"docker,omitempty"`
}

// fwWall is the system firewall. Kind: ufw, firewalld, nftables, iptables,
// macos, windows, or "" (none found). On: it stops what its rules do not
// let in (nil: not known). In: what it does with a new connection no rule
// names. Why: root where its rules need root to read. Ufw: on or off where
// ufw is installed beside whatever is in force.
type fwWall struct {
	Kind     string      `json:"kind,omitempty"`
	On       *bool       `json:"on,omitempty"`
	In       string      `json:"in,omitempty"`
	Why      string      `json:"why,omitempty"`
	Ufw      string      `json:"ufw,omitempty"`
	Block    bool        `json:"block,omitempty"`
	Stealth  bool        `json:"stealth,omitempty"`
	Profiles []fwProfile `json:"profiles,omitempty"`
}

// fwProfile: one of Windows' three networks (domain, private, public).
type fwProfile struct {
	Name   string `json:"name"`
	On     bool   `json:"on"`
	In     string `json:"in,omitempty"`
	Active bool   `json:"active,omitempty"`
}

// fwPort is a port something listens on, on an address another computer
// could reach (not loopback). Bind: all, addr (one address of its own) or
// tailnet. Net, Net6 and Lan: what the rules say of a new connection from the
// internet over IPv4 and IPv6, and from the local network — allow, deny, unk
// — or "" where nothing was read. By: the rule (1-based, in Rules) that
// gives Net, -1 for the default.
type fwPort struct {
	P      int    `json:"p"`
	Proto  string `json:"proto"`
	Bind   string `json:"bind"`
	Prog   string `json:"prog,omitempty"`
	Unit   string `json:"unit,omitempty"`
	User   string `json:"user,omitempty"`
	Image  string `json:"image,omitempty"`
	Docker bool   `json:"docker,omitempty"`
	Net    string `json:"net,omitempty"`
	Net6   string `json:"net6,omitempty"`
	Lan    string `json:"lan,omitempty"`
	By     int    `json:"by,omitempty"`
}

// fwNet is where the computer sits. Cloud: whose machine it is, from its
// firmware. Pub: a public IPv4 address on an interface of its own. Link:
// wifi or wired, for the default route's interface. Tunnel: that interface,
// where it is a tunnel. V6: a global IPv6 address.
type fwNet struct {
	Cloud  string `json:"cloud,omitempty"`
	Pub    bool   `json:"pub,omitempty"`
	Link   string `json:"link,omitempty"`
	Tunnel string `json:"tunnel,omitempty"`
	V6     bool   `json:"v6,omitempty"`
}

// fwCheck is the check from the internet. At, V4, V6, Err6 and NAT are the
// last one that finished (At 0: none has); State and Err the latest try —
// done, running, or failed (Err: tunnel, relay, route, limit, unsigned,
// offline, none) — and Tried when it began. NAT: the IPv4 address the relay
// saw is not one of this computer's own.
type fwCheck struct {
	At    int64    `json:"at"`
	State string   `json:"state"`
	Err   string   `json:"err,omitempty"`
	Tried int64    `json:"tried,omitempty"`
	V4    *fwTried `json:"v4,omitempty"`
	V6    *fwTried `json:"v6,omitempty"`
	Err6  string   `json:"err6,omitempty"`
	NAT   *bool    `json:"nat,omitempty"`
}

type fwTried struct {
	Open []int `json:"open"`
	Shut []int `json:"shut"`
	Unk  []int `json:"unk,omitempty"`
}

// fwReading is what a system's reader found (firewall_<os>.go): the body's
// wall, rules, ports and place, and what is needed to evaluate them.
type fwReading struct {
	body fwBody
	// eval: the rules' verdict for a made-up connection and the rule that
	// gave it (1-based in body.Rules, -1 the default, 0 none listed); nil
	// where the rules were not read.
	eval func(p fwPacket) (string, int)
	// in: the default route's interface; own4, own6: this computer's
	// address on it; lan4: its local network, where that is private.
	in         string
	own4, own6 netip.Addr
	lan4       netip.Prefix
	// docker: what Docker publishes ("tcp/5432"), which passes by the
	// INPUT rules; dockerUser: DOCKER-USER holds rules that may stop it.
	docker     map[string]bool
	dockerUser bool
}

var (
	fwCache struct {
		sync.Mutex
		at   time.Time
		body *fwBody
	}
	fwLast struct {
		sync.Mutex
		check *fwCheck
		ports []int
		at    time.Time
		load  sync.Once
	}
	fwRunning atomic.Bool
	fwRelayAt atomic.Pointer[fwRelayRef]
)

type fwRelayRef struct {
	base string
	tok  *tokenBox
}

// firewallRelay notes the relay and the token the push uses, for a check.
func firewallRelay(base string, tok *tokenBox) {
	fwRelayAt.Store(&fwRelayRef{base: base, tok: tok})
}

func firewallSupported() bool {
	return fwSupported && !onAndroid()
}

/* ── the frame ── */

// firewallView answers GET /v1/firewall: this computer's firewall, to a
// browser on the allowlist.
func (h *directHandler) firewallView(w http.ResponseWriter, r *http.Request) {
	if !peerListed(r) || !firewallSupported() {
		h.refuse(w, http.StatusForbidden, "not-allowed")
		return
	}
	if r.Method != http.MethodGet {
		h.refuse(w, http.StatusMethodNotAllowed, "unknown-frame")
		return
	}
	b := firewallNow(r.Context(), r.URL.Query().Get("fresh") == "1")
	f, err := transport.New(transport.TypeFirewall, agentID(), r.Header.Get("X-Request-Id"), b)
	var out []byte
	if err == nil {
		out, err = transport.Encode(f)
	}
	if err != nil {
		h.refuse(w, http.StatusInternalServerError, "unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(out)
}

// firewallCheckStart answers POST /v1/firewall/check: the check starts, and
// the page reads its progress and result in the frame.
func (h *directHandler) firewallCheckStart(w http.ResponseWriter, r *http.Request) {
	if !peerListed(r) || !firewallSupported() {
		h.refuse(w, http.StatusForbidden, "not-allowed")
		return
	}
	if r.Method != http.MethodPost {
		h.refuse(w, http.StatusMethodNotAllowed, "unknown-frame")
		return
	}
	io.Copy(io.Discard, io.LimitReader(r.Body, 4<<10))
	switch firewallCheck() {
	case "busy":
		h.refuse(w, http.StatusConflict, "busy")
		return
	case "soon":
		h.refuse(w, http.StatusTooManyRequests, "soon")
		return
	}
	b := firewallNow(r.Context(), false)
	f, err := transport.New(transport.TypeFirewall, agentID(), r.Header.Get("X-Request-Id"), b)
	var out []byte
	if err == nil {
		out, err = transport.Encode(f)
	}
	if err != nil {
		h.refuse(w, http.StatusInternalServerError, "unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(out)
}

// firewallNow is the body, read again at most every fwTTL (fresh: now).
func firewallNow(ctx context.Context, fresh bool) fwBody {
	fwCache.Lock()
	defer fwCache.Unlock()
	if !fresh && fwCache.body != nil && time.Since(fwCache.at) < fwTTL {
		b := *fwCache.body
		b.Check = fwLastCheck()
		return b
	}
	ctx, cancel := context.WithTimeout(ctx, fwReadTime)
	defer cancel()
	rd := fwRead(ctx)
	fwVerdicts(rd)
	b := rd.body
	b.V, b.OS, b.At = 1, runtime.GOOS, time.Now().Unix()
	if b.Ports == nil {
		b.Ports = []fwPort{}
	}
	fwCache.body, fwCache.at = &b, time.Now()
	fwLast.Lock()
	fwLast.ports = fwCheckPorts(b.Ports)
	fwLast.Unlock()
	out := b
	out.Check = fwLastCheck()
	return out
}

/* ── verdicts ── */

var (
	fwNetSrc4 = netip.MustParseAddr("198.51.100.7")
	fwNetSrc6 = netip.MustParseAddr("2001:db8::7")
	fwDst4    = netip.MustParseAddr("192.0.2.10")
	fwDst6    = netip.MustParseAddr("2001:db8::10")
)

func fwPacketFrom(rd *fwReading, v6 bool, src netip.Addr, proto string, port int) fwPacket {
	dst := rd.own4
	if v6 {
		dst = rd.own6
	}
	if !dst.IsValid() {
		dst = fwDst4
		if v6 {
			dst = fwDst6
		}
	}
	return fwPacket{v6: v6, proto: proto, src: src, dst: dst, in: rd.in, sport: 40001, dport: port}
}

// fwLanSrc is another computer on this one's local network, where it has
// one.
func fwLanSrc(rd *fwReading) (netip.Addr, bool) {
	if !rd.lan4.IsValid() || !rd.own4.IsValid() {
		return netip.Addr{}, false
	}
	a := rd.lan4.Masked().Addr()
	for i := 0; i < 77; i++ {
		a = a.Next()
	}
	if !rd.lan4.Contains(a) || a == rd.own4 {
		a = rd.lan4.Masked().Addr().Next()
		if a == rd.own4 {
			a = a.Next()
		}
	}
	return a, rd.lan4.Contains(a)
}

// fwVerdicts gives each port what the rules say of it, and the wall
// whether it stops what they do not let in.
func fwVerdicts(rd *fwReading) {
	b := &rd.body
	lan, hasLan := fwLanSrc(rd)
	for i := range b.Ports {
		p := &b.Ports[i]
		if p.Bind == "tailnet" {
			continue
		}
		if rd.docker[p.Proto+"/"+strconv.Itoa(p.P)] {
			p.Docker = true
		}
		if p.Docker && b.Wall.Kind != "macos" && b.Wall.Kind != "windows" {
			// Published through Docker's own rules, past INPUT's.
			v := fwAllow
			if rd.dockerUser {
				v = fwUnk
			}
			p.Net, p.Lan = v, v
			if b.Net.V6 {
				p.Net6 = v
			}
			continue
		}
		if rd.eval == nil {
			continue
		}
		p.Net, p.By = rd.eval(fwPacketFrom(rd, false, fwNetSrc4, p.Proto, p.P))
		if b.Net.V6 {
			p.Net6, _ = rd.eval(fwPacketFrom(rd, true, fwNetSrc6, p.Proto, p.P))
		}
		if hasLan {
			p.Lan, _ = rd.eval(fwPacketFrom(rd, false, lan, p.Proto, p.P))
		}
	}
	if rd.dockerUser {
		b.Docker = "user"
	}
	if b.Wall.On == nil && rd.eval != nil {
		// A port nothing names: what the wall does with it is whether it
		// is up at all.
		v, _ := rd.eval(fwPacketFrom(rd, false, fwNetSrc4, "tcp", 47321))
		switch v {
		case fwDeny:
			on := true
			b.Wall.On = &on
		case fwAllow:
			off := false
			b.Wall.On = &off
		}
	}
}

/* ── listening ports ── */

// fwSock is one listening socket as a reader found it.
type fwSock struct {
	proto string
	addr  netip.Addr
	port  int
	prog  string
	unit  string
	user  string
	image string
	dock  bool
}

// fwBind: where a socket listens — all, addr, tailnet — or "" for loopback.
func fwBind(a netip.Addr) string {
	a = a.Unmap()
	switch {
	case !a.IsValid() || a.IsUnspecified():
		return "all"
	case a.IsLoopback():
		return ""
	case fwTailnet4.Contains(a) || fwTailnet6.Contains(a):
		return "tailnet"
	}
	return "addr"
}

// fwPorts folds sockets into the body's ports: one per protocol and port,
// the widest bind kept, loopback left out, at most fwPortsMax.
func fwPorts(socks []fwSock) ([]fwPort, bool) {
	rank := map[string]int{"tailnet": 1, "addr": 2, "all": 3}
	by := map[string]int{}
	var out []fwPort
	for _, s := range socks {
		bind := fwBind(s.addr)
		if bind == "" || s.port <= 0 {
			continue
		}
		k := s.proto + "/" + strconv.Itoa(s.port)
		if i, ok := by[k]; ok {
			p := &out[i]
			if rank[bind] > rank[p.Bind] {
				p.Bind = bind
			}
			if p.Prog == "" {
				p.Prog = s.prog
			}
			if p.Unit == "" {
				p.Unit = s.unit
			}
			if p.User == "" {
				p.User = s.user
			}
			if p.Image == "" {
				p.Image = s.image
			}
			p.Docker = p.Docker || s.dock
			continue
		}
		by[k] = len(out)
		out = append(out, fwPort{P: s.port, Proto: s.proto, Bind: bind, Prog: fwClip(s.prog, 64), Unit: fwClip(s.unit, 80), User: fwClip(s.user, 32), Image: fwClip(s.image, 80), Docker: s.dock})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Proto != out[j].Proto {
			return out[i].Proto == "tcp"
		}
		return out[i].P < out[j].P
	})
	cut := false
	if len(out) > fwPortsMax {
		out, cut = out[:fwPortsMax], true
	}
	return out, cut
}

func fwClip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = s[:n]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

/* ── the check from the internet ── */

// fwCheckPorts is what a check tries: the TCP ports others could reach,
// those a firewall lets in first, never 25 (the relay may not connect to
// it), at most fwCheckMax.
func fwCheckPorts(ports []fwPort) []int {
	var first, rest []int
	for _, p := range ports {
		if p.Proto != "tcp" || p.Bind == "tailnet" || p.P == 25 {
			continue
		}
		if p.Net == fwAllow || p.Net6 == fwAllow || p.Docker {
			first = append(first, p.P)
		} else {
			rest = append(rest, p.P)
		}
	}
	out := append(first, rest...)
	if len(out) > fwCheckMax {
		out = out[:fwCheckMax]
	}
	sort.Ints(out)
	return out
}

func fwCheckPath() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, fwCheckFile)
}

// fwLastCheck is the last check, read from the config directory once.
func fwLastCheck() *fwCheck {
	fwLast.load.Do(func() {
		p := fwCheckPath()
		if p == "" {
			return
		}
		raw, err := os.ReadFile(p)
		if err != nil || len(raw) > 64<<10 {
			return
		}
		var c fwCheck
		if json.Unmarshal(raw, &c) == nil && c.At > 0 && c.State == "done" {
			fwLast.Lock()
			if fwLast.check == nil {
				fwLast.check = &c
			}
			fwLast.Unlock()
		}
	})
	fwLast.Lock()
	defer fwLast.Unlock()
	if fwLast.check == nil {
		return nil
	}
	c := *fwLast.check
	return &c
}

func fwKeep(c *fwCheck) {
	fwLast.Lock()
	fwLast.check = c
	fwLast.Unlock()
	if c.State != "done" {
		return
	}
	p := fwCheckPath()
	if p == "" {
		return
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		os.Rename(tmp, p)
	}
}

// firewallCheck starts a check: "" (started), busy (one is running), soon
// (one ended moments ago).
func firewallCheck() string {
	if !fwRunning.CompareAndSwap(false, true) {
		return "busy"
	}
	fwLast.Lock()
	if !fwLast.at.IsZero() && time.Since(fwLast.at) < fwCheckGap {
		fwLast.Unlock()
		fwRunning.Store(false)
		return "soon"
	}
	fwLast.at = time.Now()
	fwLast.Unlock()
	fwLast.Lock()
	prev := fwLast.check
	run := &fwCheck{}
	if prev != nil {
		*run = *prev
	}
	run.State, run.Err, run.Tried = "running", "", time.Now().Unix()
	fwLast.check = run
	fwLast.Unlock()
	go func() {
		defer fwRunning.Store(false)
		c := fwCheckRun(prev)
		fwLast.Lock()
		fwLast.at = time.Now()
		fwLast.Unlock()
		fwKeep(c)
	}()
	return ""
}

// fwCheckRun runs a check. A failed one keeps the last finished one's
// results beside its reason.
func fwCheckRun(prev *fwCheck) *fwCheck {
	ctx, cancel := context.WithTimeout(context.Background(), fwCheckTime)
	defer cancel()
	tried := time.Now().Unix()
	fail := func(why string) *fwCheck {
		out := &fwCheck{}
		if prev != nil && prev.At > 0 {
			*out = *prev
		}
		out.State, out.Err, out.Tried = "failed", why, tried
		return out
	}
	b := firewallNow(ctx, true)
	if b.Net.Tunnel != "" {
		return fail("tunnel")
	}
	fwLast.Lock()
	ports := append([]int(nil), fwLast.ports...)
	fwLast.Unlock()
	if len(ports) == 0 {
		return fail("none")
	}
	ref := fwRelayAt.Load()
	if ref == nil || ref.base == "" {
		return fail("offline")
	}
	t4, ip4, err := fwProbe(ctx, ref, "tcp4", ports)
	if err != nil {
		return fail(fwErrWord(err))
	}
	out := &fwCheck{State: "done", Tried: tried, V4: t4}
	if own := fwOwnAddrs(); ip4.IsValid() {
		nat := true
		for _, a := range own {
			if a == ip4 {
				nat = false
			}
		}
		out.NAT = &nat
	}
	if b.Net.V6 {
		t6, _, err := fwProbe(ctx, ref, "tcp6", ports)
		if err != nil {
			out.Err6 = fwErrWord(err)
		} else {
			out.V6 = t6
		}
	}
	out.At = time.Now().Unix()
	return out
}

var (
	errFwLimit    = errors.New("limit")
	errFwUnsigned = errors.New("unsigned")
	errFwRoute    = errors.New("route")
)

func fwErrWord(err error) string {
	switch {
	case errors.Is(err, errFwLimit):
		return "limit"
	case errors.Is(err, errFwUnsigned):
		return "unsigned"
	case errors.Is(err, errFwRoute):
		return "route"
	}
	return "relay"
}

// fwProbe asks the relay to try ports from outside over one family: what
// answered, and the address it saw.
func fwProbe(ctx context.Context, ref *fwRelayRef, network string, ports []int) (*fwTried, netip.Addr, error) {
	body, err := json.Marshal(struct {
		Ports []int `json:"ports"`
	}{ports})
	if err != nil {
		return nil, netip.Addr{}, err
	}
	agent := agentID()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(ref.base, "/")+"/probe?agent="+agent, bytes.NewReader(body))
	if err != nil {
		return nil, netip.Addr{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+ref.tok.get())
	req.Header.Set("User-Agent", "subnsub-helper")
	relaySign(req, agent, body)
	tr := relayTransport()
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr.DialContext = func(ctx context.Context, _ string, addr string) (net.Conn, error) {
		c, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, errors.Join(errFwRoute, err)
		}
		return c, nil
	}
	tr.Proxy = nil
	client := &http.Client{
		Timeout:   fwCheckTime,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer tr.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, errFwRoute) {
			return nil, netip.Addr{}, errFwRoute
		}
		return nil, netip.Addr{}, err
	}
	defer resp.Body.Close()
	noteRelayDate(resp.Header)
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests:
		return nil, netip.Addr{}, errFwLimit
	case http.StatusUnauthorized, 423:
		return nil, netip.Addr{}, errFwUnsigned
	default:
		return nil, netip.Addr{}, errors.New("relay " + strconv.Itoa(resp.StatusCode))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	if err != nil {
		return nil, netip.Addr{}, err
	}
	var ans struct {
		IP    string            `json:"ip"`
		Ports map[string]string `json:"ports"`
	}
	if err := json.Unmarshal(raw, &ans); err != nil {
		return nil, netip.Addr{}, err
	}
	asked := map[int]bool{}
	for _, p := range ports {
		asked[p] = true
	}
	t := &fwTried{Open: []int{}, Shut: []int{}}
	for k, v := range ans.Ports {
		p, err := strconv.Atoi(k)
		if err != nil || !asked[p] {
			continue
		}
		switch v {
		case "open":
			t.Open = append(t.Open, p)
		case "shut":
			t.Shut = append(t.Shut, p)
		default:
			t.Unk = append(t.Unk, p)
		}
		delete(asked, p)
	}
	for p := range asked {
		t.Unk = append(t.Unk, p)
	}
	sort.Ints(t.Open)
	sort.Ints(t.Shut)
	sort.Ints(t.Unk)
	ip, _ := netip.ParseAddr(ans.IP)
	return t, ip.Unmap(), nil
}

// fwOwnAddrs: every address on this computer's interfaces.
func fwOwnAddrs() []netip.Addr {
	var out []netip.Addr
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, f := range ifs {
		addrs, err := f.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					out = append(out, ip.Unmap())
				}
			}
		}
	}
	return out
}

// fwIfaceNet is the address and network of an interface by name: the first
// IPv4 one, and the first global IPv6.
func fwIfaceNet(name string) (own4 netip.Addr, lan4 netip.Prefix, own6 netip.Addr) {
	f, err := net.InterfaceByName(name)
	if err != nil {
		return
	}
	addrs, err := f.Addrs()
	if err != nil {
		return
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		ones, _ := n.Mask.Size()
		switch {
		case ip.Is4() && !own4.IsValid():
			own4 = ip
			if p, err := ip.Prefix(ones); err == nil && ip.IsPrivate() {
				lan4 = p
			}
		case ip.Is6() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !own6.IsValid():
			own6 = ip
		}
	}
	return
}

// fwGlobal6: some interface has a global IPv6 address (not a tunnel's).
func fwGlobal6() bool {
	for _, a := range fwOwnAddrs() {
		if a.Is6() && a.IsGlobalUnicast() && !a.IsPrivate() && !fwTailnet6.Contains(a) {
			return true
		}
	}
	return false
}

// fwPublic4: some interface has a public IPv4 address of its own.
func fwPublic4() bool {
	for _, a := range fwOwnAddrs() {
		if a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate() && !fwTailnet4.Contains(a) && !netip.MustParsePrefix("100.64.0.0/10").Contains(a) {
			return true
		}
	}
	return false
}

// fwTunnelName: a default route's interface that is a tunnel — its far end,
// not this computer, would be what the internet reaches.
func fwTunnelName(name string) bool {
	n := strings.ToLower(name)
	for _, p := range []string{"tun", "tap", "wg", "tailscale", "utun", "zt", "nordlynx", "proton", "mullvad", "warp", "cloudflarewarp", "ipsec", "vti", "gpd"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// fwAnyAddr reads an address as netstat and the port tables write it: "*"
// or "" for every address, a zone after "%" dropped.
func fwAnyAddr(s string) netip.Addr {
	if s == "*" || s == "" {
		return netip.IPv4Unspecified()
	}
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return netip.IPv4Unspecified()
	}
	return a.Unmap()
}

// runFirewallCLI prints what a page would read: the body, as JSON.
func runFirewallCLI(args []string) int {
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
		os.Stdout.WriteString("Usage: subnsub-helper firewall\nPrints what the Security page reads of this computer's firewall and listening ports, as JSON.\n")
		return 0
	}
	if !firewallSupported() {
		os.Stderr.WriteString("The helper does not read this system's firewall.\n")
		return 1
	}
	b := firewallNow(context.Background(), true)
	out, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		os.Stderr.WriteString(err.Error() + "\n")
		return 1
	}
	os.Stdout.Write(append(out, '\n'))
	return 0
}
