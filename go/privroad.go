package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"subnsubmonitor/transport"
)

// ── the other private networks ─────────────────────────────────────────
//
// The tailnet's road (tailnet.go) on the other private networks a machine may
// be on: EasyTier, ZeroTier and NetBird. An address counts only when that
// network's own program on this machine says it is its own, never by its look:
// they all give out addresses from ranges others use too (NetBird from
// Tailscale's 100.64/10, ZeroTier and EasyTier from 10/8 and the like). On each
// such address the same door answers as on the tailnet, a sealed session held
// to the machine's key, so the network underneath is trusted with nothing, and
// the hello names the roads (Roads) for a browser on the same network to come
// by. What only Tailscale's road does stays there: the files a primary hosts
// (host.go), put between Macs (put_tailnet.go), tailscale ping (tsping.go).
// Which way the bytes go, direct or through the network's relay, is the
// network's own account of the browser's machine (privPath, /v1/roadpath).

const (
	netTailnet  = "tailnet"
	netEasyTier = "easytier"
	netZeroTier = "zerotier"
	netNetBird  = "netbird"
	// Addresses on one network (a machine on several ZeroTier networks), and
	// on all of them together.
	privPerNet = 4
	privMax    = 8
	// How long one question to a network's program may take.
	privAskWait = 5 * time.Second
	// A network's account of its peers, kept for the pages that ask every
	// few seconds while a window is open.
	privPeersKeep = 4 * time.Second
)

// privLocal is what a browser's local network access covers (Chrome: the
// private ranges, link-local and 100.64/10): the only addresses a page on
// the Dashboard may reach over plain http.
var privLocal = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
}

func privInLocal(a netip.Addr) bool {
	if !a.Is4() {
		return false
	}
	for _, p := range privLocal {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

type privNet struct {
	name string
	// own: this machine's addresses on the network, as its program says
	// (ifs: the interfaces' addresses, for a network whose program cannot
	// be asked). Nothing when it is not here, not up, or did not answer.
	own func(ctx context.Context, ifs []privIfAddr) []netip.Addr
	// path: the way to the machine at from, as the program sees it, on the
	// network holding to (the address the request came to).
	path func(ctx context.Context, from, to netip.Addr) privPath
}

var privNets = []privNet{
	{netEasyTier, easytierOwn, easytierPath},
	{netZeroTier, zerotierOwn, zerotierPath},
	{netNetBird, netbirdOwn, netbirdPath},
}

func privNetNamed(name string) (privNet, bool) {
	for _, n := range privNets {
		if n.name == name {
			return n, true
		}
	}
	return privNet{}, false
}

// privPath is /v1/roadpath's answer: direct or through the network's relay,
// and the round trip the network measured, when it did (0: not known). Why,
// when the way is not known: "unknown" (the network did not say), "absent"
// (its program could not be asked), "local" (the browser is on this machine).
type privPath struct {
	OK  bool    `json:"ok"`
	Net string  `json:"net"`
	Via string  `json:"via,omitempty"`
	MS  float64 `json:"ms,omitempty"`
	Why string  `json:"why,omitempty"`
}

func privVia(via string, ms float64) privPath {
	p := privPath{OK: true, Via: via}
	if ms > 0 && ms < 600000 {
		p.MS = float64(int64(ms*10+0.5)) / 10
	}
	return p
}

func privOff() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("MON_PRIVATE_ROADS"))) {
	case "off", "0", "false", "no":
		return true
	}
	return false
}

// ── this machine's interfaces ──────────────────────────────────────────

type privIfAddr struct {
	iface string
	addr  netip.Addr
}

// privIfAddrs lists the IPv4 addresses on the interfaces that are up.
var privIfAddrs = func() []privIfAddr {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []privIfAddr
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok && ip.Unmap().Is4() {
				out = append(out, privIfAddr{iface: i.Name, addr: ip.Unmap()})
			}
		}
	}
	return out
}

// privUsable keeps what a browser could come to: IPv4 in the local ranges, on
// an interface that is up, not the tailnet's road, once each, privPerNet at
// most.
func privUsable(addrs []netip.Addr, ifs []privIfAddr, tailnetIP string) []netip.Addr {
	on := map[netip.Addr]bool{}
	for _, i := range ifs {
		on[i.addr] = true
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if !privInLocal(a) || !on[a] || seen[a] || a.String() == tailnetIP {
			continue
		}
		seen[a] = true
		out = append(out, a)
		if len(out) == privPerNet {
			break
		}
	}
	return out
}

// privAddrOf reads an address that may carry its prefix length.
func privAddrOf(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().Unmap(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap(), true
	}
	return netip.Addr{}, false
}

// ── running a network's program ────────────────────────────────────────

// privFind is the first of a program's usual places that holds it, then the
// PATH, or "" where it is not installed.
var privFind = func(name string, places []string) string {
	for _, p := range places {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

// privRun runs a network's command line for its answer on stdout.
var privRun = func(ctx context.Context, bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, privAskWait)
	defer cancel()
	cmd := privCommand(ctx, bin, args...)
	cmd.Stdin = nil
	cmd.Stderr = nil
	cmd.WaitDelay = time.Second
	return cmd.Output()
}

// privCache keeps one network's account for privPeersKeep, so a page asking
// every few seconds asks the program once in that time.
type privCache[T any] struct {
	mu  sync.Mutex
	at  time.Time
	val T
	ok  bool
}

func (c *privCache[T]) get(ctx context.Context, ask func(context.Context) (T, bool)) (T, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && time.Since(c.at) < privPeersKeep {
		return c.val, c.ok
	}
	c.val, c.ok = ask(ctx)
	c.at = time.Now()
	return c.val, c.ok
}

// ── the roads ──────────────────────────────────────────────────────────

type roadNetKey struct{}

// sealedRoadNet names the road a request came in on: "tailnet", "easytier",
// "zerotier", "netbird", or "" for the tunnel.
func sealedRoadNet(r *http.Request) string {
	v, _ := r.Context().Value(tailnetCtxKey{}).(string)
	return v
}

// listenerNet is the network whose listener a request reached (the tailnet's
// own sets none).
func listenerNet(ctx context.Context) string {
	if v, _ := ctx.Value(roadNetKey{}).(string); v != "" {
		return v
	}
	return netTailnet
}

var privRoads atomic.Pointer[[]transport.PrivateRoad]

// privRoadsNow is what the hello says of these roads.
func privRoadsNow() []transport.PrivateRoad {
	if p := privRoads.Load(); p != nil {
		return *p
	}
	return nil
}

type privListener struct {
	net  string
	ip   netip.Addr
	port int
	srv  *http.Server
}

func privKey(net string, ip netip.Addr) string { return net + "|" + ip.String() }

// privWanted asks each network for this machine's addresses on it.
func privWanted(ctx context.Context) map[string]privListener {
	want := map[string]privListener{}
	if len(loadAllowedClients()) == 0 {
		return want
	}
	ifs := privIfAddrs()
	tnIP := ""
	if t := tailnetRoadNow(); t != nil {
		tnIP = t.IP
	}
	n := 0
	for _, pn := range privNets {
		if ctx.Err() != nil {
			break
		}
		for _, a := range privUsable(pn.own(ctx, ifs), ifs, tnIP) {
			if n == privMax {
				break
			}
			want[privKey(pn.name, a)] = privListener{net: pn.name, ip: a}
			n++
		}
	}
	return want
}

func runPrivRoads(ctx context.Context) {
	if tailnetOff() || privOff() {
		return
	}
	tailnetHandlerInit()
	live := map[string]*privListener{}
	ports := map[string]int{}
	warned := map[string]string{} // the last failure said for each road
	fails := 0                    // checks in a row with a road that did not open
	defer func() {
		privRoads.Store(nil)
		for _, l := range live {
			l.srv.Close()
		}
	}()
	for {
		want := privWanted(ctx)
		for k, l := range live {
			if _, ok := want[k]; !ok {
				l.srv.Close()
				delete(live, k)
				warnf("%s: off %s", l.net, l.ip)
			}
		}
		for k := range warned {
			if _, ok := want[k]; !ok {
				delete(warned, k)
			}
		}
		failed := false
		for k, w := range want {
			if live[k] != nil {
				continue
			}
			l, err := privListen(w.net, w.ip, ports[k])
			if err != nil {
				failed = true
				if warned[k] != err.Error() {
					warnf("%s: could not listen on %s: %v", w.net, w.ip, err)
					warned[k] = err.Error()
				}
				continue
			}
			delete(warned, k)
			live[k] = l
			ports[k] = l.port
		}
		if failed {
			fails++
		} else {
			fails = 0
		}
		roads := make([]transport.PrivateRoad, 0, len(live))
		for _, l := range live {
			if t := tailnetRoadFor("", l.ip.String(), l.port); t != nil {
				roads = append(roads, transport.PrivateRoad{Net: l.net, IP: t.IP, Port: t.Port, Key: t.Key})
			}
		}
		order := map[string]int{}
		for i, pn := range privNets {
			order[pn.name] = i
		}
		sort.Slice(roads, func(i, j int) bool {
			if roads[i].Net != roads[j].Net {
				return order[roads[i].Net] < order[roads[j].Net]
			}
			return roads[i].IP < roads[j].IP
		})
		if len(roads) == 0 {
			privRoads.Store(nil)
		} else {
			privRoads.Store(&roads)
		}
		if !sleepCtx(ctx, privWait(fails)) {
			return
		}
	}
}

// privRetry: how soon a road that did not open is tried again, before the
// minute's check takes over. A network's program can report an address
// before the system lets anything listen on it: Windows holds a new address
// back while it checks that no other machine has it ("The requested address
// is not valid in its context"), which kept a ZeroTier road shut until the
// next minute.
var privRetry = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second}

// privWait is the pause after a check, the fails-th in a row with a road
// that did not open.
func privWait(fails int) time.Duration {
	if fails <= 0 || fails > len(privRetry) {
		return tailnetPoll
	}
	return privRetry[fails-1]
}

// privListen opens one road's port: the tailnet's, else the one it had,
// else any, since the hello says which.
func privListen(name string, ip netip.Addr, had int) (*privListener, error) {
	tries := []int{tailnetPort, 0}
	if had != 0 && had != tailnetPort {
		tries = []int{had, tailnetPort, 0}
	}
	var ln net.Listener
	var err error
	for _, p := range tries {
		if ln, err = net.Listen("tcp4", net.JoinHostPort(ip.String(), strconv.Itoa(p))); err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Handler:           tailnetServe,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    8 << 10,
		BaseContext: func(net.Listener) context.Context {
			return context.WithValue(context.Background(), roadNetKey{}, name)
		},
	}
	go srv.Serve(ln)
	port := ln.Addr().(*net.TCPAddr).Port
	warnf("%s: answering on %s:%d", name, ip, port)
	return &privListener{net: name, ip: ip, port: port, srv: srv}, nil
}

// roadPath answers GET /v1/roadpath on another network's road: the way to
// the machine the request came from, for a browser on the allowlist.
func (h *directHandler) roadPath(w http.ResponseWriter, r *http.Request) {
	pn, ok := privNetNamed(sealedRoadNet(r))
	if !ok {
		h.refuse(w, http.StatusNotFound, "not-private-road")
		return
	}
	k, ok := transport.PeerFromContext(r.Context())
	listed := false
	if ok {
		for _, a := range loadAllowedClients() {
			if a == k {
				listed = true
				break
			}
		}
	}
	if !listed {
		h.refuse(w, http.StatusForbidden, "not-allowed")
		return
	}
	var out privPath
	from, ok := remoteAddrOf(r)
	to, ok2 := localAddrOf(r)
	switch {
	case !ok:
		out = privPath{Why: "unknown"}
	case privIsMine(from):
		out = privPath{Why: "local"}
	case !ok2:
		out = privPath{Why: "unknown"}
	default:
		ctx, cancel := context.WithTimeout(r.Context(), privAskWait)
		out = pn.path(ctx, from, to)
		cancel()
	}
	out.Net = pn.name
	b, err := json.Marshal(out)
	if err != nil {
		h.refuse(w, http.StatusInternalServerError, "unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}

func remoteAddrOf(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// localAddrOf is the address the request came to.
func localAddrOf(r *http.Request) (netip.Addr, bool) {
	la, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if la == nil {
		return netip.Addr{}, false
	}
	ap, err := netip.ParseAddrPort(la.String())
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// privIsMine: the browser is on this machine.
var privIsMine = func(a netip.Addr) bool {
	for _, i := range privIfAddrs() {
		if i.addr == a {
			return true
		}
	}
	return false
}
