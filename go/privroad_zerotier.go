package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// ── ZeroTier ───────────────────────────────────────────────────────────
//
// Asked through zerotier-one's own API on this machine (127.0.0.1:9993, or
// the port in zerotier-one.port). It takes the service's key, authtoken.secret,
// which the service keeps for root alone; ZeroTier's own app copies it into
// the user's folder on macOS and Windows, and on Linux the user copies it to
// ~/.zeroTierOneAuthToken as ZeroTier's documentation says. With the key,
// /network names each network's addresses and /peer how each peer is reached.
// Without it, an address on an interface only ZeroTier makes (feth on macOS,
// zt… on Linux, "ZeroTier One [network]" on Windows) is this machine's, and
// which way the bytes go is not known.
//
// A peer is named in /peer by its ZeroTier address, a browser's machine by its
// IP: the two meet in the MAC address ZeroTier gives every member, which is
// the member's ZeroTier address under the network's id (MAC.hpp, toAddress),
// read from this machine's ARP table.
//
// The key goes only to the service: on Linux to the port's listener when it
// belongs to the user the service's folder belongs to (or root), as
// /proc/net/tcp says; elsewhere only to the port the service wrote down, as
// ZeroTier's own app does every second, and only a key from the user's own
// folder, which the user can read anyway. Never through a redirect.

const zerotierPort = 9993

var zerotierIfRe = map[string]*regexp.Regexp{
	"darwin":  regexp.MustCompile(`^feth[0-9]+$`),
	"linux":   regexp.MustCompile(`^zt[0-9a-z]{8}$`),
	"windows": regexp.MustCompile(`^ZeroTier One \[[0-9a-f]{16}\]`),
}

// zerotierHome is where the service keeps its files.
func zerotierHome() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/ZeroTier/One"
	case "windows":
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "ZeroTier", "One")
	}
	return "/var/lib/zerotier-one"
}

// zerotierTokenPlaces: the user's copies first, then on Linux the service's
// own, which only root can read (its listener is checked there).
func zerotierTokenPlaces() []string {
	var out []string
	if home, err := os.UserHomeDir(); err == nil {
		switch runtime.GOOS {
		case "darwin":
			out = append(out,
				filepath.Join(home, "Library", "Application Support", "ZeroTier", "One", "authtoken.secret"),
				filepath.Join(home, "Library", "Application Support", "ZeroTier", "authtoken.secret"))
		case "windows":
			out = append(out,
				filepath.Join(home, "AppData", "Local", "ZeroTier", "One", "authtoken.secret"),
				filepath.Join(home, "AppData", "Local", "ZeroTier", "authtoken.secret"))
		}
		out = append(out, filepath.Join(home, ".zeroTierOneAuthToken"))
	}
	if runtime.GOOS == "linux" {
		out = append(out, filepath.Join(zerotierHome(), "authtoken.secret"))
	}
	return out
}

var zerotierToken = func() string {
	for _, p := range zerotierTokenPlaces() {
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 256 {
			continue
		}
		if t := strings.TrimSpace(string(b)); t != "" {
			return t
		}
	}
	return ""
}

// zerotierPortNow is the port the service wrote down, and whether it did.
func zerotierPortNow() (int, bool) {
	if b, err := os.ReadFile(filepath.Join(zerotierHome(), "zerotier-one.port")); err == nil {
		if p, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && p > 0 && p < 65536 {
			return p, true
		}
	}
	return zerotierPort, false
}

// zerotierInstalled: the service's folder is there.
var zerotierInstalled = func() bool {
	st, err := os.Stat(zerotierHome())
	return err == nil && st.IsDir()
}

// zerotierAPI asks the service with its key: the body of a 200, or ok false.
var zerotierAPI = func(ctx context.Context, path string) ([]byte, bool) {
	tok := zerotierToken()
	if tok == "" {
		return nil, false
	}
	port, written := zerotierPortNow()
	if runtime.GOOS == "linux" {
		if !zerotierListenerOK(port) {
			return nil, false
		}
	} else if !written {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, privAskWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:"+strconv.Itoa(port)+path, nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("X-ZT1-Auth", tok)
	resp, err := (&http.Client{
		Transport:     &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}).Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return nil, false
	}
	return b, true
}

type ztNetwork struct {
	ID       string   `json:"id"`
	Status   string   `json:"status"`
	Assigned []string `json:"assignedAddresses"`
	Device   string   `json:"portDeviceName"`
}

func zerotierNetworks(ctx context.Context) ([]ztNetwork, bool) {
	b, ok := zerotierAPI(ctx, "/network")
	if !ok {
		return nil, false
	}
	var nets []ztNetwork
	if json.Unmarshal(b, &nets) != nil {
		return nil, false
	}
	return nets, true
}

var ztNets privCache[[]ztNetwork]

func zerotierOwn(ctx context.Context, ifs []privIfAddr) []netip.Addr {
	if nets, ok := ztNets.get(ctx, zerotierNetworks); ok {
		var out []netip.Addr
		for _, n := range nets {
			if n.Status != "OK" {
				continue
			}
			for _, s := range n.Assigned {
				if a, ok := privAddrOf(s); ok && a.Is4() {
					out = append(out, a)
				}
			}
		}
		return out
	}
	re := zerotierIfRe[runtime.GOOS]
	if re == nil || !zerotierInstalled() {
		return nil
	}
	var out []netip.Addr
	for _, i := range ifs {
		if re.MatchString(i.iface) {
			out = append(out, i.addr)
		}
	}
	return out
}

type ztPeer struct {
	Address  string `json:"address"`
	Latency  int    `json:"latency"`
	Tunneled bool   `json:"tunneled"`
	Paths    []struct {
		Active  bool `json:"active"`
		Expired bool `json:"expired"`
	} `json:"paths"`
}

// zerotierPath: the network is the one holding the address the browser came
// to (to), and the neighbour is looked up on that network's interface.
func zerotierPath(ctx context.Context, from, to netip.Addr) privPath {
	nets, ok := ztNets.get(ctx, zerotierNetworks)
	if !ok {
		return privPath{Why: "absent"}
	}
	var hit *ztNetwork
	for i, n := range nets {
		for _, s := range n.Assigned {
			if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil && p.Addr().Unmap() == to && p.Masked().Contains(from) {
				hit = &nets[i]
			}
		}
	}
	if hit == nil {
		return privPath{Why: "unknown"}
	}
	nwid, err := strconv.ParseUint(hit.ID, 16, 64)
	if err != nil {
		return privPath{Why: "unknown"}
	}
	mac, ok := privMACOf(ctx, from, hit.Device, to)
	if !ok {
		return privPath{Why: "unknown"}
	}
	zt, ok := ztAddressOf(mac, nwid)
	if !ok {
		return privPath{Why: "unknown"}
	}
	b, ok := zerotierAPI(ctx, "/peer/"+zt)
	if !ok {
		return privPath{Why: "unknown"}
	}
	// An address it does not know is answered with {}.
	var p ztPeer
	if json.Unmarshal(b, &p) != nil || !strings.EqualFold(p.Address, zt) {
		return privPath{Why: "unknown"}
	}
	ms := float64(p.Latency)
	if !p.Tunneled {
		for _, x := range p.Paths {
			if x.Active && !x.Expired {
				return privVia("direct", ms)
			}
		}
	}
	return privVia("relay", ms)
}

// ztListeners is the owners (uid) of the sockets listening on port that a
// connection to 127.0.0.1 could reach, from /proc/net/tcp and tcp6.
func ztListeners(tcp, tcp6 string, port int) []string {
	hexPort := strings.ToUpper(strconv.FormatInt(int64(port), 16))
	hexPort = strings.Repeat("0", 4-len(hexPort)) + hexPort
	var out []string
	for i, table := range []string{tcp, tcp6} {
		for _, line := range strings.Split(table, "\n") {
			f := strings.Fields(line)
			if len(f) < 8 || f[3] != "0A" {
				continue
			}
			host, p, ok := strings.Cut(strings.ToUpper(f[1]), ":")
			if !ok || p != hexPort {
				continue
			}
			reach := false
			if i == 0 {
				reach = host == "0100007F" || host == "00000000"
			} else {
				reach = host == strings.Repeat("0", 32) || host == "0000000000000000FFFF00000100007F"
			}
			if reach {
				out = append(out, f[7])
			}
		}
	}
	return out
}

// ztFirstOctet is the first byte of every member's MAC on network nwid
// (MAC.hpp, firstOctetForNetwork).
func ztFirstOctet(nwid uint64) byte {
	a := byte(nwid&0xfe) | 0x02
	if a == 0x52 {
		return 0x32
	}
	return a
}

// ztAddressOf is the ZeroTier address behind a member's MAC on network nwid
// (MAC.hpp, toAddress), as /peer names it: ten hex digits.
func ztAddressOf(mac net.HardwareAddr, nwid uint64) (string, bool) {
	if len(mac) != 6 || mac[0] != ztFirstOctet(nwid) {
		return "", false
	}
	var m uint64
	for _, b := range mac {
		m = m<<8 | uint64(b)
	}
	a := m & 0xffffffffff
	a ^= ((nwid >> 8) & 0xff) << 32
	a ^= ((nwid >> 16) & 0xff) << 24
	a ^= ((nwid >> 24) & 0xff) << 16
	a ^= ((nwid >> 32) & 0xff) << 8
	a ^= (nwid >> 40) & 0xff
	s := strconv.FormatUint(a, 16)
	return strings.Repeat("0", 10-len(s)) + s, true
}

// privMACOf reads a neighbour's MAC from this machine's ARP table, on the
// interface dev (Windows: the one holding local): Linux's /proc/net/arp,
// macOS's arp -n, Windows's arp -a.
var privMACOf = func(ctx context.Context, ip netip.Addr, dev string, local netip.Addr) (net.HardwareAddr, bool) {
	switch runtime.GOOS {
	case "linux":
		b, err := os.ReadFile("/proc/net/arp")
		if err != nil {
			return nil, false
		}
		return arpLinux(string(b), ip, dev)
	case "darwin":
		b, err := privRun(ctx, "/usr/sbin/arp", "-n", ip.String())
		if err != nil {
			return nil, false
		}
		return arpDarwin(string(b), ip, dev)
	case "windows":
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		b, err := privRun(ctx, filepath.Join(root, "System32", "ARP.EXE"), "-a", ip.String())
		if err != nil {
			return nil, false
		}
		return arpWindows(string(b), ip, local)
	}
	return nil, false
}

// arpLinux: IP address, HW type, Flags, HW address, Mask, Device.
func arpLinux(s string, ip netip.Addr, dev string) (net.HardwareAddr, bool) {
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) >= 6 && f[0] == ip.String() && (dev == "" || f[5] == dev) {
			return arpMAC(f[3])
		}
	}
	return nil, false
}

var arpDarwinRe = regexp.MustCompile(`\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]+) on (\S+)`)

func arpDarwin(s string, ip netip.Addr, dev string) (net.HardwareAddr, bool) {
	for _, m := range arpDarwinRe.FindAllStringSubmatch(s, -1) {
		if m[1] == ip.String() && (dev == "" || m[3] == dev) {
			return arpMAC(m[2])
		}
	}
	return nil, false
}

// arpWindows: a table per interface, under "Interface: <its address> --- 0x…".
func arpWindows(s string, ip, local netip.Addr) (net.HardwareAddr, bool) {
	in := !local.IsValid()
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && strings.HasSuffix(f[0], ":") && strings.Contains(line, "---") {
			in = !local.IsValid() || f[1] == local.String()
			continue
		}
		if in && len(f) >= 2 && f[0] == ip.String() {
			return arpMAC(strings.ReplaceAll(f[1], "-", ":"))
		}
	}
	return nil, false
}

// arpMAC reads a MAC as the tables write it, macOS's dropping leading zeros.
func arpMAC(s string) (net.HardwareAddr, bool) {
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return nil, false
	}
	mac := make(net.HardwareAddr, 6)
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 16, 8)
		if err != nil || p == "" {
			return nil, false
		}
		mac[i] = byte(v)
	}
	if mac.String() == "00:00:00:00:00:00" {
		return nil, false
	}
	return mac, true
}
