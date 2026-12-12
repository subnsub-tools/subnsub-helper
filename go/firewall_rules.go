package main

// firewall_rules.go — what a firewall's own rules say of a connection that
// comes in (firewall.go): iptables-save's text, nft's JSON, ufw's status and
// firewalld's zones, each read the way the system applies it to one made-up
// connection — new, from the internet, the local network or the tailnet, to
// one port. Text in, verdicts out: nothing here runs a program or reads a
// file, so it is tested the same on every system.
//
// WHAT IS NOT KNOWN IS SAID. A match this reader does not understand (an
// ipset, a byte pattern, a module it has no table for) makes the verdict of a
// rule it guards "unk", never a guess either way.

import (
	"encoding/json"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

const (
	fwAllow = "allow"
	fwDeny  = "deny"
	fwUnk   = "unk"
)

// fwPacket is the made-up connection: its family, protocol, source and
// destination, the interface it comes in on, and its ports. Always new.
type fwPacket struct {
	v6    bool
	proto string
	src   netip.Addr
	dst   netip.Addr
	in    string
	sport int
	dport int
}

// fwTri: a condition holds, does not, or is not known.
type fwTri int

const (
	triNo fwTri = iota
	triYes
	triMaybe
)

// fwRule is one rule as a page lists it. From: any, tailnet, lan, spoof (an
// address of the tailnet's that did not come in on it), iface (another
// interface, named in Iface) or addr (Addr as written). Act: allow, deny,
// reject, limit. Port: "22", "8080-8090", "80,443", "" for every port.
// Proto: tcp, udp, "" for both. V: 4 or 6, 0 for both. App: the ufw
// application or firewalld service it names.
type fwRule struct {
	From  string `json:"from"`
	Addr  string `json:"addr,omitempty"`
	Iface string `json:"iface,omitempty"`
	Act   string `json:"act"`
	Port  string `json:"port,omitempty"`
	Proto string `json:"proto,omitempty"`
	V     int    `json:"v,omitempty"`
	App   string `json:"app,omitempty"`
}

const fwRulesMax = 64

type fwRange struct{ lo, hi int }

// fwRanges reads "22", "80,443", "8000:8100" or "8000-8100" (and lists of
// them); ok false where a part is not a port.
func fwRanges(s string) ([]fwRange, bool) {
	var out []fwRange
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, false
		}
		lo, hi := part, part
		if i := strings.IndexAny(part, ":-"); i > 0 {
			lo, hi = part[:i], part[i+1:]
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || a < 0 || b > 65535 || a > b {
			return nil, false
		}
		out = append(out, fwRange{a, b})
	}
	return out, len(out) > 0
}

func fwInRanges(rs []fwRange, p int) bool {
	for _, r := range rs {
		if p >= r.lo && p <= r.hi {
			return true
		}
	}
	return false
}

func fwRangesText(rs []fwRange) string {
	parts := make([]string, 0, len(rs))
	for _, r := range rs {
		if r.lo == r.hi {
			parts = append(parts, strconv.Itoa(r.lo))
		} else {
			parts = append(parts, strconv.Itoa(r.lo)+"-"+strconv.Itoa(r.hi))
		}
	}
	return strings.Join(parts, ",")
}

// fwPrefixes reads "1.2.3.4", "10.0.0.0/8", "10.0.0.0/255.0.0.0" or a comma
// list of them.
func fwPrefixes(s string) ([]netip.Prefix, bool) {
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		p, ok := fwPrefix(part)
		if !ok {
			return nil, false
		}
		out = append(out, p)
	}
	return out, len(out) > 0
}

func fwPrefix(s string) (netip.Prefix, bool) {
	if s == "" {
		return netip.Prefix{}, false
	}
	if i := strings.IndexByte(s, '/'); i > 0 {
		a, err := netip.ParseAddr(s[:i])
		if err != nil {
			return netip.Prefix{}, false
		}
		m := s[i+1:]
		n, err := strconv.Atoi(m)
		if err != nil {
			// a dotted mask
			ma, err := netip.ParseAddr(m)
			if err != nil || !ma.Is4() {
				return netip.Prefix{}, false
			}
			b := ma.As4()
			v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
			n = 0
			for v&0x80000000 != 0 {
				n++
				v <<= 1
			}
			if v != 0 {
				return netip.Prefix{}, false
			}
		}
		p, err := a.Unmap().Prefix(n)
		return p, err == nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

func fwPrefixesHave(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

var (
	fwTailnet4 = netip.MustParsePrefix("100.64.0.0/10")
	fwTailnet6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	fwPrivate  = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
	}
	fwGroupcast = []netip.Prefix{
		netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("255.255.255.255/32"),
		netip.MustParsePrefix("ff00::/8"),
	}
	fwLoopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
)

func fwIsTailnet(p netip.Prefix) bool {
	return (fwTailnet4.Contains(p.Addr()) && p.Bits() >= 10) || (fwTailnet6.Contains(p.Addr()) && p.Bits() >= 48)
}

func fwAllIn(ps []netip.Prefix, within []netip.Prefix) bool {
	if len(ps) == 0 {
		return false
	}
	for _, p := range ps {
		in := false
		for _, w := range within {
			if w.Bits() <= p.Bits() && w.Contains(p.Addr()) {
				in = true
				break
			}
		}
		if !in {
			return false
		}
	}
	return true
}

// fwIface matches an interface the way iptables and nft write one: a name,
// or a stem with "+" (iptables) or "*" (nft) for any ending.
func fwIface(pat, name string) bool {
	if pat == "" {
		return true
	}
	if strings.HasSuffix(pat, "+") || strings.HasSuffix(pat, "*") {
		return strings.HasPrefix(name, pat[:len(pat)-1])
	}
	return pat == name
}

func fwTailscaleIface(name string) bool {
	return strings.HasPrefix(name, "tailscale") || name == "utun-ts"
}

/* ── iptables-save ── */

type iptTable struct {
	chains map[string]*iptChain
}

type iptChain struct {
	policy string
	rules  []*iptRule
}

type iptRule struct {
	chain              string
	proto              string
	protoNeg           bool
	src, dst           []netip.Prefix
	srcNeg, dstNeg     bool
	in                 string
	inNeg              bool
	dports, sports     []fwRange
	anyPorts           []fwRange
	dportNeg, sportNeg bool
	anyPortsNeg        bool
	states             []string
	stateNeg           bool
	dstType, srcType   []string
	dstTypeNeg         bool
	srcTypeNeg         bool
	pkt                string
	pktNeg             bool
	mark               uint32
	hasMark, markNeg   bool
	srcRange, dstRange [2]netip.Addr
	hasSrcR, hasDstR   bool
	srcRNeg, dstRNeg   bool
	limited            bool
	never              bool
	unknown            bool
	target             string
	isGoto             bool
}

// parseIptSave reads iptables-save's (or ip6tables-save's) text: each table,
// its chains with their policies, their rules in order.
func parseIptSave(text string) map[string]*iptTable {
	tables := map[string]*iptTable{}
	var cur *iptTable
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || line[0] == '#':
		case line[0] == '*':
			cur = &iptTable{chains: map[string]*iptChain{}}
			tables[line[1:]] = cur
		case line == "COMMIT":
			cur = nil
		case cur == nil:
		case line[0] == ':':
			f := strings.Fields(line[1:])
			if len(f) >= 2 {
				if c := cur.chains[f[0]]; c != nil {
					c.policy = f[1]
				} else {
					cur.chains[f[0]] = &iptChain{policy: f[1]}
				}
			}
		case strings.HasPrefix(line, "-A "):
			r := parseIptRule(iptTokens(line))
			if r.chain == "" {
				continue
			}
			c := cur.chains[r.chain]
			if c == nil {
				c = &iptChain{policy: "-"}
				cur.chains[r.chain] = c
			}
			c.rules = append(c.rules, r)
		}
	}
	return tables
}

// iptTokens splits a rule as iptables-save writes it: words, and quoted text
// with its backslash escapes.
func iptTokens(line string) []string {
	var out []string
	var b strings.Builder
	quoted, had := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quoted && c == '\\' && i+1 < len(line):
			i++
			b.WriteByte(line[i])
		case c == '"':
			quoted = !quoted
			had = true
		case !quoted && (c == ' ' || c == '\t'):
			if b.Len() > 0 || had {
				out = append(out, b.String())
				b.Reset()
				had = false
			}
		default:
			b.WriteByte(c)
		}
	}
	if b.Len() > 0 || had {
		out = append(out, b.String())
	}
	return out
}

var iptModules = map[string]bool{
	"tcp": true, "udp": true, "multiport": true, "state": true, "conntrack": true,
	"comment": true, "addrtype": true, "limit": true, "hashlimit": true, "recent": true,
	"icmp": true, "icmp6": true, "mark": true, "pkttype": true, "iprange": true, "rpfilter": true,
}

func parseIptRule(t []string) *iptRule {
	r := &iptRule{}
	neg := false
	mod := ""
	val := func(i *int) string {
		if *i+1 < len(t) {
			*i++
			return t[*i]
		}
		r.unknown = true
		return ""
	}
	for i := 0; i < len(t); i++ {
		a := t[i]
		if a == "!" {
			neg = true
			continue
		}
		n := neg
		neg = false
		switch a {
		case "-A", "--append":
			r.chain = val(&i)
		case "-p", "--protocol":
			r.proto, r.protoNeg = strings.ToLower(val(&i)), n
		case "-s", "--source":
			ps, ok := fwPrefixes(val(&i))
			if !ok {
				r.unknown = true
			}
			r.src, r.srcNeg = ps, n
		case "-d", "--destination":
			ps, ok := fwPrefixes(val(&i))
			if !ok {
				r.unknown = true
			}
			r.dst, r.dstNeg = ps, n
		case "-i", "--in-interface":
			r.in, r.inNeg = val(&i), n
		case "-o", "--out-interface":
			val(&i)
		case "-f", "--fragment":
			if !n {
				r.never = true
			}
		case "-m", "--match":
			mod = val(&i)
			if !iptModules[mod] {
				r.unknown = true
			}
		case "-j", "--jump", "-g", "--goto":
			r.target = val(&i)
			r.isGoto = a == "-g" || a == "--goto"
			// The target's own options follow; nothing after them matches.
			return r
		default:
			if !strings.HasPrefix(a, "-") {
				r.unknown = true
				continue
			}
			iptOption(r, mod, a, n, &i, t)
		}
	}
	return r
}

func iptOption(r *iptRule, mod, opt string, neg bool, i *int, t []string) {
	val := func() string {
		if *i+1 < len(t) {
			*i++
			return t[*i]
		}
		r.unknown = true
		return ""
	}
	ranges := func() []fwRange {
		rs, ok := fwRanges(val())
		if !ok {
			r.unknown = true
		}
		return rs
	}
	// What an option this reader does not know takes: its word, if one
	// follows; the rule's matches are then not known.
	other := func() {
		if *i+1 < len(t) && t[*i+1] != "!" && !strings.HasPrefix(t[*i+1], "-") {
			*i++
		}
		r.unknown = true
	}
	switch mod {
	case "tcp", "udp":
		switch opt {
		case "--dport", "--destination-port":
			r.dports, r.dportNeg = ranges(), neg
		case "--sport", "--source-port":
			r.sports, r.sportNeg = ranges(), neg
		case "--syn":
			if neg {
				r.never = true
			}
		case "--tcp-flags":
			mask, comp := val(), val()
			if iptIsSyn(mask, comp) {
				if neg {
					r.never = true
				}
			} else {
				r.unknown = true
			}
		default:
			other()
		}
	case "multiport":
		switch opt {
		case "--dports", "--destination-ports":
			r.dports, r.dportNeg = ranges(), neg
		case "--sports", "--source-ports":
			r.sports, r.sportNeg = ranges(), neg
		case "--ports":
			r.anyPorts, r.anyPortsNeg = ranges(), neg
		default:
			other()
		}
	case "state", "conntrack":
		switch opt {
		case "--state", "--ctstate":
			r.states, r.stateNeg = strings.Split(strings.ToUpper(val()), ","), neg
		default:
			other()
		}
	case "comment":
		if opt == "--comment" {
			val()
		} else {
			other()
		}
	case "addrtype":
		switch opt {
		case "--dst-type":
			r.dstType, r.dstTypeNeg = strings.Split(strings.ToUpper(val()), ","), neg
		case "--src-type":
			r.srcType, r.srcTypeNeg = strings.Split(strings.ToUpper(val()), ","), neg
		case "--limit-iface-in", "--limit-iface-out":
		default:
			other()
		}
	case "limit":
		if opt == "--limit" || opt == "--limit-burst" {
			val()
			r.limited = true
		} else {
			other()
		}
	case "hashlimit":
		switch opt {
		case "--hashlimit-above":
			// Matches past the limit: a first connection is under it.
			val()
			r.never = !neg
		case "--hashlimit-upto", "--hashlimit", "--hashlimit-burst", "--hashlimit-mode", "--hashlimit-name",
			"--hashlimit-srcmask", "--hashlimit-dstmask", "--hashlimit-htable-size", "--hashlimit-htable-max",
			"--hashlimit-htable-expire", "--hashlimit-htable-gcinterval":
			val()
			r.limited = true
		default:
			other()
		}
	case "recent":
		switch opt {
		case "--set":
		case "--rcheck", "--update":
			// Matches a source seen before: a first connection's is not.
			if !neg {
				r.never = true
			}
		case "--remove":
			r.never = true
		case "--seconds", "--hitcount", "--name", "--mask":
			val()
		case "--rsource", "--rdest", "--rttl", "--reap":
		default:
			other()
		}
	case "icmp", "icmp6":
		val()
	case "mark":
		if opt == "--mark" {
			v := val()
			m := uint32(0xffffffff)
			if j := strings.IndexByte(v, '/'); j >= 0 {
				mm, err := strconv.ParseUint(v[j+1:], 0, 32)
				if err != nil {
					r.unknown = true
				}
				m, v = uint32(mm), v[:j]
			}
			vv, err := strconv.ParseUint(v, 0, 32)
			if err != nil {
				r.unknown = true
			}
			// A packet that came in from outside carries no mark yet.
			r.hasMark, r.markNeg, r.mark = true, neg, uint32(vv)&m
		} else {
			other()
		}
	case "pkttype":
		if opt == "--pkt-type" {
			r.pkt, r.pktNeg = strings.ToLower(val()), neg
		} else {
			other()
		}
	case "iprange":
		switch opt {
		case "--src-range", "--dst-range":
			v := val()
			a, b, ok := strings.Cut(v, "-")
			lo, err1 := netip.ParseAddr(a)
			hi, err2 := netip.ParseAddr(b)
			if !ok || err1 != nil || err2 != nil {
				r.unknown = true
				return
			}
			if opt == "--src-range" {
				r.srcRange, r.hasSrcR, r.srcRNeg = [2]netip.Addr{lo, hi}, true, neg
			} else {
				r.dstRange, r.hasDstR, r.dstRNeg = [2]netip.Addr{lo, hi}, true, neg
			}
		default:
			other()
		}
	case "rpfilter":
		switch opt {
		case "--invert":
			// Matches what fails the reverse-path check; a connection
			// from the internet on the default route passes it.
			r.never = true
		case "--loose", "--validmark", "--accept-local":
		default:
			other()
		}
	default:
		other()
	}
}

func iptIsSyn(mask, comp string) bool {
	set := func(s string) map[string]bool {
		m := map[string]bool{}
		for _, f := range strings.Split(strings.ToUpper(s), ",") {
			m[f] = true
		}
		return m
	}
	ms, cs := set(mask), set(comp)
	return ms["SYN"] && cs["SYN"] && len(cs) == 1 && (ms["ACK"] || ms["RST"] || ms["FIN"] || ms["ALL"])
}

func fwTypeIs(types []string, local bool) bool {
	for _, t := range types {
		switch t {
		case "LOCAL":
			if local {
				return true
			}
		case "UNICAST":
			return true
		}
	}
	return false
}

func (r *iptRule) match(p fwPacket) fwTri {
	if r.never {
		return triNo
	}
	if r.proto != "" && r.proto != "all" && r.proto != "0" {
		m := r.proto == p.proto || (r.proto == "6" && p.proto == "tcp") || (r.proto == "17" && p.proto == "udp")
		if m == r.protoNeg {
			return triNo
		}
	}
	if r.src != nil && fwPrefixesHave(r.src, p.src) == r.srcNeg {
		return triNo
	}
	if r.dst != nil && fwPrefixesHave(r.dst, p.dst) == r.dstNeg {
		return triNo
	}
	if r.in != "" && fwIface(r.in, p.in) == r.inNeg {
		return triNo
	}
	if r.dports != nil && fwInRanges(r.dports, p.dport) == r.dportNeg {
		return triNo
	}
	if r.sports != nil && fwInRanges(r.sports, p.sport) == r.sportNeg {
		return triNo
	}
	if r.anyPorts != nil && (fwInRanges(r.anyPorts, p.dport) || fwInRanges(r.anyPorts, p.sport)) == r.anyPortsNeg {
		return triNo
	}
	if r.states != nil {
		has := false
		for _, s := range r.states {
			if s == "NEW" {
				has = true
			}
		}
		if has == r.stateNeg {
			return triNo
		}
	}
	if r.dstType != nil && fwTypeIs(r.dstType, true) == r.dstTypeNeg {
		return triNo
	}
	if r.srcType != nil && fwTypeIs(r.srcType, false) == r.srcTypeNeg {
		return triNo
	}
	if r.pkt != "" && (r.pkt == "unicast" || r.pkt == "host") == r.pktNeg {
		return triNo
	}
	if r.hasMark && (r.mark == 0) == r.markNeg {
		return triNo
	}
	if r.hasSrcR && (p.src.Compare(r.srcRange[0]) >= 0 && p.src.Compare(r.srcRange[1]) <= 0) == r.srcRNeg {
		return triNo
	}
	if r.hasDstR && (p.dst.Compare(r.dstRange[0]) >= 0 && p.dst.Compare(r.dstRange[1]) <= 0) == r.dstRNeg {
		return triNo
	}
	if r.unknown {
		return triMaybe
	}
	return triYes
}

// iptGoesOn: targets that mark, log or count and let the packet go on to the
// next rule.
var iptGoesOn = map[string]bool{
	"": true, "LOG": true, "NFLOG": true, "ULOG": true, "MARK": true, "CONNMARK": true, "TCPMSS": true,
	"CT": true, "NOTRACK": true, "TRACE": true, "AUDIT": true, "CLASSIFY": true, "DSCP": true,
	"TOS": true, "TTL": true, "HL": true, "SET": true, "CHECKSUM": true, "CONNSECMARK": true, "SECMARK": true,
}

// iptWalk follows p through chain as the kernel would: the first rule that
// matches and decides, a jump's chain and back, a goto's without coming
// back. fell: it reached the chain's end (or a RETURN). by: the deciding rule.
func iptWalk(t *iptTable, chain string, p fwPacket, depth int) (verdict string, by *iptRule, fell bool) {
	c := t.chains[chain]
	if c == nil || depth > 24 {
		return fwUnk, nil, false
	}
	for _, r := range c.rules {
		m := r.match(p)
		if m == triNo {
			continue
		}
		switch {
		case r.target == "ACCEPT":
			if m == triMaybe {
				return fwUnk, r, false
			}
			return fwAllow, r, false
		case r.target == "DROP" || r.target == "REJECT":
			if m == triMaybe {
				return fwUnk, r, false
			}
			return fwDeny, r, false
		case r.target == "RETURN":
			if m == triMaybe {
				return fwUnk, r, false
			}
			return "", nil, true
		case iptGoesOn[r.target]:
			continue
		case t.chains[r.target] == nil:
			// A target this reader does not know.
			return fwUnk, r, false
		}
		v, b, back := iptWalk(t, r.target, p, depth+1)
		if back {
			if r.isGoto {
				if m == triMaybe {
					return fwUnk, r, false
				}
				return "", nil, true
			}
			continue
		}
		if m == triMaybe && v != fwUnk {
			return fwUnk, b, false
		}
		return v, b, false
	}
	return "", nil, true
}

// iptInput is the filter table's INPUT verdict for p, and the rule that
// decided (nil: the chain's policy, or nothing said where there is no chain).
func iptInput(tables map[string]*iptTable, p fwPacket) (string, *iptRule) {
	t := tables["filter"]
	if t == nil || t.chains["INPUT"] == nil {
		return "", nil
	}
	v, by, fell := iptWalk(t, "INPUT", p, 0)
	if !fell {
		return v, by
	}
	switch t.chains["INPUT"].policy {
	case "ACCEPT":
		return fwAllow, nil
	case "DROP":
		return fwDeny, nil
	}
	return fwUnk, nil
}

// iptHasRules: the table holds any rule in INPUT or a policy other than
// ACCEPT there — a firewall that says something.
func iptHasRules(tables map[string]*iptTable) bool {
	t := tables["filter"]
	if t == nil || t.chains["INPUT"] == nil {
		return false
	}
	c := t.chains["INPUT"]
	return len(c.rules) > 0 || c.policy != "ACCEPT"
}

// iptDocker is what Docker publishes through the nat table's DOCKER chain:
// the ports and their protocols, and whether DOCKER-USER (where an operator
// stops published ports) holds anything but its RETURN.
func iptDocker(tables map[string]*iptTable) (map[string]bool, bool) {
	out := map[string]bool{}
	if t := tables["nat"]; t != nil {
		if c := t.chains["DOCKER"]; c != nil {
			for _, r := range c.rules {
				if r.target != "DNAT" || r.dportNeg || len(r.dports) != 1 || r.dports[0].lo != r.dports[0].hi {
					continue
				}
				// Published on loopback alone ("127.0.0.1:8990:8990"): not
				// reachable from another computer.
				if r.dst != nil && !r.dstNeg && fwAllIn(r.dst, fwLoopback) {
					continue
				}
				proto := r.proto
				if proto != "tcp" && proto != "udp" {
					continue
				}
				out[proto+"/"+strconv.Itoa(r.dports[0].lo)] = true
			}
		}
	}
	user := false
	if t := tables["filter"]; t != nil {
		if c := t.chains["DOCKER-USER"]; c != nil {
			for _, r := range c.rules {
				if r.target != "RETURN" {
					user = true
				}
			}
		}
	}
	return out, user
}

// iptList is the rules of INPUT and the chains it reaches that say anything
// of a port: what accepts, drops or rejects a new connection from another
// computer, in the order they are met. Each is mapped to its place in the
// list, so a verdict can name the rule that gave it.
func iptList(tables map[string]*iptTable, v int) ([]fwRule, map[*iptRule]int) {
	idx := map[*iptRule]int{}
	t := tables["filter"]
	if t == nil || t.chains["INPUT"] == nil {
		return nil, idx
	}
	var out []fwRule
	seen := map[string]bool{}
	var walk func(chain string, path []*iptRule, depth int)
	walk = func(chain string, path []*iptRule, depth int) {
		c := t.chains[chain]
		if c == nil || depth > 24 || seen[chain] {
			return
		}
		seen[chain] = true
		defer delete(seen, chain)
		for _, r := range c.rules {
			switch r.target {
			case "ACCEPT", "DROP", "REJECT":
				rule, ok := iptDescribe(append(path, r), v)
				if !ok {
					continue
				}
				if len(out) > 0 && out[len(out)-1] == rule {
					idx[r] = len(out)
					continue
				}
				if len(out) < fwRulesMax {
					out = append(out, rule)
					idx[r] = len(out)
				}
			default:
				if t.chains[r.target] != nil && !iptGoesOn[r.target] {
					if _, ok := iptDescribe(append(path, r), v); ok || r.unknown {
						walk(r.target, append(path, r), depth+1)
					}
				}
			}
		}
	}
	walk("INPUT", nil, 0)
	return out, idx
}

// iptDescribe words what the rules on a path ask of a connection; false
// where it is not one from another computer that is new (loopback, replies,
// ICMP, broadcast) or never matches.
func iptDescribe(path []*iptRule, v int) (fwRule, bool) {
	out := fwRule{From: "any", V: v}
	var ports []fwRange
	for _, r := range path {
		if r.never {
			return out, false
		}
		if r.in != "" && !r.inNeg && (r.in == "lo" || r.in == "lo+") {
			return out, false
		}
		switch r.proto {
		case "", "all", "0":
		case "tcp", "6":
			if r.protoNeg {
				return out, false
			}
			out.Proto = "tcp"
		case "udp", "17":
			if r.protoNeg {
				return out, false
			}
			out.Proto = "udp"
		default:
			if !r.protoNeg {
				return out, false
			}
		}
		if r.states != nil {
			has := false
			for _, s := range r.states {
				if s == "NEW" {
					has = true
				}
			}
			if has == r.stateNeg {
				return out, false
			}
		}
		if r.sports != nil || r.srcType != nil {
			return out, false
		}
		if r.dst != nil && !r.dstNeg && fwAllIn(r.dst, fwGroupcast) {
			return out, false
		}
		if r.dstType != nil && !r.dstTypeNeg && !fwTypeIs(r.dstType, true) {
			return out, false
		}
		if r.pkt != "" && (r.pkt == "unicast" || r.pkt == "host") == r.pktNeg {
			return out, false
		}
		if r.hasMark && (r.mark == 0) == r.markNeg {
			return out, false
		}
		if r.dports != nil && !r.dportNeg {
			ports = r.dports
		}
		if r.in != "" && !r.inNeg {
			if fwTailscaleIface(strings.TrimRight(r.in, "+*")) {
				out.From, out.Addr, out.Iface = "tailnet", "", ""
			} else if out.From == "any" {
				out.From, out.Iface = "iface", r.in
			}
		}
		if r.src != nil && !r.srcNeg {
			tn := true
			for _, p := range r.src {
				if !fwIsTailnet(p) {
					tn = false
				}
			}
			switch {
			case tn && r.in != "" && r.inNeg && fwTailscaleIface(strings.TrimRight(r.in, "+*")):
				out.From, out.Addr = "spoof", ""
			case tn:
				if out.From != "spoof" {
					out.From, out.Addr = "tailnet", ""
				}
			case fwAllIn(r.src, fwPrivate):
				if out.From == "any" || out.From == "iface" {
					out.From, out.Addr = "lan", ""
				}
			default:
				out.From, out.Addr = "addr", r.src[0].String()
				if len(r.src) > 1 {
					out.Addr += " +" + strconv.Itoa(len(r.src)-1)
				}
			}
		}
	}
	if ports != nil {
		out.Port = fwRangesText(ports)
	}
	last := path[len(path)-1]
	switch last.target {
	case "ACCEPT":
		out.Act = fwAllow
		for _, r := range path {
			if r.limited {
				out.Act = "limit"
			}
		}
	case "DROP":
		out.Act = fwDeny
	default:
		out.Act = "reject"
	}
	return out, true
}

/* ── ufw ── */

type ufwStatus struct {
	active bool
	in     string // allow, deny, reject
	rules  []ufwRule
}

type ufwRule struct {
	ports   []fwRange
	proto   string
	app     string
	toAddr  []netip.Prefix
	iface   string
	act     string
	from    []netip.Prefix
	fromBad bool
	v6      bool
}

// parseUfwStatus reads "ufw status verbose". apps: the application
// profiles' ports, by name (/etc/ufw/applications.d).
func parseUfwStatus(text string, apps map[string][]ufwApp) ufwStatus {
	var st ufwStatus
	table := false
	for _, line := range strings.Split(text, "\n") {
		s := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(s, "Status:"):
			st.active = strings.TrimSpace(strings.TrimPrefix(s, "Status:")) == "active"
		case strings.HasPrefix(s, "Default:"):
			for _, part := range strings.Split(strings.TrimPrefix(s, "Default:"), ",") {
				part = strings.TrimSpace(part)
				if strings.HasSuffix(part, "(incoming)") {
					st.in = strings.TrimSpace(strings.TrimSuffix(part, "(incoming)"))
				}
			}
		case strings.HasPrefix(s, "--"):
			table = true
		case table && s != "":
			if r, ok := parseUfwLine(s, apps); ok {
				st.rules = append(st.rules, r...)
			}
		}
	}
	return st
}

type ufwApp struct {
	ports []fwRange
	proto string
}

// parseUfwApps reads one application profile file: [Name] sections with a
// ports= line ("22/tcp", "80,443/tcp", "80/tcp|443/tcp").
func parseUfwApps(text string, into map[string][]ufwApp) {
	name := ""
	for _, line := range strings.Split(text, "\n") {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			name = s[1 : len(s)-1]
			continue
		}
		if name == "" || !strings.HasPrefix(s, "ports=") {
			continue
		}
		var list []ufwApp
		for _, spec := range strings.Split(strings.TrimPrefix(s, "ports="), "|") {
			p, proto, _ := strings.Cut(strings.TrimSpace(spec), "/")
			rs, ok := fwRanges(p)
			if !ok {
				list = nil
				break
			}
			list = append(list, ufwApp{rs, proto})
		}
		if list != nil {
			into[name] = list
		}
	}
}

func parseUfwLine(s string, apps map[string][]ufwApp) ([]ufwRule, bool) {
	cols := splitWide(s)
	if len(cols) < 3 {
		return nil, false
	}
	to, act, from := cols[0], strings.ToLower(cols[1]), cols[2]
	verb, dir, _ := strings.Cut(act, " ")
	if dir != "" && dir != "in" {
		return nil, false
	}
	switch verb {
	case "allow", "deny", "reject", "limit":
	default:
		return nil, false
	}
	r := ufwRule{act: verb}
	if strings.HasSuffix(to, "(v6)") {
		r.v6 = true
		to = strings.TrimSpace(strings.TrimSuffix(to, "(v6)"))
	}
	if i := strings.Index(to, " on "); i >= 0 {
		r.iface = strings.TrimSpace(to[i+4:])
		to = strings.TrimSpace(to[:i])
	}
	if strings.HasSuffix(to, "(v6)") {
		r.v6 = true
		to = strings.TrimSpace(strings.TrimSuffix(to, "(v6)"))
	}
	from = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(from), "(v6)"))
	if from != "Anywhere" {
		f := strings.Fields(from)
		ps, ok := fwPrefixes(f[0])
		if !ok || len(f) > 1 {
			r.fromBad = true
		}
		r.from = ps
	}
	var list []ufwApp
	if to != "Anywhere" {
		f := strings.Fields(to)
		if len(f) >= 2 {
			if ps, ok := fwPrefixes(f[0]); ok {
				r.toAddr = ps
				to = strings.Join(f[1:], " ")
			}
		} else if ps, ok := fwPrefixes(to); ok {
			r.toAddr = ps
			to = ""
		}
		if to != "" {
			p, proto, _ := strings.Cut(to, "/")
			if rs, ok := fwRanges(p); ok && (proto == "" || proto == "tcp" || proto == "udp") {
				list = []ufwApp{{rs, proto}}
			} else if a, ok := apps[to]; ok {
				r.app = to
				list = a
			} else {
				// An application this computer has no profile for: its
				// ports are not known.
				r.app = to
				list = []ufwApp{{nil, "?"}}
			}
		}
	}
	if list == nil {
		return []ufwRule{r}, true
	}
	out := make([]ufwRule, 0, len(list))
	for _, a := range list {
		x := r
		x.ports, x.proto = a.ports, a.proto
		out = append(out, x)
	}
	return out, true
}

// splitWide splits a table row on runs of two or more spaces.
func splitWide(s string) []string {
	var out []string
	start, gap := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			gap++
			continue
		}
		if gap >= 2 {
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i
		}
		gap = 0
	}
	if t := strings.TrimSpace(s[start:]); t != "" {
		out = append(out, t)
	}
	return out
}

func (st ufwStatus) verdict(p fwPacket) (string, int) {
	for i, r := range st.rules {
		if r.v6 != p.v6 {
			continue
		}
		if r.proto == "?" {
			return fwUnk, i + 1
		}
		if r.proto != "" && r.proto != p.proto {
			continue
		}
		if r.ports != nil && !fwInRanges(r.ports, p.dport) {
			continue
		}
		if r.toAddr != nil && !fwPrefixesHave(r.toAddr, p.dst) {
			continue
		}
		if r.iface != "" && !fwIface(r.iface, p.in) {
			continue
		}
		if r.fromBad {
			return fwUnk, i + 1
		}
		if r.from != nil && !fwPrefixesHave(r.from, p.src) {
			continue
		}
		if r.act == "allow" || r.act == "limit" {
			return fwAllow, i + 1
		}
		return fwDeny, i + 1
	}
	switch st.in {
	case "allow":
		return fwAllow, -1
	case "deny", "reject":
		return fwDeny, -1
	}
	return fwUnk, -1
}

// list is ufw's rules as a page shows them, a rule of both families once;
// at: each of st.rules' place in that list.
func (st ufwStatus) list() ([]fwRule, []int) {
	var out []fwRule
	at := make([]int, len(st.rules))
	for i, r := range st.rules {
		x := fwRule{From: "any", Act: r.act, Proto: r.proto, App: r.app, Iface: r.iface, V: 4}
		if r.v6 {
			x.V = 6
		}
		if x.Proto == "?" {
			x.Proto = ""
		}
		if r.ports != nil {
			x.Port = fwRangesText(r.ports)
		}
		if r.iface != "" {
			x.From = "iface"
			if fwTailscaleIface(r.iface) {
				x.From, x.Iface = "tailnet", ""
			}
		}
		if r.from != nil {
			switch {
			case fwAllIn(r.from, []netip.Prefix{fwTailnet4, fwTailnet6}):
				x.From = "tailnet"
			case fwAllIn(r.from, fwPrivate):
				x.From = "lan"
			default:
				x.From, x.Addr = "addr", r.from[0].String()
			}
		}
		if r.act == "reject" {
			x.Act = "reject"
		}
		merged := false
		if x.V == 6 {
			for j := range out {
				y := out[j]
				y.V = 6
				if y == x && out[j].V == 4 {
					out[j].V = 0
					at[i] = j + 1
					merged = true
					break
				}
			}
		}
		if !merged {
			if len(out) >= fwRulesMax {
				continue
			}
			out = append(out, x)
			at[i] = len(out)
		}
	}
	return out, at
}

/* ── firewalld ── */

type fwdZone struct {
	name       string
	active     bool
	target     string
	interfaces []string
	sources    []netip.Prefix
	services   []string
	ports      []ufwApp
	rich       []fwdRich
}

type fwdRich struct {
	v       int // 4, 6, 0 for both
	src     []netip.Prefix
	srcNeg  bool
	service string
	ports   []ufwApp
	act     string // allow, deny, ""
	unknown bool
	text    string
}

// parseFirewalldZones reads "firewall-cmd --list-all-zones": a zone's name
// at the margin ("public (active)"), its settings indented beneath.
func parseFirewalldZones(text string) []fwdZone {
	var out []fwdZone
	var cur *fwdZone
	rich := false
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			rich = false
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			name, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
			out = append(out, fwdZone{name: name, active: strings.Contains(rest, "active")})
			cur = &out[len(out)-1]
			rich = false
			continue
		}
		if cur == nil {
			continue
		}
		s := strings.TrimSpace(line)
		if rich && strings.HasPrefix(s, "rule") {
			cur.rich = append(cur.rich, parseFwdRich(s))
			continue
		}
		k, v, ok := strings.Cut(s, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		rich = false
		switch k {
		case "target":
			cur.target = v
		case "interfaces":
			cur.interfaces = strings.Fields(v)
		case "sources":
			for _, f := range strings.Fields(v) {
				if p, ok := fwPrefix(f); ok {
					cur.sources = append(cur.sources, p)
				}
			}
		case "services":
			cur.services = strings.Fields(v)
		case "ports":
			for _, f := range strings.Fields(v) {
				p, proto, _ := strings.Cut(f, "/")
				if rs, ok := fwRanges(p); ok {
					cur.ports = append(cur.ports, ufwApp{rs, proto})
				}
			}
		case "rich rules":
			rich = true
			if strings.HasPrefix(v, "rule") {
				cur.rich = append(cur.rich, parseFwdRich(v))
			}
		}
	}
	return out
}

func parseFwdRich(s string) fwdRich {
	r := fwdRich{text: s}
	t := iptTokens(s)
	for i := 0; i < len(t); i++ {
		a := t[i]
		switch {
		case a == "rule":
		case strings.HasPrefix(a, "family="):
			if strings.TrimPrefix(a, "family=") == "ipv6" {
				r.v = 6
			} else {
				r.v = 4
			}
		case a == "source":
			if i+1 < len(t) && t[i+1] == "not" {
				r.srcNeg = true
				i++
			}
			if i+1 < len(t) && strings.HasPrefix(t[i+1], "address=") {
				i++
				ps, ok := fwPrefixes(strings.TrimPrefix(t[i], "address="))
				if !ok {
					r.unknown = true
				}
				r.src = ps
			} else {
				r.unknown = true
			}
		case a == "service":
			if i+1 < len(t) && strings.HasPrefix(t[i+1], "name=") {
				i++
				r.service = strings.TrimPrefix(t[i], "name=")
			}
		case a == "port":
			var ap ufwApp
			for i+1 < len(t) && (strings.HasPrefix(t[i+1], "port=") || strings.HasPrefix(t[i+1], "protocol=")) {
				i++
				if strings.HasPrefix(t[i], "port=") {
					rs, ok := fwRanges(strings.TrimPrefix(t[i], "port="))
					if !ok {
						r.unknown = true
					}
					ap.ports = rs
				} else {
					ap.proto = strings.TrimPrefix(t[i], "protocol=")
				}
			}
			r.ports = append(r.ports, ap)
		case a == "accept":
			r.act = fwAllow
		case a == "reject" || a == "drop":
			r.act = fwDeny
		case a == "log" || a == "audit" || a == "limit" || strings.HasPrefix(a, "prefix=") || strings.HasPrefix(a, "level=") || strings.HasPrefix(a, "value=") || strings.HasPrefix(a, "priority="):
		case a == "destination" || a == "icmp-block" || a == "icmp-type" || a == "masquerade" || a == "forward-port" || a == "protocol" || a == "source-port":
			r.unknown = true
		}
	}
	return r
}

// fwdZoneFor is the zone a connection lands in: one whose sources hold its
// address, else one that holds its interface, else the default.
func fwdZoneFor(zones []fwdZone, dflt string, p fwPacket) *fwdZone {
	for i := range zones {
		if fwPrefixesHave(zones[i].sources, p.src) {
			return &zones[i]
		}
	}
	for i := range zones {
		for _, f := range zones[i].interfaces {
			if f == p.in {
				return &zones[i]
			}
		}
	}
	for i := range zones {
		if zones[i].name == dflt {
			return &zones[i]
		}
	}
	return nil
}

func fwdPortsHave(list []ufwApp, p fwPacket) bool {
	for _, a := range list {
		if (a.proto == "" || a.proto == p.proto) && fwInRanges(a.ports, p.dport) {
			return true
		}
	}
	return false
}

// fwdVerdict: what firewalld does with p, by the zone it lands in. svc: the
// services' ports, by name.
func fwdVerdict(zones []fwdZone, dflt string, svc map[string][]ufwApp, p fwPacket) string {
	z := fwdZoneFor(zones, dflt, p)
	if z == nil {
		return fwUnk
	}
	for _, r := range z.rich {
		if (r.v == 4 && p.v6) || (r.v == 6 && !p.v6) {
			continue
		}
		if r.src != nil && fwPrefixesHave(r.src, p.src) == r.srcNeg {
			continue
		}
		hit := r.service == "" && r.ports == nil
		if r.service != "" {
			s, ok := svc[r.service]
			if !ok {
				return fwUnk
			}
			hit = fwdPortsHave(s, p)
		}
		if r.ports != nil && fwdPortsHave(r.ports, p) {
			hit = true
		}
		if !hit {
			continue
		}
		if r.unknown || r.act == "" {
			return fwUnk
		}
		return r.act
	}
	if fwdPortsHave(z.ports, p) {
		return fwAllow
	}
	for _, name := range z.services {
		s, ok := svc[name]
		if !ok {
			return fwUnk
		}
		if fwdPortsHave(s, p) {
			return fwAllow
		}
	}
	switch strings.ToUpper(z.target) {
	case "ACCEPT":
		return fwAllow
	case "DEFAULT", "DROP", "REJECT", "%%REJECT%%", "":
		return fwDeny
	}
	return fwUnk
}

// fwdList is the zone's rules as a page lists them.
func fwdList(z *fwdZone, svc map[string][]ufwApp) []fwRule {
	if z == nil {
		return nil
	}
	from, addr := "any", ""
	if len(z.sources) > 0 {
		from, addr = "addr", z.sources[0].String()
		if fwAllIn(z.sources, fwPrivate) {
			from, addr = "lan", ""
		}
	}
	var out []fwRule
	add := func(r fwRule) {
		if len(out) < fwRulesMax {
			out = append(out, r)
		}
	}
	for _, r := range z.rich {
		x := fwRule{From: from, Addr: addr, Act: r.act, App: r.service}
		if x.Act == "" {
			continue
		}
		if r.src != nil && !r.srcNeg {
			x.From, x.Addr = "addr", r.src[0].String()
			if fwAllIn(r.src, fwPrivate) {
				x.From, x.Addr = "lan", ""
			}
		}
		if r.v == 4 || r.v == 6 {
			x.V = r.v
		}
		if len(r.ports) > 0 {
			x.Port, x.Proto = fwRangesText(r.ports[0].ports), r.ports[0].proto
		}
		add(x)
	}
	for _, name := range z.services {
		list, ok := svc[name]
		if !ok || len(list) == 0 {
			add(fwRule{From: from, Addr: addr, Act: fwAllow, App: name})
			continue
		}
		for _, a := range list {
			add(fwRule{From: from, Addr: addr, Act: fwAllow, App: name, Port: fwRangesText(a.ports), Proto: a.proto})
		}
	}
	for _, a := range z.ports {
		add(fwRule{From: from, Addr: addr, Act: fwAllow, Port: fwRangesText(a.ports), Proto: a.proto})
	}
	return out
}

// parseFirewalldService reads a service's XML for its ports
// (<port protocol="tcp" port="22"/>), without an XML parser: the files are
// firewalld's own and this reads one element.
func parseFirewalldService(text string) []ufwApp {
	var out []ufwApp
	for {
		i := strings.Index(text, "<port ")
		if i < 0 {
			return out
		}
		text = text[i+6:]
		j := strings.Index(text, ">")
		if j < 0 {
			return out
		}
		el := text[:j]
		text = text[j:]
		attr := func(k string) string {
			for _, q := range []string{"\"", "'"} {
				if a := strings.Index(el, k+"="+q); a >= 0 {
					rest := el[a+len(k)+2:]
					if b := strings.Index(rest, q); b >= 0 {
						return rest[:b]
					}
				}
			}
			return ""
		}
		if rs, ok := fwRanges(attr("port")); ok {
			out = append(out, ufwApp{rs, attr("protocol")})
		}
	}
}

/* ── nftables ── */

type nftSet struct {
	elems []json.RawMessage
}

type nftChain struct {
	family, table, name string
	hook                string
	prio                int
	policy              string
	rules               [][]json.RawMessage
}

type nftRuleset struct {
	chains map[string]*nftChain // family table name
	sets   map[string]*nftSet   // family table name
	base   []*nftChain          // the input hook's, by priority
}

// parseNft reads "nft -j list ruleset". skip says which tables another
// reader answers for (iptables-nft's own, firewalld's).
func parseNft(raw []byte, skip func(family, table string, chains []string) bool) (*nftRuleset, bool) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil, false
	}
	rs := &nftRuleset{chains: map[string]*nftChain{}, sets: map[string]*nftSet{}}
	tableChains := map[string][]string{}
	for _, o := range doc.Nftables {
		if b, ok := o["chain"]; ok {
			var c struct {
				Family, Table, Name, Hook, Policy string
				Prio                              json.RawMessage
			}
			if json.Unmarshal(b, &c) == nil {
				ch := &nftChain{family: c.Family, table: c.Table, name: c.Name, hook: c.Hook, policy: c.Policy}
				if len(c.Prio) > 0 {
					if n, err := strconv.Atoi(string(c.Prio)); err == nil {
						ch.prio = n
					}
				}
				rs.chains[c.Family+" "+c.Table+" "+c.Name] = ch
				tableChains[c.Family+" "+c.Table] = append(tableChains[c.Family+" "+c.Table], c.Name)
			}
		}
		for _, k := range []string{"set", "map"} {
			if b, ok := o[k]; ok {
				var s struct {
					Family, Table, Name string
					Elem                []json.RawMessage
				}
				if json.Unmarshal(b, &s) == nil {
					rs.sets[s.Family+" "+s.Table+" "+s.Name] = &nftSet{elems: s.Elem}
				}
			}
		}
	}
	for _, o := range doc.Nftables {
		b, ok := o["rule"]
		if !ok {
			continue
		}
		var r struct {
			Family, Table, Chain string
			Expr                 []json.RawMessage
		}
		if json.Unmarshal(b, &r) != nil {
			continue
		}
		if c := rs.chains[r.Family+" "+r.Table+" "+r.Chain]; c != nil {
			c.rules = append(c.rules, r.Expr)
		}
	}
	for _, c := range rs.chains {
		if c.hook != "input" || (c.family != "inet" && c.family != "ip" && c.family != "ip6") {
			continue
		}
		if skip != nil && skip(c.family, c.table, tableChains[c.family+" "+c.table]) {
			continue
		}
		rs.base = append(rs.base, c)
	}
	sort.SliceStable(rs.base, func(i, j int) bool { return rs.base[i].prio < rs.base[j].prio })
	return rs, true
}

// nftHasRules: an input chain this reader answers for holds a rule or drops.
func (rs *nftRuleset) hasRules() bool {
	for _, c := range rs.base {
		if len(c.rules) > 0 || c.policy == "drop" {
			return true
		}
	}
	return false
}

// verdict: every input chain of p's family in turn; one that drops decides,
// one that accepts hands it to the next.
func (rs *nftRuleset) verdict(p fwPacket) string {
	out := ""
	for _, c := range rs.base {
		if (c.family == "ip" && p.v6) || (c.family == "ip6" && !p.v6) {
			continue
		}
		v, fell := rs.walk(c, p, 0)
		if fell {
			v = fwAllow
			if c.policy == "drop" {
				v = fwDeny
			}
		}
		switch v {
		case fwDeny:
			return fwDeny
		case fwUnk:
			out = fwUnk
		case fwAllow:
			if out == "" {
				out = fwAllow
			}
		}
	}
	return out
}

func (rs *nftRuleset) walk(c *nftChain, p fwPacket, depth int) (string, bool) {
	if depth > 24 {
		return fwUnk, false
	}
	for _, rule := range c.rules {
		m := triYes
		decided := ""
		var jump string
		var isGoto bool
		for _, e := range rule {
			var o map[string]json.RawMessage
			if json.Unmarshal(e, &o) != nil {
				m = triAndNft(m, triMaybe)
				continue
			}
			switch {
			case o["match"] != nil:
				m = triAndNft(m, rs.match(c, o["match"], p))
			case o["accept"] != nil:
				decided = fwAllow
			case o["drop"] != nil || o["reject"] != nil:
				decided = fwDeny
			case o["return"] != nil:
				decided = "return"
			case o["jump"] != nil || o["goto"] != nil:
				var t struct{ Target string }
				b := o["jump"]
				isGoto = b == nil
				if isGoto {
					b = o["goto"]
				}
				json.Unmarshal(b, &t)
				jump = t.Target
			case o["vmap"] != nil:
				v, j, g, tri := rs.vmap(c, o["vmap"], p)
				if tri == triNo {
					continue
				}
				m = triAndNft(m, tri)
				decided, jump, isGoto = v, j, g
			case o["counter"] != nil || o["log"] != nil || o["limit"] != nil || o["quota"] != nil || o["mangle"] != nil || o["notrack"] != nil || o["comment"] != nil:
			default:
				m = triAndNft(m, triMaybe)
			}
			if m == triNo || decided != "" || jump != "" {
				break
			}
		}
		if m == triNo {
			continue
		}
		if jump != "" {
			sub := rs.chains[c.family+" "+c.table+" "+jump]
			if sub == nil {
				return fwUnk, false
			}
			v, fell := rs.walk(sub, p, depth+1)
			if fell {
				if isGoto {
					if m == triMaybe {
						return fwUnk, false
					}
					return "", true
				}
				continue
			}
			if m == triMaybe {
				return fwUnk, false
			}
			return v, false
		}
		switch decided {
		case "":
			continue
		case "return":
			if m == triMaybe {
				return fwUnk, false
			}
			return "", true
		default:
			if m == triMaybe {
				return fwUnk, false
			}
			return decided, false
		}
	}
	return "", true
}

func triAndNft(a, b fwTri) fwTri {
	if a == triNo || b == triNo {
		return triNo
	}
	if a == triMaybe || b == triMaybe {
		return triMaybe
	}
	return triYes
}

// nftValue is what p has for a match's left side: a number, a word, an
// address, or ok false where this reader does not know it; none: the field
// is not one p has (tcp dport of a UDP packet), so the match fails.
type nftValue struct {
	n    int
	s    string
	a    netip.Addr
	kind byte // n, s, a, f (flags: s holds them space-separated)
}

func (rs *nftRuleset) left(raw json.RawMessage, p fwPacket) (v nftValue, none, ok bool) {
	var o map[string]json.RawMessage
	if json.Unmarshal(raw, &o) != nil {
		return v, false, false
	}
	if b, has := o["payload"]; has {
		var f struct{ Protocol, Field string }
		if json.Unmarshal(b, &f) != nil {
			return v, false, false
		}
		switch f.Protocol {
		case "tcp", "udp", "th":
			if f.Protocol != "th" && f.Protocol != p.proto {
				return v, true, true
			}
			switch f.Field {
			case "dport":
				return nftValue{n: p.dport, kind: 'n'}, false, true
			case "sport":
				return nftValue{n: p.sport, kind: 'n'}, false, true
			}
		case "ip", "ip6":
			if (f.Protocol == "ip6") != p.v6 {
				return v, true, true
			}
			switch f.Field {
			case "saddr":
				return nftValue{a: p.src, kind: 'a'}, false, true
			case "daddr":
				return nftValue{a: p.dst, kind: 'a'}, false, true
			case "protocol", "nexthdr":
				return nftValue{s: p.proto, kind: 's'}, false, true
			}
		}
		return v, false, false
	}
	if b, has := o["meta"]; has {
		var f struct{ Key string }
		if json.Unmarshal(b, &f) != nil {
			return v, false, false
		}
		switch f.Key {
		case "iifname", "iif":
			return nftValue{s: p.in, kind: 's'}, false, true
		case "l4proto":
			return nftValue{s: p.proto, kind: 's'}, false, true
		case "nfproto":
			if p.v6 {
				return nftValue{s: "ipv6", kind: 's'}, false, true
			}
			return nftValue{s: "ipv4", kind: 's'}, false, true
		case "pkttype":
			return nftValue{s: "host", kind: 's'}, false, true
		case "mark":
			return nftValue{n: 0, kind: 'n'}, false, true
		}
		return v, false, false
	}
	if b, has := o["ct"]; has {
		var f struct{ Key string }
		if json.Unmarshal(b, &f) == nil && f.Key == "state" {
			return nftValue{s: "new", kind: 'f'}, false, true
		}
		return v, false, false
	}
	if b, has := o["fib"]; has {
		var f struct {
			Result string
			Flags  []string
		}
		if json.Unmarshal(b, &f) == nil && f.Result == "type" && len(f.Flags) == 1 && f.Flags[0] == "daddr" {
			return nftValue{s: "local", kind: 'f'}, false, true
		}
		return v, false, false
	}
	return v, false, false
}

// nftHas: does the right side (a value, a set, a range, a prefix, a named
// set) hold v.
func (rs *nftRuleset) nftHas(c *nftChain, right json.RawMessage, v nftValue, depth int) fwTri {
	if depth > 4 {
		return triMaybe
	}
	var n json.Number
	var s string
	var list []json.RawMessage
	var o map[string]json.RawMessage
	switch {
	case json.Unmarshal(right, &n) == nil:
		x, err := strconv.Atoi(string(n))
		if err != nil {
			return triMaybe
		}
		if v.kind == 'n' {
			return triOf(x == v.n)
		}
		if v.kind == 's' {
			return triOf((x == 6 && v.s == "tcp") || (x == 17 && v.s == "udp"))
		}
		return triMaybe
	case json.Unmarshal(right, &s) == nil:
		if strings.HasPrefix(s, "@") {
			set := rs.sets[c.family+" "+c.table+" "+s[1:]]
			if set == nil {
				return triMaybe
			}
			out := triNo
			for _, e := range set.elems {
				switch rs.nftHas(c, e, v, depth+1) {
				case triYes:
					return triYes
				case triMaybe:
					out = triMaybe
				}
			}
			return out
		}
		switch v.kind {
		case 's':
			return triOf(fwIface(s, v.s) || s == v.s)
		case 'f':
			return triOf(s == v.s || (v.s == "local" && s == "unicast"))
		case 'a':
			if a, err := netip.ParseAddr(s); err == nil {
				return triOf(a == v.a)
			}
			return triMaybe
		case 'n':
			if x, err := strconv.Atoi(s); err == nil {
				return triOf(x == v.n)
			}
			if port, ok := nftServices[s]; ok {
				return triOf(port == v.n)
			}
		}
		return triMaybe
	case json.Unmarshal(right, &list) == nil:
		out := triNo
		for _, e := range list {
			switch rs.nftHas(c, e, v, depth+1) {
			case triYes:
				return triYes
			case triMaybe:
				out = triMaybe
			}
		}
		return out
	case json.Unmarshal(right, &o) == nil:
		if b, ok := o["set"]; ok {
			return rs.nftHas(c, b, v, depth+1)
		}
		if b, ok := o["elem"]; ok {
			var e struct{ Val json.RawMessage }
			if json.Unmarshal(b, &e) == nil && e.Val != nil {
				return rs.nftHas(c, e.Val, v, depth+1)
			}
			return triMaybe
		}
		if b, ok := o["range"]; ok {
			var r []json.RawMessage
			if json.Unmarshal(b, &r) != nil || len(r) != 2 {
				return triMaybe
			}
			if v.kind == 'n' {
				var lo, hi int
				if json.Unmarshal(r[0], &lo) != nil || json.Unmarshal(r[1], &hi) != nil {
					return triMaybe
				}
				return triOf(v.n >= lo && v.n <= hi)
			}
			if v.kind == 'a' {
				var lo, hi string
				if json.Unmarshal(r[0], &lo) != nil || json.Unmarshal(r[1], &hi) != nil {
					return triMaybe
				}
				la, err1 := netip.ParseAddr(lo)
				ha, err2 := netip.ParseAddr(hi)
				if err1 != nil || err2 != nil {
					return triMaybe
				}
				return triOf(v.a.Compare(la) >= 0 && v.a.Compare(ha) <= 0)
			}
			return triMaybe
		}
		if b, ok := o["prefix"]; ok {
			var pr struct {
				Addr string
				Len  int
			}
			if json.Unmarshal(b, &pr) != nil || v.kind != 'a' {
				return triMaybe
			}
			a, err := netip.ParseAddr(pr.Addr)
			if err != nil {
				return triMaybe
			}
			pp, err := a.Prefix(pr.Len)
			if err != nil {
				return triMaybe
			}
			return triOf(pp.Contains(v.a))
		}
	}
	return triMaybe
}

// The services nft may write a port as.
var nftServices = map[string]int{"ssh": 22, "http": 80, "https": 443, "domain": 53, "smtp": 25, "ftp": 21, "telnet": 23}

func triOf(b bool) fwTri {
	if b {
		return triYes
	}
	return triNo
}

func (rs *nftRuleset) match(c *nftChain, raw json.RawMessage, p fwPacket) fwTri {
	var m struct {
		Op    string
		Left  json.RawMessage
		Right json.RawMessage
	}
	if json.Unmarshal(raw, &m) != nil {
		return triMaybe
	}
	v, none, ok := rs.left(m.Left, p)
	if none {
		return triNo
	}
	if !ok {
		return triMaybe
	}
	has := rs.nftHas(c, m.Right, v, 0)
	switch m.Op {
	case "==", "in", "":
		return has
	case "!=":
		switch has {
		case triYes:
			return triNo
		case triNo:
			return triYes
		}
		return triMaybe
	}
	return triMaybe
}

// vmap: a verdict map's verdict for p — the verdict, a chain to jump or go
// to, and whether a key held p at all.
func (rs *nftRuleset) vmap(c *nftChain, raw json.RawMessage, p fwPacket) (string, string, bool, fwTri) {
	var m struct {
		Key  json.RawMessage
		Data json.RawMessage
	}
	if json.Unmarshal(raw, &m) != nil {
		return "", "", false, triMaybe
	}
	v, none, ok := rs.left(m.Key, p)
	if none {
		return "", "", false, triNo
	}
	if !ok {
		return "", "", false, triMaybe
	}
	var d struct{ Set [][]json.RawMessage }
	if json.Unmarshal(m.Data, &d) != nil {
		return "", "", false, triMaybe
	}
	maybe := false
	for _, pair := range d.Set {
		if len(pair) != 2 {
			return "", "", false, triMaybe
		}
		h := rs.nftHas(c, pair[0], v, 0)
		if h == triNo {
			continue
		}
		if h == triMaybe {
			maybe = true
			continue
		}
		var o map[string]json.RawMessage
		if json.Unmarshal(pair[1], &o) != nil {
			return "", "", false, triMaybe
		}
		switch {
		case o["accept"] != nil:
			return fwAllow, "", false, triYes
		case o["drop"] != nil || o["reject"] != nil:
			return fwDeny, "", false, triYes
		case o["return"] != nil:
			return "return", "", false, triYes
		case o["jump"] != nil || o["goto"] != nil:
			var t struct{ Target string }
			b, g := o["jump"], false
			if b == nil {
				b, g = o["goto"], true
			}
			json.Unmarshal(b, &t)
			return "", t.Target, g, triYes
		case o["continue"] != nil:
			return "", "", false, triNo
		}
		return "", "", false, triMaybe
	}
	if maybe {
		return "", "", false, triMaybe
	}
	return "", "", false, triNo
}

// fwNftSkip says which of nft's tables another reader answers for:
// firewalld's own, and those iptables-nft keeps for iptables (read from
// iptables-save instead).
func fwNftSkip(family, table string, chains []string) bool {
	if table == "firewalld" {
		return true
	}
	if family != "ip" && family != "ip6" {
		return false
	}
	for _, c := range chains {
		switch c {
		case "INPUT", "PREROUTING", "OUTPUT", "FORWARD", "POSTROUTING":
			return true
		}
	}
	return false
}

// fwMergeLists puts IPv6's rules after IPv4's, a rule both have once (V 0),
// and maps IPv6's rules to their places in the merged list.
func fwMergeLists(l4, l6 []fwRule, idx6 map[*iptRule]int) ([]fwRule, map[*iptRule]int) {
	out := append([]fwRule(nil), l4...)
	at := make([]int, len(l6)+1)
	for i, r := range l6 {
		found := 0
		for j := range out {
			x := out[j]
			if x.V == 4 {
				x.V = 6
				if x == r {
					out[j].V = 0
					found = j + 1
					break
				}
			}
		}
		if found == 0 && len(out) < fwRulesMax {
			out = append(out, r)
			found = len(out)
		}
		at[i+1] = found
	}
	m := map[*iptRule]int{}
	for r, i := range idx6 {
		if i > 0 && i < len(at) {
			m[r] = at[i]
		}
	}
	return out, m
}
