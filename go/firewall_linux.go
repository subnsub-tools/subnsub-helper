//go:build linux

package main

// firewall.go's reading on Linux (and Android, which reads nothing): the
// default route's interface from ip(8), the listening sockets from
// /proc/net, the programs behind them (this account's from /proc, another's
// by its systemd unit, from ss(8) --cgroup, or by name where firewall-read
// left ss -p's own list), and the rules: read directly where this helper runs
// as root, from what firewall-read's root job left where it does not, and
// otherwise only what any account may read (ufw's switch and default,
// firewalld through its D-Bus policy).

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const fwSupported = true

const (
	fwDumpRoot = "/var/lib/subnsub-helper/firewall"
	fwDumpMax  = 8 << 20
	// How old what the root job left may be before a page's look asks for
	// a fresh one.
	fwDumpFresh = 60 * time.Second
)

// fwDumpPath is where firewall-read's job leaves the rules for an account.
func fwDumpPath(uid int) string {
	return filepath.Join(fwDumpRoot, strconv.Itoa(uid), "rules")
}

// fwPathUnit is the job's path unit for an account.
func fwPathUnit(uid int) string {
	return "/etc/systemd/system/subnsub-helper-firewall-" + strconv.Itoa(uid) + ".path"
}

// fwAskPath is the file the job watches: written when a page looks.
func fwAskPath() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "firewall", "ask")
}

func fwRead(ctx context.Context) *fwReading {
	rd := &fwReading{docker: map[string]bool{}}
	if onAndroid() {
		return rd
	}
	b := &rd.body
	rd.in = fwRouteIface(ctx)
	rd.own4, rd.lan4, rd.own6 = fwIfaceNet(rd.in)
	b.Net.Cloud = cloudOf(readDMI())
	b.Net.Pub = fwPublic4()
	b.Net.V6 = fwGlobal6()
	b.Net.Link = fwLinuxLink(rd.in)
	if fwTunnelName(rd.in) {
		b.Net.Tunnel = rd.in
	}
	sec, how, at, job := fwLinuxDump(ctx)
	b.Read, b.ReadAt, b.Job = how, at, job
	if job != "" {
		b.Cmd = fwSelfCommand()
	}
	fwLinuxRules(rd, sec)
	socks := fwLinuxSocks(ctx, sec)
	b.Ports, b.Cut = fwPorts(socks)
	return rd
}

// fwRouteIface: the interface a connection to the internet leaves by, as
// the kernel would route it (policy routing too: a Tailscale exit node's
// table 52 shows here, and /proc/net/route would not).
func fwRouteIface(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "ip", "-o", "route", "get", "1.1.1.1").Output(); err == nil {
		f := strings.Fields(string(out))
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "dev" {
				return f[i+1]
			}
		}
	}
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) > 2 && f[1] == "00000000" && f[7] == "00000000" {
			return f[0]
		}
	}
	return ""
}

func fwLinuxLink(name string) string {
	if name == "" || strings.ContainsAny(name, "/.") {
		return ""
	}
	base := "/sys/class/net/" + name
	if _, err := os.Stat(base + "/wireless"); err == nil {
		return "wifi"
	}
	if _, err := os.Stat(base + "/phy80211"); err == nil {
		return "wifi"
	}
	if _, err := os.Stat(base + "/device"); err == nil {
		return "wired"
	}
	return ""
}

/* ── the rules ── */

// fwLinuxDump is the rules' raw text by section, how it was had (root, job,
// or ""), when, and whether the job is set up.
func fwLinuxDump(ctx context.Context) (map[string]string, string, int64, string) {
	if os.Geteuid() == 0 {
		return fwRunDump(ctx), "root", time.Now().Unix(), ""
	}
	uid := os.Getuid()
	path := fwDumpPath(uid)
	job := "off"
	if _, err := os.Stat(fwPathUnit(uid)); err == nil {
		job = "on"
	}
	st, err := os.Stat(path)
	if job == "on" && (err != nil || time.Since(st.ModTime()) > fwDumpFresh) {
		// Ask the job for a fresh reading, and wait a moment for it.
		if ask := fwAskPath(); ask != "" {
			os.MkdirAll(filepath.Dir(ask), 0o700)
			if os.WriteFile(ask, []byte(strconv.FormatInt(time.Now().Unix(), 10)+"\n"), 0o600) == nil {
				was := time.Time{}
				if err == nil {
					was = st.ModTime()
				}
				until := time.Now().Add(fwAskWait)
				for time.Now().Before(until) && ctx.Err() == nil {
					time.Sleep(100 * time.Millisecond)
					if s, e := os.Stat(path); e == nil && s.ModTime().After(was) {
						st, err = s, nil
						break
					}
				}
			}
		}
	}
	if err != nil {
		return nil, "", 0, job
	}
	if job == "off" {
		job = "once"
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "", 0, job
	}
	defer f.Close()
	buf := bytes.NewBuffer(make([]byte, 0, 64<<10))
	if _, err := buf.ReadFrom(io.LimitReader(f, fwDumpMax)); err != nil {
		return nil, "", 0, job
	}
	sec := fwSections(buf.String())
	if sec == nil {
		return nil, "", 0, job
	}
	at := st.ModTime().Unix()
	if v, ok := sec["@"]; ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n > 0 {
			at = n
		}
	}
	return sec, "job", at, job
}

// fwSections splits what the job wrote: its first line names it, "@ <time>"
// says when, and "== <name>" starts each command's output.
func fwSections(text string) map[string]string {
	if !strings.HasPrefix(text, "subnsub-firewall 1\n") {
		return nil
	}
	out := map[string]string{}
	name := ""
	var b strings.Builder
	flush := func() {
		if name != "" {
			out[name] = b.String()
		}
		b.Reset()
	}
	for _, line := range strings.SplitAfter(text, "\n") {
		t := strings.TrimRight(line, "\n")
		switch {
		case strings.HasPrefix(t, "@ ") && name == "":
			out["@"] = strings.TrimPrefix(t, "@ ")
		case strings.HasPrefix(t, "== "):
			flush()
			name = strings.TrimSpace(strings.TrimPrefix(t, "== "))
		case name != "":
			b.WriteString(line)
		}
	}
	flush()
	return out
}

// fwRunDump reads what the job would, as root itself.
func fwRunDump(ctx context.Context) map[string]string {
	out := map[string]string{}
	run := func(name string, cmd string, args ...string) {
		if _, err := exec.LookPath(cmd); err != nil {
			return
		}
		c, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		x := exec.CommandContext(c, cmd, args...)
		x.Env = append(os.Environ(), "LC_ALL=C")
		var buf bytes.Buffer
		x.Stdout = &limitedWriter{w: &buf, n: fwDumpMax / 4}
		x.Stderr = x.Stdout
		x.Run()
		out[name] = buf.String()
	}
	run("ufw", "ufw", "status", "verbose")
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		run("firewalld", "firewall-cmd", "--state")
		if strings.TrimSpace(out["firewalld"]) == "running" {
			run("firewalld-default", "firewall-cmd", "--get-default-zone")
			run("firewalld-zones", "firewall-cmd", "--list-all-zones")
		}
	}
	run("nft", "nft", "-j", "list", "ruleset")
	run("iptables", "iptables-save")
	run("ip6tables", "ip6tables-save")
	run("ss", "ss", "-Hlntup")
	return out
}

// fwLinuxRules reads the rules in sec, or what may be read without them,
// into the wall, the rules' list, and rd.eval.
func fwLinuxRules(rd *fwReading, sec map[string]string) {
	b := &rd.body
	apps := map[string][]ufwApp{}
	if ents, err := os.ReadDir("/etc/ufw/applications.d"); err == nil {
		for _, e := range ents {
			if raw, err := os.ReadFile(filepath.Join("/etc/ufw/applications.d", e.Name())); err == nil && len(raw) < 64<<10 {
				parseUfwApps(string(raw), apps)
			}
		}
	}
	// ufw's switch and default, which its files tell any account.
	ufwOn, ufwHere := fwUfwConf()
	if ufwHere {
		b.Wall.Ufw = "off"
		if ufwOn {
			b.Wall.Ufw = "on"
		}
	}
	fwdState := strings.TrimSpace(sec["firewalld"])
	var zones []fwdZone
	var dflt string
	svc := map[string][]ufwApp{}
	if sec == nil {
		// Nothing read as root: firewalld may still be asked, under its own
		// D-Bus policy.
		fwdState, zones, dflt = fwFirewalldAsUser()
	} else if fwdState == "running" {
		zones = parseFirewalldZones(sec["firewalld-zones"])
		dflt = strings.TrimSpace(sec["firewalld-default"])
	}
	if fwdState == "running" {
		fwFirewalldServices(zones, svc)
	}
	if sec == nil && fwdState != "running" {
		// The rules need root: what can be said is ufw's switch.
		b.Wall.Why = "root"
		if ufwHere {
			b.Wall.Kind = "ufw"
			b.Wall.On = &ufwOn
			b.Wall.In = fwUfwDefault()
		}
		return
	}
	ipt4 := parseIptSave(sec["iptables"])
	ipt6 := parseIptSave(sec["ip6tables"])
	rd.docker, rd.dockerUser = iptDocker(ipt4)
	var nft *nftRuleset
	if raw := strings.TrimSpace(sec["nft"]); strings.HasPrefix(raw, "{") {
		nft, _ = parseNft([]byte(raw), fwNftSkip)
	}
	var ufw ufwStatus
	if t := sec["ufw"]; t != "" {
		ufw = parseUfwStatus(t, apps)
		if strings.Contains(t, "Status:") {
			ufwHere = true
			ufwOn = ufw.active
			b.Wall.Ufw = "off"
			if ufwOn {
				b.Wall.Ufw = "on"
			}
		}
	}
	fwdOn := fwdState == "running"
	// The rules' list, in the terms of what is in force.
	var listAt []int
	var idx4, idx6 map[*iptRule]int
	switch {
	case ufwHere && ufwOn:
		b.Wall.Kind = "ufw"
		b.Rules, listAt = ufw.list()
		b.Wall.In = fwUfwIn(ufw.in)
	case fwdOn:
		b.Wall.Kind = "firewalld"
		z := fwdZoneFor(zones, dflt, fwPacketFrom(rd, false, fwNetSrc4, "tcp", 1))
		b.Rules = fwdList(z, svc)
		if z != nil {
			b.Wall.In = fwAllow
			if strings.ToUpper(z.target) != "ACCEPT" {
				b.Wall.In = fwDeny
			}
		}
	default:
		var l4, l6 []fwRule
		l4, idx4 = iptList(ipt4, 4)
		l6, idx6 = iptList(ipt6, 6)
		b.Rules, idx6 = fwMergeLists(l4, l6, idx6)
		switch {
		case nft != nil && nft.hasRules():
			b.Wall.Kind = "nftables"
		case iptHasRules(ipt4):
			b.Wall.Kind = "iptables"
		case ufwHere:
			b.Wall.Kind = "ufw"
		}
	}
	if ufwHere && b.Wall.Kind == "ufw" {
		on := ufwOn
		b.Wall.On = &on
	}
	if fwdOn && b.Wall.Kind == "firewalld" {
		on := true
		b.Wall.On = &on
	}
	if b.Read == "" {
		b.Read = "user"
	}
	rd.eval = func(p fwPacket) (string, int) {
		out, by := "", 0
		add := func(v string) {
			switch v {
			case fwDeny:
				out = fwDeny
			case fwUnk:
				if out != fwDeny {
					out = fwUnk
				}
			case fwAllow:
				if out == "" {
					out = fwAllow
				}
			}
		}
		tables, idx := ipt4, idx4
		if p.v6 {
			tables, idx = ipt6, idx6
		}
		if v, r := iptInput(tables, p); v != "" {
			add(v)
			if idx != nil {
				if r == nil {
					by = -1
				} else {
					by = idx[r]
				}
			}
		}
		if nft != nil {
			add(nft.verdict(p))
		}
		if fwdOn && zones != nil {
			add(fwdVerdict(zones, dflt, svc, p))
		}
		if ufwHere && ufwOn && sec["ufw"] != "" {
			if _, i := ufw.verdict(p); i > 0 && i <= len(listAt) {
				by = listAt[i-1]
			} else if i == -1 {
				by = -1
			}
		}
		if out == "" {
			return fwAllow, -1
		}
		return out, by
	}
	if b.Wall.In == "" {
		if v, by := rd.eval(fwPacketFrom(rd, false, fwNetSrc4, "tcp", 47321)); by == -1 || by == 0 {
			b.Wall.In = v
		}
	}
	rest := fwRule{From: "any", Act: b.Wall.In}
	if rest.Act != "" {
		b.Rest = &rest
	}
}

func fwUfwConf() (on, here bool) {
	raw, err := os.ReadFile("/etc/ufw/ufw.conf")
	if err != nil {
		return false, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.TrimSpace(k) == "ENABLED" {
			return strings.Trim(strings.TrimSpace(v), "\"'") == "yes", true
		}
	}
	return false, true
}

// fwUfwDefault: ufw's default for what comes in, from /etc/default/ufw.
func fwUfwDefault() string {
	raw, err := os.ReadFile("/etc/default/ufw")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.TrimSpace(k) == "DEFAULT_INPUT_POLICY" {
			switch strings.ToUpper(strings.Trim(strings.TrimSpace(v), "\"'")) {
			case "ACCEPT":
				return fwAllow
			case "DROP", "REJECT":
				return fwDeny
			}
		}
	}
	return ""
}

func fwUfwIn(s string) string {
	switch s {
	case "allow":
		return fwAllow
	case "deny", "reject":
		return fwDeny
	}
	return ""
}

// fwFirewalldAsUser asks firewalld what any account may: its state and, where
// its policy lets this one, its zones.
func fwFirewalldAsUser() (string, []fwdZone, string) {
	if _, err := exec.LookPath("firewall-cmd"); err != nil {
		return "", nil, ""
	}
	run := func(args ...string) (string, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		x := exec.CommandContext(ctx, "firewall-cmd", args...)
		x.Env = append(os.Environ(), "LC_ALL=C")
		var buf bytes.Buffer
		x.Stdout = &limitedWriter{w: &buf, n: 1 << 20}
		err := x.Run()
		return buf.String(), err == nil
	}
	st, _ := run("--state")
	st = strings.TrimSpace(st)
	if st != "running" {
		return st, nil, ""
	}
	dflt, ok1 := run("--get-default-zone")
	zones, ok2 := run("--list-all-zones")
	if !ok1 || !ok2 {
		return "", nil, ""
	}
	return st, parseFirewalldZones(zones), strings.TrimSpace(dflt)
}

// fwFirewalldServices reads the ports of the services the zones name, from
// firewalld's own files (any account may read them).
func fwFirewalldServices(zones []fwdZone, into map[string][]ufwApp) {
	want := map[string]bool{}
	for _, z := range zones {
		for _, s := range z.services {
			want[s] = true
		}
		for _, r := range z.rich {
			if r.service != "" {
				want[r.service] = true
			}
		}
	}
	for s := range want {
		if strings.ContainsAny(s, "/\\") || strings.HasPrefix(s, ".") {
			continue
		}
		for _, dir := range []string{"/etc/firewalld/services", "/usr/lib/firewalld/services"} {
			raw, err := os.ReadFile(filepath.Join(dir, s+".xml"))
			if err != nil || len(raw) > 64<<10 {
				continue
			}
			into[s] = parseFirewalldService(string(raw))
			break
		}
	}
}

/* ── listening sockets ── */

type fwLinuxSock struct {
	proto string
	addr  netip.Addr
	port  int
	uid   int
	inode string
}

// fwNetTable reads /proc/net/{tcp,udp}[6]: TCP's listening sockets, UDP's
// unconnected ones bound to a port.
func fwNetTable(raw string, v6, udp bool) []fwLinuxSock {
	var out []fwLinuxSock
	want := "0A"
	proto := "tcp"
	if udp {
		want, proto = "07", "udp"
	}
	for i, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 10 || f[3] != want {
			continue
		}
		if udp {
			// Connected: a client's socket, not something listening.
			_, rp, _ := strings.Cut(f[2], ":")
			if rp != "0000" {
				continue
			}
		}
		h, p, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseUint(p, 16, 32)
		if err != nil || port == 0 || port > 65535 {
			continue
		}
		a, err := netip.ParseAddr(portsHexAddr(h, v6))
		if err != nil {
			continue
		}
		uid, err := strconv.Atoi(f[7])
		if err != nil {
			uid = -1
		}
		out = append(out, fwLinuxSock{proto: proto, addr: a.Unmap(), port: int(port), uid: uid, inode: f[9]})
	}
	return out
}

func fwLinuxSocks(ctx context.Context, sec map[string]string) []fwSock {
	var raw []fwLinuxSock
	for _, t := range []struct {
		path    string
		v6, udp bool
	}{{"/proc/net/tcp", false, false}, {"/proc/net/tcp6", true, false}, {"/proc/net/udp", false, true}, {"/proc/net/udp6", true, true}} {
		b, err := os.ReadFile(t.path)
		if err != nil {
			continue
		}
		raw = append(raw, fwNetTable(string(b), t.v6, t.udp)...)
	}
	want := map[string]bool{}
	for _, s := range raw {
		if s.inode != "" && s.inode != "0" && fwBind(s.addr) != "" {
			want[s.inode] = true
		}
	}
	owner := portsInodeOwners(ctx, want)
	// What ss knows of the rest: as root (the job's), each socket's
	// program; as this account, each one's systemd unit.
	type key struct {
		proto string
		addr  netip.Addr
		port  int
	}
	names := map[key][2]string{}
	ssText := sec["ss"]
	cgroups := false
	if ssText == "" {
		ssText, cgroups = fwSsCgroups(ctx), true
	}
	for _, line := range strings.Split(ssText, "\n") {
		proto, a, port, prog, unit, ok := fwParseSs(line)
		if !ok {
			continue
		}
		if cgroups && unit != "" {
			prog = fwCgroupProg(unit)
			unit = filepath.Base(unit)
		}
		names[key{proto, a, port}] = [2]string{prog, unit}
	}
	containers := map[int]string{}
	if rows, st := dockerContainers(ctx); st == "ok" {
		for _, r := range rows {
			if r.Container == nil {
				continue
			}
			for _, p := range r.Ports {
				img := r.Container.Image
				if img == "" {
					img = r.Container.Name
				}
				containers[p.P] = img
			}
		}
	}
	users := map[int]string{}
	var out []fwSock
	for _, s := range raw {
		if fwBind(s.addr) == "" {
			continue
		}
		x := fwSock{proto: s.proto, addr: s.addr, port: s.port}
		if pid := owner[s.inode]; pid > 0 {
			if c, ok := readSmall("/proc/" + strconv.Itoa(pid) + "/comm"); ok {
				x.prog = strings.TrimSpace(c)
			}
		}
		n, ok := names[key{s.proto, s.addr, s.port}]
		if !ok {
			// ss writes an IPv4-mapped or unspecified address its own way
			for k, v := range names {
				if k.proto == s.proto && k.port == s.port && (k.addr == s.addr || (k.addr.IsUnspecified() && s.addr.IsUnspecified())) {
					n, ok = v, true
					break
				}
			}
		}
		if ok {
			if x.prog == "" {
				x.prog = n[0]
			}
			x.unit = n[1]
		}
		if s.uid >= 0 {
			u, seen := users[s.uid]
			if !seen {
				u = portsUserName(s.uid)
				users[s.uid] = u
			}
			x.user = u
		}
		if x.prog == "docker-proxy" || strings.HasPrefix(x.unit, "docker") {
			x.dock = true
			x.image = containers[s.port]
		}
		out = append(out, x)
	}
	// What Docker publishes without a proxy listening for it.
	have := map[string]bool{}
	for _, s := range out {
		have[s.proto+"/"+strconv.Itoa(s.port)] = true
	}
	if t := sec["iptables"]; t != "" {
		pub, _ := iptDocker(parseIptSave(t))
		for k := range pub {
			if have[k] {
				continue
			}
			proto, p, _ := strings.Cut(k, "/")
			n, _ := strconv.Atoi(p)
			out = append(out, fwSock{proto: proto, port: n, dock: true, image: containers[n]})
		}
	}
	return out
}

// fwSsCgroups: ss's list of listening sockets with each one's cgroup, which
// any account may read.
func fwSsCgroups(ctx context.Context) string {
	if _, err := exec.LookPath("ss"); err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	x := exec.CommandContext(ctx, "ss", "-Hlntu", "--cgroup")
	x.Env = append(os.Environ(), "LC_ALL=C")
	var buf bytes.Buffer
	x.Stdout = &limitedWriter{w: &buf, n: 2 << 20}
	if x.Run() != nil && buf.Len() == 0 {
		return ""
	}
	return buf.String()
}

// fwParseSs reads a line of ss -Hlntu[p] [--cgroup]: the protocol, the
// local address and port, the program (with -p) and the cgroup.
func fwParseSs(line string) (proto string, a netip.Addr, port int, prog, cgroup string, ok bool) {
	f := strings.Fields(line)
	if len(f) < 5 {
		return
	}
	proto = f[0]
	if proto != "tcp" && proto != "udp" {
		return
	}
	local := f[4]
	i := strings.LastIndexByte(local, ':')
	if i < 0 {
		return
	}
	host, p := local[:i], local[i+1:]
	n, err := strconv.Atoi(p)
	if err != nil || n <= 0 || n > 65535 {
		return
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if j := strings.IndexByte(host, '%'); j >= 0 {
		host = host[:j]
	}
	if host == "*" || host == "" {
		a = netip.IPv4Unspecified()
	} else if a, err = netip.ParseAddr(host); err != nil {
		return
	}
	a = a.Unmap()
	for _, x := range f[5:] {
		if v, ok := strings.CutPrefix(x, "users:((\""); ok {
			if j := strings.IndexByte(v, '"'); j > 0 {
				prog = v[:j]
			}
		}
		if v, ok := strings.CutPrefix(x, "cgroup:"); ok {
			cgroup = v
		}
	}
	return proto, a, n, prog, cgroup, true
}

// fwCgroupProg: the program a systemd unit's cgroup runs first, by its name.
func fwCgroupProg(cg string) string {
	if !strings.HasPrefix(cg, "/") || strings.Contains(cg, "..") {
		return ""
	}
	f, err := os.Open(filepath.Join("/sys/fs/cgroup", cg, "cgroup.procs"))
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return ""
	}
	pid, err := strconv.Atoi(strings.TrimSpace(sc.Text()))
	if err != nil || pid <= 0 {
		return ""
	}
	c, _ := readSmall("/proc/" + strconv.Itoa(pid) + "/comm")
	return strings.TrimSpace(c)
}
