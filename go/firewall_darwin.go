//go:build darwin

package main

// firewall.go's reading on macOS: the application firewall's switch, its
// "block all" and stealth settings and its list of apps (socketfilterfw,
// which any account may ask), the listening ports (ports_darwin.go's lsof
// and netstat, netstat for UDP), and the default route's interface (route).
// pf's rules need root and are not read: macOS ships pf with no rules of
// its own.

import (
	"context"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const fwSupported = true

const fwSocketFilter = "/usr/libexec/ApplicationFirewall/socketfilterfw"

// What listens on the system's own ports, where netstat does not say who.
var fwMacPorts = map[int]string{22: "sshd", 88: "kdc", 445: "smbd", 548: "AppleFileServer", 3283: "ARDAgent", 5900: "screensharingd", 631: "cupsd"}

var fwMacApp = regexp.MustCompile(`(?m)^\s*\d+\s*:\s*(.+?)\s*$\s*^\s*\(\s*(Allow|Block) incoming connections\s*\)`)

func fwRead(ctx context.Context) *fwReading {
	rd := &fwReading{docker: map[string]bool{}}
	b := &rd.body
	rd.in = fwMacRoute(ctx)
	rd.own4, rd.lan4, rd.own6 = fwIfaceNet(rd.in)
	b.Net.Pub = fwPublic4()
	b.Net.V6 = fwGlobal6()
	b.Net.Link = fwMacLink(ctx, rd.in)
	if fwTunnelName(rd.in) {
		b.Net.Tunnel = rd.in
	}
	b.Wall.Kind = "macos"
	b.Read = "user"
	on, okOn := fwMacSwitch(ctx, "--getglobalstate")
	block, _ := fwMacSwitch(ctx, "--getblockall")
	stealth, _ := fwMacSwitch(ctx, "--getstealthmode")
	signed := true
	if out, err := macRun(ctx, fwSocketFilter, "--getallowsigned"); err == nil {
		signed = strings.Contains(strings.ToLower(strings.SplitN(out, "\n", 2)[0]), "enabled")
	}
	apps := map[string]string{}
	if out, err := macRun(ctx, fwSocketFilter, "--listapps"); err == nil {
		for _, m := range fwMacApp.FindAllStringSubmatch(out, -1) {
			act := fwAllow
			if m[2] == "Block" {
				act = fwDeny
			}
			apps[strings.TrimSuffix(m[1], "/")] = act
		}
	}
	if okOn {
		b.Wall.On = &on
		b.Wall.Block, b.Wall.Stealth = block, stealth
		b.Wall.In = fwDeny
		if !on {
			b.Wall.In = fwAllow
		}
		for path, act := range apps {
			if len(b.Rules) >= fwRulesMax {
				break
			}
			b.Rules = append(b.Rules, fwRule{From: "any", Act: act, App: strings.TrimSuffix(filepath.Base(path), ".app")})
		}
	}
	socks, exe := fwMacSocks(ctx)
	b.Ports, b.Cut = fwPorts(socks)
	if okOn {
		rd.eval = func(p fwPacket) (string, int) {
			if !on {
				return fwAllow, -1
			}
			if block {
				return fwDeny, -1
			}
			path := exe[p.proto+"/"+strconv.Itoa(p.dport)]
			for app, act := range apps {
				if path != "" && (path == app || strings.HasPrefix(path, app+"/")) {
					return act, 0
				}
			}
			if signed && fwMacBuiltIn(path) {
				return fwAllow, 0
			}
			return fwUnk, 0
		}
	}
	return rd
}

func fwMacBuiltIn(path string) bool {
	for _, p := range []string{"/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/"} {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// fwMacSwitch reads one of socketfilterfw's switches: on or off, and
// whether it answered.
func fwMacSwitch(ctx context.Context, flag string) (bool, bool) {
	out, err := macRun(ctx, fwSocketFilter, flag)
	if err != nil {
		return false, false
	}
	s := strings.ToLower(out)
	switch {
	case strings.Contains(s, "state = 1") || strings.Contains(s, "state = 2"):
		return true, true
	case strings.Contains(s, "state = 0"):
		return false, true
	case strings.Contains(s, "disabled") || strings.Contains(s, " is off"):
		return false, true
	case strings.Contains(s, "enabled") || strings.Contains(s, " is on"):
		return true, true
	}
	return false, false
}

func fwMacRoute(ctx context.Context) string {
	out, err := macRun(ctx, "/sbin/route", "-n", "get", "default")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && k == "interface" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func fwMacLink(ctx context.Context, dev string) string {
	if dev == "" {
		return ""
	}
	out, err := macRun(ctx, "/usr/sbin/networksetup", "-listallhardwareports")
	if err != nil {
		return ""
	}
	port := ""
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Hardware Port":
			port = v
		case "Device":
			if v != dev {
				continue
			}
			switch {
			case port == "Wi-Fi" || port == "AirPort":
				return "wifi"
			case strings.Contains(port, "Ethernet") || strings.Contains(port, "Thunderbolt") || strings.Contains(port, "LAN"):
				return "wired"
			}
			return ""
		}
	}
	return ""
}

// fwMacSocks is every listening socket, and the program file behind each
// of this account's (by "tcp/<port>").
func fwMacSocks(ctx context.Context) ([]fwSock, map[string]string) {
	exe := map[string]string{}
	var out []fwSock
	rows, _ := portsScan(ctx)
	for _, r := range rows {
		for _, a := range r.Ports {
			s := fwSock{proto: "tcp", addr: fwAnyAddr(a.A), port: a.P, prog: r.Name, user: r.User}
			k := "tcp/" + strconv.Itoa(a.P)
			if r.Kind == "other" {
				s.prog = fwMacPorts[a.P]
				if s.prog != "" {
					exe[k] = "/usr/sbin/" + s.prog
				}
			} else if r.Exe != "" {
				exe[k] = r.Exe
			}
			out = append(out, s)
		}
	}
	if ns := agTool(portsNetstatPaths); ns != "" {
		if txt, err := macRun(ctx, ns, "-an", "-p", "udp"); err == nil {
			for _, line := range strings.Split(txt, "\n") {
				f := strings.Fields(line)
				if len(f) < 5 || !strings.HasPrefix(f[0], "udp") || f[4] != "*.*" {
					continue
				}
				a, ok := portsSplitAddr(f[3], '.')
				if !ok {
					continue
				}
				out = append(out, fwSock{proto: "udp", addr: fwAnyAddr(a.A), port: a.P})
			}
		}
	}
	return out, exe
}
