//go:build windows

package main

// firewall.go's reading on Windows: the firewall's three networks (on or
// off, and what each does with a connection no rule names), which of them
// the computer is on, and the interface its default route leaves by — one
// PowerShell call, which needs no administrator — and the listening TCP
// ports (ports_windows.go). The rules themselves are not evaluated: most
// name a program rather than a port, and a port with the firewall on is
// "not known" here until the check from the internet says.

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const fwSupported = true

const fwPSScript = "$ErrorActionPreference='SilentlyContinue';" +
	"$p=@(Get-NetFirewallProfile|ForEach-Object{@{n=[string]$_.Name;on=[string]$_.Enabled;in=[string]$_.DefaultInboundAction}});" +
	"$c=@(Get-NetConnectionProfile|ForEach-Object{[string]$_.NetworkCategory});" +
	"$r=Find-NetRoute -RemoteIPAddress 1.1.1.1|Where-Object{$_.InterfaceAlias}|Select-Object -First 1;" +
	"$a=[string]$r.InterfaceAlias;$m='';if($a){$m=[string](Get-NetAdapter -InterfaceAlias $a).PhysicalMediaType};" +
	"@{p=$p;c=$c;a=$a;m=$m}|ConvertTo-Json -Compress -Depth 4"

func fwRead(ctx context.Context) *fwReading {
	rd := &fwReading{docker: map[string]bool{}}
	b := &rd.body
	b.Wall.Kind = "windows"
	b.Read = "user"
	b.Net.Pub = fwPublic4()
	b.Net.V6 = fwGlobal6()
	var st struct {
		P []struct {
			N  string `json:"n"`
			On string `json:"on"`
			In string `json:"in"`
		} `json:"p"`
		C []string `json:"c"`
		A string   `json:"a"`
		M string   `json:"m"`
	}
	if out := fwPowerShell(ctx); out != nil {
		json.Unmarshal(out, &st)
	}
	rd.in = st.A
	rd.own4, rd.lan4, rd.own6 = fwIfaceNet(st.A)
	if fwTunnelAlias(st.A) {
		b.Net.Tunnel = st.A
	}
	switch m := strings.ToLower(st.M); {
	case strings.Contains(m, "802.11") || strings.Contains(m, "wireless"):
		b.Net.Link = "wifi"
	case strings.Contains(m, "802.3"):
		b.Net.Link = "wired"
	}
	active := map[string]bool{}
	for _, c := range st.C {
		switch strings.ToLower(c) {
		case "public":
			active["public"] = true
		case "private":
			active["private"] = true
		case "domainauthenticated":
			active["domain"] = true
		}
	}
	anyOn, activeOn, activeKnown, allowIn := false, false, false, false
	for _, p := range st.P {
		name := strings.ToLower(p.N)
		on := strings.EqualFold(p.On, "True")
		in := "block"
		if strings.EqualFold(p.In, "Allow") {
			in = "allow"
		}
		b.Wall.Profiles = append(b.Wall.Profiles, fwProfile{Name: name, On: on, In: in, Active: active[name]})
		anyOn = anyOn || on
		if active[name] {
			activeKnown = true
			activeOn = activeOn || on
			if on && in == "allow" {
				allowIn = true
			}
		}
	}
	if len(st.P) > 0 {
		on := anyOn
		if activeKnown {
			on = activeOn
		}
		b.Wall.On = &on
		b.Wall.In = fwDeny
		if !on || allowIn {
			b.Wall.In = fwAllow
		}
		rd.eval = func(p fwPacket) (string, int) {
			if !on || allowIn {
				return fwAllow, -1
			}
			return fwUnk, 0
		}
	}
	rows, _ := portsScan(ctx)
	var socks []fwSock
	for _, r := range rows {
		for _, a := range r.Ports {
			socks = append(socks, fwSock{proto: "tcp", addr: fwAnyAddr(a.A), port: a.P, prog: r.Name, user: r.User})
		}
	}
	b.Ports, b.Cut = fwPorts(socks)
	return rd
}

func fwPowerShell(ctx context.Context) []byte {
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if !usableBinary(ps) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", fwPSScript)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	var buf bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &buf, n: 256 << 10}
	if cmd.Run() != nil && buf.Len() == 0 {
		return nil
	}
	return bytes.TrimSpace(buf.Bytes())
}

func fwTunnelAlias(a string) bool {
	s := strings.ToLower(a)
	for _, w := range []string{"tailscale", "wireguard", "openvpn", "vpn", "zerotier", "warp", "nordlynx", "mullvad", "proton", "tap-", "wintun"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}
