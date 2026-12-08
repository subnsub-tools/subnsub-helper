//go:build windows

package main

// The Security tab's logins (logins.go) on Windows: OpenSSH for Windows,
// where it is installed. Its configuration is in %ProgramData%\ssh, its
// log in the event log's OpenSSH/Operational channel (read with wevtutil,
// by its full path), and the keys of an account that is an administrator
// in one file for them all, which the configuration names under a Match
// block. Tailscale SSH is not offered on Windows, so there is none of its
// log to read. Logins at the screen and over Remote Desktop are not read.

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

const loginsTTLOS = time.Minute

const winSSHChannel = "OpenSSH/Operational"

func init() {
	if dir := winSSHDir(); dir != "" {
		sshdConfigPath = filepath.Join(dir, "sshd_config")
	}
	if root := strings.TrimSpace(os.Getenv("SystemRoot")); filepath.IsAbs(root) {
		sshdBinaries = []string{filepath.Join(root, "System32", "OpenSSH", "sshd.exe")}
	}
	loginsWhose = winKeyUsers
}

func winSSHDir() string {
	if pd := strings.TrimSpace(os.Getenv("ProgramData")); filepath.IsAbs(pd) {
		return filepath.Join(pd, "ssh")
	}
	return ""
}

func loginsSupported() bool { return true }

// winKeyUsers is whose keys are read: this helper's own account. Another
// account's folder is not this one's to look into.
func winKeyUsers() []loginsKeyUser {
	me, err := user.Current()
	if err != nil || me.Username == "" || me.HomeDir == "" {
		return nil
	}
	name := me.Username
	if i := strings.LastIndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	return []loginsKeyUser{{name, me.HomeDir, me.Uid}}
}

// winSSHDConfLines is the configuration's own lines, comments and blank
// ones left out, in lower case. Nil where it is not there to read.
func winSSHDConfLines() []string {
	b, _, err := readHead(sshdConfigPath, loginsFileMax)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.ToLower(strings.TrimSpace(l))
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// loginsKeysMoreOS: the one file OpenSSH for Windows takes an
// administrator's keys from, whoever the administrator is, where the
// configuration still names it (it comes with a rule that does, under a
// Match block the reader of the main part leaves aside) and it is there.
func loginsKeysMoreOS() []loginsKeys {
	dir := winSSHDir()
	if dir == "" {
		return nil
	}
	named := false
	for _, l := range winSSHDConfLines() {
		named = named || strings.HasPrefix(l, "authorizedkeysfile") && strings.Contains(l, "administrators_authorized_keys")
	}
	file := filepath.Join(dir, "administrators_authorized_keys")
	if _, err := os.Lstat(file); !named || err != nil && os.IsNotExist(err) {
		return nil
	}
	return loginsKeysRead([]string{file}, []loginsKeyUser{{"administrators", dir, ""}})
}

// loginsListenOS is where OpenSSH's own server listens on the ports: a
// socket some other program holds there is not OpenSSH's.
func loginsListenOS(ports []int) []string {
	want := map[int]bool{}
	for _, p := range ports {
		want[p] = true
	}
	held, _ := winListeners()
	all := winAllProcs()
	seen := map[string]bool{}
	out := []string{}
	for pid, addrs := range held {
		if !strings.EqualFold(all[pid].name, "sshd.exe") {
			continue
		}
		for _, a := range addrs {
			ip, err := netip.ParseAddr(a.A)
			if err != nil || !want[a.P] {
				continue
			}
			if s := netip.AddrPortFrom(ip.Unmap(), uint16(a.P)).String(); !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	sort.Strings(out)
	return out
}

func loginsOpen(path string) (*os.File, error) { return os.Open(path) }

func winWevtutil() string {
	if root := strings.TrimSpace(os.Getenv("SystemRoot")); filepath.IsAbs(root) {
		if p := filepath.Join(root, "System32", "wevtutil.exe"); usableBinary(p) {
			return p
		}
	}
	return ""
}

// The account Windows itself recorded as the writer of an event: OpenSSH's
// server runs as the system, and what its channel holds from anybody else
// (an account at the screen may write to it) is not its word.
const winSystemSID = "S-1-5-18"

type winEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		TimeCreated struct {
			At string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		Execution struct {
			PID int `xml:"ProcessID,attr"`
		} `xml:"Execution"`
		Security struct {
			UserID string `xml:"UserID,attr"`
		} `xml:"Security"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

// winEventText is wevtutil's output as text: UTF-16 where it was asked
// for (/uni:true), whatever it is otherwise.
func winEventText(b []byte) []byte {
	if len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe {
		b = b[2:]
	} else if len(b) < 2 || b[1] != 0 {
		return b
	}
	words := make([]uint16, len(b)/2)
	for i := range words {
		words[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return []byte(string(utf16.Decode(words)))
}

// winSSHLines is the events of OpenSSH's channel as the lines its log has
// elsewhere, in the order given: those OpenSSH's provider wrote as the
// system, from its server's programs. whole is false where the events
// stop short of their end (a read that was cut).
func winSSHLines(text []byte) (out []logLine, whole bool) {
	dec := xml.NewDecoder(io.MultiReader(strings.NewReader("<r>"), bytes.NewReader(text), strings.NewReader("</r>")))
	for {
		tok, err := dec.Token()
		if err != nil {
			return out, err == io.EOF
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "Event" {
			continue
		}
		var ev winEvent
		if dec.DecodeElement(&ev, &se) != nil {
			return out, false
		}
		if ev.System.Provider.Name != "OpenSSH" || ev.System.Security.UserID != winSystemSID || ev.System.Execution.PID <= 0 {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, ev.System.TimeCreated.At)
		if err != nil {
			continue
		}
		l := logLine{at: at, pid: ev.System.Execution.PID}
		for _, d := range ev.Data {
			switch d.Name {
			case "process":
				l.ident = d.Value
			case "payload":
				l.msg = d.Value
			}
		}
		switch l.ident {
		case "sshd", "sshd-session", "sshd-auth":
			if l.msg != "" {
				out = append(out, l)
			}
		}
	}
}

// winLogState is what a wevtutil that failed says of the channel, by the
// system's own number for the error, which it exits with.
func winLogState(err error) string {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		switch ee.ExitCode() {
		case 15007: // ERROR_EVT_CHANNEL_NOT_FOUND: OpenSSH is not installed
			return "absent"
		case 5: // ERROR_ACCESS_DENIED
			return "denied"
		}
	}
	return "error"
}

// loginsReadLogsOS reads OpenSSH's channel of the event log.
func loginsReadLogsOS(ctx context.Context, since, now time.Time) loginsLogs {
	out := loginsLogs{tsSt: "absent"}
	// A server told to log to a file (SyslogFacility LOCAL0) leaves the
	// channel empty; the file is not read here, and an empty channel must
	// not pass for a day without a login.
	for _, l := range winSSHDConfLines() {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "syslogfacility" && strings.HasPrefix(f[1], "local") {
			out.openSt = "unsupported"
			return out
		}
	}
	bin := winWevtutil()
	if bin == "" {
		out.openSt = "error"
		return out
	}
	stamp := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
	q := "*[System[TimeCreated[@SystemTime>='" + stamp(since) + "' and @SystemTime<='" + stamp(now) + "']]]"
	// Newest first, so what is left out of a long one is the oldest.
	cmd := toolCommand(ctx, bin, "qe", winSSHChannel, "/q:"+q, "/rd:true", "/f:xml", "/uni:true")
	var buf bytes.Buffer
	lw := &limitedWriter{w: &buf, n: loginsReadMax}
	cmd.Stdout = lw
	if err := cmd.Run(); err != nil {
		out.openSt = winLogState(err)
		return out
	}
	lines, whole := winSSHLines(winEventText(buf.Bytes()))
	if !whole && !lw.over {
		out.openSt = "error"
		return out
	}
	for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
		lines[i], lines[j] = lines[j], lines[i]
	}
	out.open, out.openCut, out.openSt = sshdEvents(lines), lw.over, "ok"
	// Where the channel starts, when that is after since: its oldest event.
	first := toolCommand(ctx, bin, "qe", winSSHChannel, "/c:1", "/f:xml", "/uni:true")
	var fb bytes.Buffer
	first.Stdout = &limitedWriter{w: &fb, n: 1 << 20}
	if first.Run() == nil {
		dec := xml.NewDecoder(bytes.NewReader(winEventText(fb.Bytes())))
		var ev winEvent
		if dec.Decode(&ev) == nil {
			if at, err := time.Parse(time.RFC3339Nano, ev.System.TimeCreated.At); err == nil && at.After(since) && !at.After(now) {
				out.from = at
			}
		}
	}
	return out
}
