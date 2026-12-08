package main

// Who logs in to this machine, and how one could, for the dashboard's
// Security tab (operator ruling 2026-12-06: a tab that shows who can reach
// which machine on the tailnet and how each machine is logged in to, SSH
// first; read-only, no alerts). Read when a browser asks, at most every
// loginsTTL:
//
//\tsshd  whether OpenSSH listens, and on which addresses; what its
//\t      configuration lets in (root, passwords, keys); the keys in the
//\t      authorized_keys files this helper may read
//\tlogs  the last 24 hours of OpenSSH's log and of tailscaled's Tailscale
//\t      SSH connections: per source and hour, who got in and who was
//\t      turned away
//
// Who may log in over Tailscale SSH comes with the tailnet frame (tsview.go).
// Nothing here changes anything, and no log line leaves the machine: only
// counts, the addresses connections came from, and the user names they
// asked for. Served over the direct roads alone, to a browser on the
// allowlist, never sent to the relay.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"subnsubmonitor/transport"
)

const (
	// A read gives up after this long.
	loginsTimeout  = 60 * time.Second
	loginsHours    = 24
	loginsMaxSrc   = 12
	loginsMaxUsers = 12
	loginsMaxAs    = 4
	loginsNameMax  = 32
	// Log read at most, per log.
	loginsReadMax = 64 << 20
	// An authorized_keys or configuration file read at most.
	loginsFileMax  = 1 << 20
	loginsKeyUsers = 16
)

// loginsBody is the logins frame's body.
type loginsBody struct {
	V  int    `json:"v"`
	OS string `json:"os"`
	At int64  `json:"at"`
	// From: where the counts start, Unix seconds: 24 hours back, or the
	// start of the system's log when it holds less.
	From int64 `json:"from"`
	// Busy: a read is under way and this is the one before it (or nothing
	// yet); ask again in a few seconds.
	Busy bool         `json:"busy,omitempty"`
	SSHD loginsSSHD   `json:"sshd"`
	Keys []loginsKeys `json:"keys"`
	TS   loginsLog    `json:"ts"`
	Open loginsLog    `json:"open"`
}

type loginsSSHD struct {
	// ok: installed, its configuration read (or none there, so its
	// defaults). absent: not installed. denied: the configuration is not
	// this helper's to read.
	State string `json:"state"`
	// Listen: where it listens now, as address:port.
	Listen []string `json:"listen"`
	Ports  []int    `json:"ports"`
	// Root: PermitRootLogin — yes, prohibit-password, forced-commands-only
	// or no.
	Root string `json:"root"`
	// Pw, Kbd, Key: PasswordAuthentication, KbdInteractiveAuthentication,
	// PubkeyAuthentication.
	Pw  bool `json:"pw"`
	Kbd bool `json:"kbd"`
	Key bool `json:"key"`
	// Match: there are Match blocks, which may change these for some
	// connections.
	Match bool `json:"match,omitempty"`
}

type loginsKeys struct {
	User string `json:"user"`
	// ok: read. none: no file. denied: not this helper's to read.
	State string   `json:"state"`
	N     int      `json:"n"`
	Types []string `json:"types,omitempty"`
	// Forced: keys that run one command and nothing else (command=).
	Forced int `json:"forced,omitempty"`
	// From: keys taken only from some addresses (from=).
	From int `json:"from,omitempty"`
}

type loginsLog struct {
	// ok. absent: nothing to read. denied: the log is not this helper's to
	// read. unsupported: not read on this system. error.
	State string `json:"state"`
	Ok    int    `json:"ok"`
	Fail  int    `json:"fail"`
	// Per hour, [0] the hour just gone.
	OkH   []int `json:"okh"`
	FailH []int `json:"failh"`
	// Pty: of Ok, the sessions with a terminal (Tailscale SSH).
	Pty int `json:"pty,omitempty"`
	// Of all, what came from the internet (loginsPublic), whether or not
	// its address is among Src: how many addresses, logins and refusals,
	// and the logins per hour.
	PubN    int         `json:"pn"`
	PubOk   int         `json:"pok"`
	PubFail int         `json:"pfail"`
	PubOkH  []int       `json:"pokh"`
	Src     []loginsSrc `json:"src"`
	// Rest: the sources past Src, together; its N is how many.
	Rest *loginsSrc `json:"rest,omitempty"`
	// Users: the names asked for and refused, most first.
	Users []loginsUser `json:"users,omitempty"`
	Last  int64        `json:"last,omitempty"`
	// Cut: there was more log than is read.
	Cut bool `json:"cut,omitempty"`
}

type loginsSrc struct {
	IP    string   `json:"ip,omitempty"`
	N     int      `json:"n,omitempty"`
	Ok    int      `json:"ok"`
	Fail  int      `json:"fail"`
	OkH   []int    `json:"okh"`
	FailH []int    `json:"failh"`
	As    []string `json:"as,omitempty"`
	Last  int64    `json:"last"`
}

type loginsUser struct {
	Name string `json:"name"`
	N    int    `json:"n"`
}

// loginEvent is one login, or one connection that asked for a user and
// was not let in.
type loginEvent struct {
	at   time.Time
	ip   string
	user string
	ok   bool
	pty  bool
}

// logLine is one line of a system log.
type logLine struct {
	at    time.Time
	ident string
	pid   int
	msg   string
}

// loginsLogs is what the platform's logs said over the span: OpenSSH's
// connections and Tailscale SSH's, each log's state, and where the logs
// start when that is later than asked.
type loginsLogs struct {
	open, ts       []loginEvent
	openSt, tsSt   string
	openCut, tsCut bool
	from           time.Time
}

// Per platform (logins_linux.go, logins_darwin.go, logins_other.go);
// variables for the tests.
var (
	loginsListen   = loginsListenOS
	loginsReadLogs = loginsReadLogsOS
	loginsWhose    = loginsKeyUsersNow
	// Keys kept where no pattern of the configuration's main part names
	// (Windows: the administrators' one file).
	loginsKeysMore = loginsKeysMoreOS
	// A request waits this long for a read under way before it is answered
	// with what there is.
	loginsWait = 8 * time.Second
)

var loginsCache struct {
	sync.Mutex
	at      time.Time
	body    *loginsBody
	running chan struct{}
}

// loginsNow is the machine's logins, read afresh at most every loginsTTL.
// A slow read does not hold a request past loginsWait: it is answered with
// the last reading, marked busy.
func loginsNow() *loginsBody {
	loginsCache.Lock()
	if b := loginsCache.body; b != nil && time.Since(loginsCache.at) < loginsTTLOS {
		loginsCache.Unlock()
		return b
	}
	done := loginsCache.running
	if done == nil {
		done = make(chan struct{})
		loginsCache.running = done
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), loginsTimeout)
			b := loginsRead(ctx, time.Now())
			cancel()
			loginsCache.Lock()
			loginsCache.body, loginsCache.at, loginsCache.running = b, time.Now(), nil
			loginsCache.Unlock()
			close(done)
		}()
	}
	last := loginsCache.body
	loginsCache.Unlock()
	t := time.NewTimer(loginsWait)
	defer t.Stop()
	select {
	case <-done:
		loginsCache.Lock()
		defer loginsCache.Unlock()
		return loginsCache.body
	case <-t.C:
	}
	if last == nil {
		now := time.Now()
		return &loginsBody{V: 1, OS: runtime.GOOS, At: now.Unix(), From: now.Add(-loginsHours * time.Hour).Unix(), Busy: true,
			SSHD: loginsSSHD{State: "error", Listen: []string{}, Ports: []int{}}, Keys: []loginsKeys{},
			TS: loginsEmpty("error"), Open: loginsEmpty("error")}
	}
	c := *last
	c.Busy = true
	return &c
}

func loginsRead(ctx context.Context, now time.Time) *loginsBody {
	since := now.Add(-loginsHours * time.Hour)
	b := &loginsBody{V: 1, OS: runtime.GOOS, At: now.Unix(), From: since.Unix()}
	conf := sshdLoad(sshdConfigPath)
	var listen []string
	if conf.state() != "absent" {
		listen = loginsListen(conf.allPorts())
	}
	b.SSHD = conf.view(listen)
	if runtime.GOOS == "windows" {
		// OpenSSH for Windows has no keyboard-interactive way in, and
		// PermitRootLogin is about an account Windows does not have.
		b.SSHD.Kbd, b.SSHD.Root = false, ""
	}
	b.Keys = append(loginsKeysRead(conf.keyFiles(), loginsWhose()), loginsKeysMore()...)
	lg := loginsReadLogs(ctx, since, now)
	if lg.from.After(since) {
		b.From = lg.from.Unix()
	}
	b.Open = loginsTally(lg.open, lg.openSt, now)
	b.Open.Cut = lg.openCut
	b.TS = loginsTally(lg.ts, lg.tsSt, now)
	b.TS.Cut = lg.tsCut
	return b
}

func loginsEmpty(state string) loginsLog {
	return loginsLog{State: state, OkH: make([]int, loginsHours), FailH: make([]int, loginsHours), Src: []loginsSrc{}, PubOkH: make([]int, loginsHours)}
}

// loginsPublic: an address on the internet, not the tailnet's, a LAN's or
// this machine's (tsPublic4 for IPv4; for IPv6 the tailnet's fd7a:115c:a1e0::
// is among the private ones).
func loginsPublic(s string) bool {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	if a = a.Unmap(); a.Is4() {
		return tsPublic4(a)
	}
	return a.IsGlobalUnicast() && !a.IsPrivate()
}

// loginsFile opens a file to read, and only a regular file: a pipe or a
// device where a file should be (an authorized_keys in someone's home
// folder) could hold the read for good. It opens nothing in a Photos or
// Music library (private.go), whatever links lead there.
func loginsFile(path string) (*os.File, error) {
	// Nor one in a folder macOS asks the person at the Mac about.
	if filepath.IsAbs(path) && (filesGuarded(path) || privateIn(path)) {
		return nil, os.ErrPermission
	}
	f, err := loginsOpen(path)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, os.ErrPermission
	}
	return f, nil
}

// loginsTally is a log's events as the frame carries them: totals, per
// hour, per source (the most active first, the rest together) and the
// names refused.
func loginsTally(evs []loginEvent, state string, now time.Time) loginsLog {
	out := loginsEmpty(state)
	if state != "ok" {
		return out
	}
	by := map[string]*loginsSrc{}
	users := map[string]int{}
	for _, e := range evs {
		age := now.Sub(e.at)
		if age < 0 {
			age = 0
		}
		h := int(age / time.Hour)
		if h >= loginsHours {
			continue
		}
		s, pub := by[e.ip], loginsPublic(e.ip)
		if s == nil {
			s = &loginsSrc{IP: e.ip, OkH: make([]int, loginsHours), FailH: make([]int, loginsHours)}
			by[e.ip] = s
			if pub {
				out.PubN++
			}
		}
		if e.ok {
			out.Ok++
			out.OkH[h]++
			s.Ok++
			s.OkH[h]++
			if e.pty {
				out.Pty++
			}
			if pub {
				out.PubOk++
				out.PubOkH[h]++
			}
		} else {
			out.Fail++
			out.FailH[h]++
			s.Fail++
			s.FailH[h]++
			if pub {
				out.PubFail++
			}
			if e.user != "" {
				users[e.user]++
			}
		}
		if e.user != "" && len(s.As) < loginsMaxAs && !loginsHas(s.As, e.user) {
			s.As = append(s.As, e.user)
		}
		if t := e.at.Unix(); t > s.Last {
			s.Last = t
		}
		if t := e.at.Unix(); t > out.Last {
			out.Last = t
		}
	}
	list := make([]*loginsSrc, 0, len(by))
	for _, s := range by {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Ok+a.Fail != b.Ok+b.Fail {
			return a.Ok+a.Fail > b.Ok+b.Fail
		}
		if a.Last != b.Last {
			return a.Last > b.Last
		}
		return a.IP < b.IP
	})
	for i, s := range list {
		if i < loginsMaxSrc {
			out.Src = append(out.Src, *s)
			continue
		}
		if out.Rest == nil {
			out.Rest = &loginsSrc{OkH: make([]int, loginsHours), FailH: make([]int, loginsHours)}
		}
		r := out.Rest
		r.N++
		r.Ok += s.Ok
		r.Fail += s.Fail
		for h := range s.OkH {
			r.OkH[h] += s.OkH[h]
			r.FailH[h] += s.FailH[h]
		}
		if s.Last > r.Last {
			r.Last = s.Last
		}
	}
	for n, c := range users {
		out.Users = append(out.Users, loginsUser{Name: n, N: c})
	}
	sort.Slice(out.Users, func(i, j int) bool {
		if out.Users[i].N != out.Users[j].N {
			return out.Users[i].N > out.Users[j].N
		}
		return out.Users[i].Name < out.Users[j].Name
	})
	if len(out.Users) > loginsMaxUsers {
		out.Users = out.Users[:loginsMaxUsers]
	}
	return out
}

func loginsHas(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// loginsName keeps a user name printable and short; "" for none.
func loginsName(s string) string {
	return tsClean(s, loginsNameMax)
}

// loginsIP is a connection's source address, without its port or zone;
// "" when it is not an address.
func loginsIP(s string) string {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().WithZone("").String()
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return a.Unmap().WithZone("").String()
	}
	return ""
}

/* ── OpenSSH's log ── */

var (
	// The name a client asks for is written into these lines as it came,
	// spaces and all, so each is read from its end, where sshd writes the
	// address the connection came from: a name with an address in it moves
	// nothing.
	// After the address, a key's description may follow, and a
	// certificate's ID in it is the client's to write too: such a line
	// is taken only when its name holds no address of its own (sshdAuth).
	sshdAccepted = regexp.MustCompile(`^Accepted \S+ for (.+) from (\S+) port \d+(?: ssh2)?(: .*)?$`)
	sshdFailed   = regexp.MustCompile(`^Failed \S+ for (?:invalid user )?(.*) from (\S+) port \d+(?: ssh2)?(: .*)?$`)
	sshdFromIn   = regexp.MustCompile(` from \S+ port \d+(?: ssh2)?: `)
	sshdInvalid  = regexp.MustCompile(`^Invalid user (.*) from (\S+)(?: port \d+)?$`)
	sshdClosed   = regexp.MustCompile(`^(?:Connection closed by|Disconnected from) (?:authenticating|invalid) user (.*) (\S+) port \d+$`)
	sshdMaxTries = regexp.MustCompile(`^(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?(.*) from (\S+) port \d+(?: ssh2)?$`)
	sshdRefused  = regexp.MustCompile(`^User (\S+) from (\S+) not allowed because`)
	// The lines that end a connection, so its process number may be used
	// again by the next.
	// ("Received disconnect from" is not one: "Disconnected from" follows
	// it.)
	sshdEnd = regexp.MustCompile(`^(?:Connection closed by|Disconnected from|Disconnecting |Connection reset by|Timeout before authentication)`)
)

// sshdIdents are the names OpenSSH logs under: sshd, and since 9.8 the
// per-connection sshd-session (and sshd-auth, 10.0).
var sshdIdents = map[string]bool{"sshd": true, "sshd-session": true, "sshd-auth": true}

// sshdEvents is OpenSSH's log as connections: one event each for those that
// asked for a user, a login when one was accepted, else a refusal. A
// connection is known by its process number, under which every line of it
// is logged, the ones from before it was let in included (whatever name it
// logs under: since 9.8 sshd starts each as sshd-session).
// sshdAuth reads an Accepted or Failed line; nil when it could be read
// two ways: a key's description after the address, and before it a name
// with an address of its own.
func sshdAuth(re *regexp.Regexp, msg string) []string {
	m := re.FindStringSubmatch(msg)
	if m == nil || (m[3] != "" && sshdFromIn.MatchString(m[1])) {
		return nil
	}
	return m
}

func sshdEvents(lines []logLine) []loginEvent {
	type conn struct {
		at   time.Time
		ip   string
		user string
		ok   bool
		fail bool
	}
	open := map[string]*conn{}
	var out []loginEvent
	flush := func(k string) {
		c := open[k]
		delete(open, k)
		if c == nil || c.ip == "" {
			return
		}
		if c.ok || c.fail {
			out = append(out, loginEvent{at: c.at, ip: c.ip, user: c.user, ok: c.ok})
		}
	}
	for _, l := range lines {
		if !sshdIdents[l.ident] {
			continue
		}
		k := strconv.Itoa(l.pid)
		msg := strings.TrimSuffix(strings.TrimSpace(l.msg), " [preauth]")
		var m []string
		ok := false
		switch {
		case sshdAccepted.MatchString(msg):
			m = sshdAuth(sshdAccepted, msg)
			ok = m != nil
		case sshdFailed.MatchString(msg):
			m = sshdAuth(sshdFailed, msg)
		case sshdInvalid.MatchString(msg):
			m = sshdInvalid.FindStringSubmatch(msg)
		case sshdClosed.MatchString(msg):
			m = sshdClosed.FindStringSubmatch(msg)
		case sshdMaxTries.MatchString(msg):
			m = sshdMaxTries.FindStringSubmatch(msg)
		case sshdRefused.MatchString(msg):
			m = sshdRefused.FindStringSubmatch(msg)
		}
		if m != nil {
			c := open[k]
			if c == nil {
				c = &conn{}
				open[k] = c
			}
			if ip := loginsIP(m[2]); ip != "" {
				c.ip = ip
			}
			if u := loginsName(m[1]); u != "" && (c.user == "" || ok) {
				c.user = u
			}
			if ok {
				c.ok = true
			} else {
				c.fail = true
			}
			if !c.ok || ok {
				c.at = l.at
			}
		}
		// A login is settled when it is accepted; a refusal when the
		// connection ends.
		if ok || sshdEnd.MatchString(msg) {
			flush(k)
		}
	}
	keys := make([]string, 0, len(open))
	for k := range open {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		flush(k)
	}
	return out
}

/* ── tailscaled's log: Tailscale SSH ── */

var (
	tsConnRe    = regexp.MustCompile(`^ssh-conn-(\S+): handling conn: (\S+)->(.+)@(\S+)$`)
	tsSessionRe = regexp.MustCompile(`^ssh-conn-(\S+): starting session: (\S+)$`)
	tsPtyRe     = regexp.MustCompile(`^ssh-session\(([^)]+)\): starting pty command`)
	// What tailscaled writes when it turns a connection away: no rule lets
	// the device in, or the check a rule asks for did not come back. A rule
	// that rejects, and a name no rule maps, leave no line of their own.
	tsDeniedRe = regexp.MustCompile(`^ssh-conn-(\S+): (?:tailnet policy does not permit you to SSH|failed to evaluate tailnet policy|failed to fetch next SSH action)`)
)

// tsEvents is tailscaled's log as Tailscale SSH connections: a login for
// each that started a session (with a terminal or not), a refusal for each
// tailscaled says it turned away. One with neither is not counted: it may
// only have forwarded a port, or still be waiting for its check, and the
// connections a rejecting rule or an unmapped name turned away look the
// same.
func tsEvents(lines []logLine) []loginEvent {
	type conn struct {
		at   time.Time
		ip   string
		user string
		ok   bool
		fail bool
		pty  bool
	}
	conns := map[string]*conn{}
	order := []string{}
	sess := map[string]string{}
	for _, l := range lines {
		if l.ident != "tailscaled" {
			continue
		}
		msg := strings.TrimSpace(l.msg)
		if m := tsConnRe.FindStringSubmatch(msg); m != nil {
			ip := loginsIP(m[2])
			if ip == "" {
				continue
			}
			if conns[m[1]] == nil {
				order = append(order, m[1])
			}
			conns[m[1]] = &conn{at: l.at, ip: ip, user: loginsName(m[3])}
			continue
		}
		if m := tsSessionRe.FindStringSubmatch(msg); m != nil {
			if c := conns[m[1]]; c != nil {
				c.ok, c.at = true, l.at
				sess[m[2]] = m[1]
			}
			continue
		}
		if m := tsDeniedRe.FindStringSubmatch(msg); m != nil {
			if c := conns[m[1]]; c != nil && !c.ok {
				c.fail, c.at = true, l.at
			}
			continue
		}
		if m := tsPtyRe.FindStringSubmatch(msg); m != nil {
			if c := conns[sess[m[1]]]; c != nil {
				c.pty = true
			}
		}
	}
	var out []loginEvent
	for _, id := range order {
		c := conns[id]
		if !c.ok && !c.fail {
			continue
		}
		out = append(out, loginEvent{at: c.at, ip: c.ip, user: c.user, ok: c.ok, pty: c.pty})
	}
	return out
}

/* ── log lines ── */

// parseShortUnix reads one line of journalctl -o short-unix:
// "1796559146.482754 host ident[pid]: message".
func parseShortUnix(s string) (logLine, bool) {
	ts, rest, ok := strings.Cut(s, " ")
	if !ok {
		return logLine{}, false
	}
	sec, frac, _ := strings.Cut(ts, ".")
	n, err := strconv.ParseInt(sec, 10, 64)
	if err != nil {
		return logLine{}, false
	}
	var ns int64
	if frac != "" {
		if len(frac) > 9 {
			frac = frac[:9]
		}
		f, err := strconv.ParseInt(frac, 10, 64)
		if err != nil {
			return logLine{}, false
		}
		for i := len(frac); i < 9; i++ {
			f *= 10
		}
		ns = f
	}
	_, rest, ok = strings.Cut(rest, " ")
	if !ok {
		return logLine{}, false
	}
	l, ok := parseIdentMsg(rest)
	l.at = time.Unix(n, ns)
	return l, ok
}

// parseIdentMsg reads "ident[pid]: message" (or "ident: message").
func parseIdentMsg(s string) (logLine, bool) {
	head, msg, ok := strings.Cut(s, ": ")
	if !ok || head == "" || strings.ContainsAny(head, " \t") {
		return logLine{}, false
	}
	l := logLine{ident: head, msg: msg}
	if i := strings.IndexByte(head, '['); i > 0 && strings.HasSuffix(head, "]") {
		l.ident = head[:i]
		l.pid, _ = strconv.Atoi(head[i+1 : len(head)-1])
	}
	return l, true
}

// parseSyslog reads one line of a syslog file: "Dec  6 13:08:01 host
// ident[pid]: message", or with an RFC 3339 time first. The classic form
// has no year: the year that puts it nearest before now.
func parseSyslog(s string, now time.Time, loc *time.Location) (logLine, bool) {
	var at time.Time
	var rest string
	if len(s) > 16 && s[3] == ' ' && s[6] == ' ' && s[9] == ':' {
		t, err := time.ParseInLocation("Jan _2 15:04:05", s[:15], loc)
		if err != nil {
			return logLine{}, false
		}
		at = time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, loc)
		if at.After(now.Add(24 * time.Hour)) {
			at = at.AddDate(-1, 0, 0)
		}
		rest = s[16:]
	} else {
		ts, r, ok := strings.Cut(s, " ")
		if !ok {
			return logLine{}, false
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return logLine{}, false
		}
		at, rest = t, r
	}
	_, rest, ok := strings.Cut(rest, " ")
	if !ok {
		return logLine{}, false
	}
	l, ok := parseIdentMsg(rest)
	l.at = at
	return l, ok
}

// readTail is the end of a file, at most max bytes, from a line's start.
func readTail(path string, max int64) ([]byte, bool, error) {
	f, err := loginsFile(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	cut := false
	if fi.Size() > max {
		if _, err := f.Seek(fi.Size()-max, io.SeekStart); err != nil {
			return nil, false, err
		}
		cut = true
	}
	b, err := io.ReadAll(io.LimitReader(f, max))
	if err != nil {
		return nil, false, err
	}
	if cut {
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	return b, cut, nil
}

// syslogLines is the lines of the syslog files that name one of idents,
// since a time; the state is ok, denied (a file is there and not this
// helper's to read) or absent.
func syslogLines(files []string, idents map[string]bool, since, now time.Time) ([]logLine, string, bool) {
	state, cut := "absent", false
	var out []logLine
	for _, f := range files {
		b, c, err := readTail(f, loginsReadMax/4)
		if err != nil {
			if os.IsPermission(err) && state == "absent" {
				state = "denied"
			}
			continue
		}
		state = "ok"
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		first := true
		for sc.Scan() {
			l, ok := parseSyslog(sc.Text(), now, time.Local)
			if !ok {
				continue
			}
			if first {
				// What is cut off the start of the file is older than the
				// span only if the first line kept is.
				cut = cut || (c && l.at.After(since))
				first = false
			}
			if idents[l.ident] && !l.at.Before(since) {
				out = append(out, l)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].at.Before(out[j].at) })
	return out, state, cut
}

// procListen is the listening sockets on the wanted ports in a Linux
// /proc/net/tcp or tcp6 table, as address:port.
func procListen(table string, want map[int]bool) []string {
	var out []string
	for i, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 4 || f[3] != "0A" {
			continue
		}
		h, p, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseUint(p, 16, 16)
		if err != nil || !want[int(port)] {
			continue
		}
		b, err := hex.DecodeString(h)
		if err != nil || (len(b) != 4 && len(b) != 16) {
			continue
		}
		// Each 32-bit word in the host's order, which is little-endian on
		// everything this runs on.
		for j := 0; j+4 <= len(b); j += 4 {
			b[j], b[j+1], b[j+2], b[j+3] = b[j+3], b[j+2], b[j+1], b[j]
		}
		a, ok := netip.AddrFromSlice(b)
		if !ok {
			continue
		}
		if a.Is4In6() {
			a = a.Unmap()
		}
		out = append(out, netip.AddrPortFrom(a, uint16(port)).String())
	}
	return out
}

// netstatListen is the listening sockets on the ports in a Mac's
// netstat -an table: "tcp46 0 0 *.22 *.* LISTEN".
func netstatListen(table string, ports []int) []string {
	want := map[int]bool{}
	for _, p := range ports {
		want[p] = true
	}
	seen := map[string]bool{}
	out := []string{}
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || f[5] != "LISTEN" || !strings.HasPrefix(f[0], "tcp") {
			continue
		}
		i := strings.LastIndexByte(f[3], '.')
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(f[3][i+1:])
		if err != nil || !want[port] {
			continue
		}
		var addrs []string
		switch h := f[3][:i]; {
		case h == "*" && f[0] == "tcp4":
			addrs = []string{"0.0.0.0"}
		case h == "*" && f[0] == "tcp6":
			addrs = []string{"[::]"}
		case h == "*":
			addrs = []string{"0.0.0.0", "[::]"}
		case strings.Contains(h, ":"):
			addrs = []string{"[" + h + "]"}
		default:
			addrs = []string{h}
		}
		for _, a := range addrs {
			s := a + ":" + strconv.Itoa(port)
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	sort.Strings(out)
	return out
}

// parseMacLog reads one line of the Mac's log show --style syslog:
// "2026-12-06 13:08:01.123456+0800  host sshd-session[123]: message", the
// message sometimes after the sender in parentheses.
func parseMacLog(s string) (logLine, bool) {
	f := strings.Fields(s)
	if len(f) < 4 {
		return logLine{}, false
	}
	at, err := time.Parse("2006-01-02 15:04:05.000000-0700", f[0]+" "+f[1])
	if err != nil {
		return logLine{}, false
	}
	i := strings.Index(s, f[2])
	if i < 0 {
		return logLine{}, false
	}
	rest := strings.TrimLeft(s[i+len(f[2]):], " \t")
	l, ok := parseIdentMsg(rest)
	if !ok {
		return logLine{}, false
	}
	if strings.HasPrefix(l.msg, "(") {
		if j := strings.Index(l.msg, ") "); j > 0 {
			l.msg = l.msg[j+2:]
		}
	}
	l.at = at
	return l, true
}

/* ── sshd's configuration ── */

var sshdConfigPath = "/etc/ssh/sshd_config"

// sshdBinaries are where sshd is installed; a variable for the tests.
var sshdBinaries = []string{"/usr/sbin/sshd", "/usr/bin/sshd", "/usr/local/sbin/sshd"}

type sshdConf struct {
	found, denied bool
	ports         []int
	listen        []string
	root          string
	pw, kbd, key  string
	akf           []string
	match         bool
}

// sshdLoad reads sshd's configuration the way sshd does where it decides
// these: the first value given wins, Include files read where they are
// named, and what is under a Match block left aside (it holds only for the
// connections it matches).
func sshdLoad(path string) sshdConf {
	var c sshdConf
	sshdRead(&c, path, 0, false)
	return c
}

// sshdRead reads one file; inMatch: it is included from under a Match
// block. A Match block ends at the next Match line or at the end of its
// file: one in an included file does not reach back into the file that
// included it.
func sshdRead(c *sshdConf, path string, depth int, inMatch bool) {
	if depth > 8 {
		return
	}
	base := inMatch
	b, _, err := readHead(path, loginsFileMax)
	if err != nil {
		if os.IsPermission(err) {
			c.denied = true
		}
		return
	}
	if depth == 0 {
		c.found = true
	}
	for _, line := range strings.Split(string(b), "\n") {
		kw, args := sshdWords(line)
		if kw == "" {
			continue
		}
		if kw == "match" {
			// "Match all" holds for every connection, so what follows is
			// as good as outside a block (unless this file is included
			// from under one).
			if len(args) == 1 && strings.EqualFold(args[0], "all") {
				inMatch = base
			} else {
				c.match = true
				inMatch = true
			}
			continue
		}
		if kw == "include" {
			for _, p := range args {
				if !filepath.IsAbs(p) {
					p = filepath.Join(filepath.Dir(sshdConfigPath), p)
				}
				ms, _ := filepath.Glob(p)
				sort.Strings(ms)
				for _, m := range ms {
					sshdRead(c, m, depth+1, inMatch)
				}
			}
			continue
		}
		if inMatch || len(args) == 0 {
			continue
		}
		first := strings.ToLower(args[0])
		switch kw {
		case "port":
			for _, a := range args {
				if n, err := strconv.Atoi(a); err == nil && n > 0 && n < 65536 && len(c.ports) < 16 {
					c.ports = append(c.ports, n)
				}
			}
		case "listenaddress":
			if len(c.listen) < 32 {
				c.listen = append(c.listen, args[0])
			}
		case "permitrootlogin":
			if c.root == "" {
				c.root = first
			}
		case "passwordauthentication":
			if c.pw == "" {
				c.pw = first
			}
		case "kbdinteractiveauthentication", "challengeresponseauthentication":
			if c.kbd == "" {
				c.kbd = first
			}
		case "pubkeyauthentication":
			if c.key == "" {
				c.key = first
			}
		case "authorizedkeysfile":
			if c.akf == nil {
				c.akf = append([]string{}, args...)
			}
		}
	}
}

// sshdWords is a configuration line's keyword, lowercase, and its
// arguments: "Keyword arg…" or "Keyword=arg", with double quotes around
// an argument that holds spaces.
func sshdWords(line string) (string, []string) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return "", nil
	}
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return strings.ToLower(line), nil
	}
	kw := strings.ToLower(line[:i])
	rest := strings.TrimLeft(line[i:], " \t")
	rest = strings.TrimLeft(strings.TrimPrefix(rest, "="), " \t")
	var args []string
	for rest != "" && len(args) < 64 {
		if rest[0] == '#' {
			break
		}
		var a string
		if rest[0] == '"' {
			j := strings.IndexByte(rest[1:], '"')
			if j < 0 {
				a, rest = rest[1:], ""
			} else {
				a, rest = rest[1:1+j], rest[2+j:]
			}
		} else {
			j := strings.IndexAny(rest, " \t")
			if j < 0 {
				a, rest = rest, ""
			} else {
				a, rest = rest[:j], rest[j:]
			}
		}
		args = append(args, a)
		rest = strings.TrimLeft(rest, " \t")
	}
	return kw, args
}

func (c sshdConf) state() string {
	switch {
	case c.denied:
		// A file it reads (an Include among them) is not this helper's to
		// read: what that file sets, and so what holds, is not known.
		return "denied"
	case c.found:
		return "ok"
	}
	for _, p := range sshdBinaries {
		if _, err := os.Stat(p); err == nil {
			return "ok"
		}
	}
	return "absent"
}

// allPorts is every port sshd listens on: Port's (22 by default) and those
// a ListenAddress names.
func (c sshdConf) allPorts() []int {
	ports := append([]int{}, c.ports...)
	if len(ports) == 0 {
		ports = []int{22}
	}
	for _, l := range c.listen {
		if ap, err := netip.ParseAddrPort(l); err == nil {
			ports = append(ports, int(ap.Port()))
		} else if h, p, ok := strings.Cut(l, ":"); ok && !strings.Contains(p, ":") && h != "" {
			if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
				ports = append(ports, n)
			}
		}
	}
	sort.Ints(ports)
	out := ports[:0]
	for i, p := range ports {
		if i == 0 || p != ports[i-1] {
			out = append(out, p)
		}
	}
	return out
}

func sshdYes(v string, def bool) bool {
	switch v {
	case "yes":
		return true
	case "no":
		return false
	}
	return def
}

func (c sshdConf) view(listen []string) loginsSSHD {
	v := loginsSSHD{State: c.state(), Listen: listen, Ports: c.allPorts(), Match: c.match}
	if v.Listen == nil {
		v.Listen = []string{}
	}
	switch c.root {
	case "yes", "no", "forced-commands-only", "prohibit-password":
		v.Root = c.root
	case "without-password":
		v.Root = "prohibit-password"
	default:
		v.Root = "prohibit-password"
	}
	v.Pw = sshdYes(c.pw, true)
	v.Kbd = sshdYes(c.kbd, true)
	v.Key = sshdYes(c.key, true)
	if v.State == "absent" {
		v.Ports = []int{}
	}
	return v
}

// keyFiles is AuthorizedKeysFile's patterns: %h the home folder, %u the
// user, %U the user's number, %% a percent sign; relative to the home
// folder; "none" for none.
func (c sshdConf) keyFiles() []string {
	if c.akf == nil {
		return []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}
	}
	out := []string{}
	for _, a := range c.akf {
		if strings.EqualFold(a, "none") {
			continue
		}
		out = append(out, a)
	}
	return out
}

// readHead is the start of a file, at most max bytes; the bool says there
// was more.
func readHead(path string, max int64) ([]byte, bool, error) {
	f, err := loginsFile(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(b)) > max {
		return b[:max], true, nil
	}
	return b, false, nil
}

/* ── authorized_keys ── */

var authKeyTypes = map[string]string{
	"ssh-rsa": "RSA", "ssh-dss": "DSA", "ssh-ed25519": "ED25519",
	"ecdsa-sha2-nistp256": "ECDSA", "ecdsa-sha2-nistp384": "ECDSA", "ecdsa-sha2-nistp521": "ECDSA",
	"sk-ssh-ed25519@openssh.com": "ED25519-SK", "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA-SK",
	"ssh-rsa-cert-v01@openssh.com": "RSA", "ssh-ed25519-cert-v01@openssh.com": "ED25519",
	"ecdsa-sha2-nistp256-cert-v01@openssh.com": "ECDSA",
}

// authKeyLine reads one line of an authorized_keys file: the key's type,
// whether its options limit it to one command, or to some addresses.
func authKeyLine(s string) (typ string, forced, from, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" || s[0] == '#' {
		return "", false, false, false
	}
	first := s
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		first = s[:i]
	}
	if t, k := authKeyTypes[first]; k {
		return t, false, false, true
	}
	// Options first: up to the first space outside double quotes.
	inQ, end := false, len(s)
	var opts []string
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && inQ && i+1 < len(s):
			i++
		case c == '"':
			inQ = !inQ
		case c == ',' && !inQ:
			opts = append(opts, s[start:i])
			start = i + 1
		case (c == ' ' || c == '\t') && !inQ:
			end = i
		}
		if end != len(s) {
			break
		}
	}
	opts = append(opts, s[start:end])
	rest := strings.TrimSpace(s[min(end, len(s)):])
	kt := rest
	if i := strings.IndexAny(rest, " \t"); i >= 0 {
		kt = rest[:i]
	}
	t, k := authKeyTypes[kt]
	if !k {
		return "", false, false, false
	}
	for _, o := range opts {
		name, _, _ := strings.Cut(strings.TrimSpace(o), "=")
		switch strings.ToLower(name) {
		case "command":
			forced = true
		case "from":
			from = true
		}
	}
	return t, forced, from, true
}

// loginsKeyUser is a local account whose keys are counted.
type loginsKeyUser struct {
	name, home, uid string
}

// loginsKeyUsersNow is whose keys are read: this helper's own user and
// root, and as root also each account with a shell in /etc/passwd.
func loginsKeyUsersNow() []loginsKeyUser {
	var out []loginsKeyUser
	seen := map[string]bool{}
	add := func(u loginsKeyUser) {
		if u.name != "" && u.home != "" && !seen[u.name] && len(out) < loginsKeyUsers {
			seen[u.name] = true
			out = append(out, u)
		}
	}
	if me, err := user.Current(); err == nil {
		add(loginsKeyUser{me.Username, me.HomeDir, me.Uid})
	}
	if r, err := user.Lookup("root"); err == nil {
		add(loginsKeyUser{r.Username, r.HomeDir, r.Uid})
	}
	if os.Geteuid() == 0 {
		if b, _, err := readHead("/etc/passwd", loginsFileMax); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				f := strings.Split(line, ":")
				if len(f) < 7 {
					continue
				}
				uid, err := strconv.Atoi(f[2])
				shell := strings.TrimSpace(f[6])
				if err != nil || uid < 1000 || uid >= 60000 || strings.HasSuffix(shell, "nologin") || strings.HasSuffix(shell, "/false") || shell == "" {
					continue
				}
				add(loginsKeyUser{f[0], f[5], f[2]})
			}
		}
	}
	return out
}

func loginsKeysRead(patterns []string, users []loginsKeyUser) []loginsKeys {
	out := []loginsKeys{}
	for _, u := range users {
		k := loginsKeys{User: loginsName(u.name), State: "none"}
		types := map[string]bool{}
		read, denied := false, false
		for _, p := range patterns {
			p = strings.NewReplacer("%%", "%", "%h", u.home, "%u", u.name, "%U", u.uid).Replace(p)
			if !filepath.IsAbs(p) {
				p = filepath.Join(u.home, p)
			}
			b, _, err := readHead(p, loginsFileMax)
			if err != nil {
				if !os.IsNotExist(err) {
					denied = true
				}
				continue
			}
			read = true
			for _, line := range strings.Split(string(b), "\n") {
				t, forced, from, ok := authKeyLine(line)
				if !ok {
					continue
				}
				k.N++
				types[t] = true
				if forced {
					k.Forced++
				}
				if from {
					k.From++
				}
			}
		}
		switch {
		case read:
			k.State = "ok"
		case denied:
			k.State = "denied"
		}
		for t := range types {
			k.Types = append(k.Types, t)
		}
		sort.Strings(k.Types)
		out = append(out, k)
	}
	return out
}

/* ── the frame ── */

// loginsView answers GET /v1/logins: this machine's logins, to a browser
// on the allowlist.
func (h *directHandler) loginsView(w http.ResponseWriter, r *http.Request) {
	if !peerListed(r) || !loginsSupported() {
		h.refuse(w, http.StatusForbidden, "not-allowed")
		return
	}
	f, err := transport.New(transport.TypeLogins, agentID(), r.Header.Get("X-Request-Id"), loginsNow())
	var b []byte
	if err == nil {
		b, err = transport.Encode(f)
	}
	if err != nil {
		h.refuse(w, http.StatusInternalServerError, "unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}

// peerListed: the key this request came with is on the allowlist.
func peerListed(r *http.Request) bool {
	k, ok := transport.PeerFromContext(r.Context())
	if !ok {
		return false
	}
	for _, a := range loadAllowedClients() {
		if a == k {
			return true
		}
	}
	return false
}
