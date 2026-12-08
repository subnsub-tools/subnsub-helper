package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"subnsubmonitor/transport"

	"tailscale.com/types/key"
)

// loginsUse points the readers at fakes and clears the cache.
func loginsUse(t *testing.T, conf string, listen []string, read func(context.Context, time.Time, time.Time) loginsLogs, whose []loginsKeyUser) {
	t.Helper()
	path, l, r, w, bins, wait, more := sshdConfigPath, loginsListen, loginsReadLogs, loginsWhose, sshdBinaries, loginsWait, loginsKeysMore
	clear := func() {
		loginsCache.Lock()
		loginsCache.body = nil
		loginsCache.Unlock()
	}
	t.Cleanup(func() {
		sshdConfigPath, loginsListen, loginsReadLogs, loginsWhose, sshdBinaries, loginsWait, loginsKeysMore = path, l, r, w, bins, wait, more
		clear()
	})
	clear()
	sshdConfigPath = conf
	sshdBinaries = nil
	loginsListen = func([]int) []string { return listen }
	loginsReadLogs = read
	loginsWhose = func() []loginsKeyUser { return whose }
	loginsKeysMore = func() []loginsKeys { return nil }
}

func loginsWrite(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The first value wins; Include is read where it stands; a Match block
// holds only for its connections, and ends with its file.
func TestSSHDConfig(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")
	old := sshdConfigPath
	sshdConfigPath = main
	t.Cleanup(func() { sshdConfigPath = old })
	loginsWrite(t, filepath.Join(dir, "sshd_config.d", "10-a.conf"), "PasswordAuthentication no\nMatch User git\n  PermitRootLogin yes\n")
	loginsWrite(t, filepath.Join(dir, "sshd_config.d", "20-b.conf"), "KbdInteractiveAuthentication=no\nPasswordAuthentication yes\n")
	loginsWrite(t, main, "# PermitRootLogin yes\nInclude sshd_config.d/*.conf\nPort 22\nPort 2222\n"+
		"ListenAddress 100.64.0.1:2200\nListenAddress 0.0.0.0\nPermitRootLogin without-password\n"+
		"AuthorizedKeysFile .ssh/authorized_keys \"/etc/ssh/keys/%u\"\n"+
		"Match Address 10.0.0.0/8\n  PasswordAuthentication yes\n  PubkeyAuthentication no\nMatch all\nPubkeyAuthentication no\nPermitRootLogin yes\n")
	c := sshdLoad(main)
	v := c.view(nil)
	if v.State != "ok" || v.Root != "prohibit-password" || v.Pw || v.Kbd || v.Key || !v.Match || v.Listen == nil {
		t.Fatalf("view: %+v", v)
	}
	if fmt.Sprint(v.Ports) != "[22 2200 2222]" {
		t.Errorf("ports: %v", v.Ports)
	}
	if fmt.Sprint(c.keyFiles()) != "[.ssh/authorized_keys /etc/ssh/keys/%u]" {
		t.Errorf("key files: %v", c.keyFiles())
	}

	// Nothing set: sshd's defaults.
	loginsWrite(t, main, "\n")
	v = sshdLoad(main).view([]string{"0.0.0.0:22"})
	if v.State != "ok" || v.Root != "prohibit-password" || !v.Pw || !v.Kbd || !v.Key || v.Match || fmt.Sprint(v.Ports) != "[22]" || len(v.Listen) != 1 {
		t.Fatalf("defaults: %+v", v)
	}
	if fmt.Sprint(sshdLoad(main).keyFiles()) != "[.ssh/authorized_keys .ssh/authorized_keys2]" {
		t.Error("default key files")
	}
	loginsWrite(t, main, "AuthorizedKeysFile none\nPermitRootLogin no\nChallengeResponseAuthentication no\n")
	c = sshdLoad(main)
	if v = c.view(nil); v.Root != "no" || v.Kbd || len(c.keyFiles()) != 0 {
		t.Errorf("none: %+v %v", v, c.keyFiles())
	}

	// Not installed.
	bins := sshdBinaries
	sshdBinaries = nil
	t.Cleanup(func() { sshdBinaries = bins })
	if v := sshdLoad(filepath.Join(dir, "missing")).view(nil); v.State != "absent" || len(v.Ports) != 0 {
		t.Errorf("absent: %+v", v)
	}
	// Installed, with no configuration file: its defaults.
	sshdBinaries = []string{main}
	if v := sshdLoad(filepath.Join(dir, "missing")).view(nil); v.State != "ok" || !v.Pw {
		t.Errorf("binary only: %+v", v)
	}
	// Windows has no file mode that takes reading away.
	if os.Geteuid() != 0 && runtime.GOOS != "windows" {
		// A file it includes that it may not read (as cloud images keep
		// theirs): what holds is not known.
		inc := filepath.Join(dir, "sshd_config.d", "50-cloud-init.conf")
		loginsWrite(t, inc, "PasswordAuthentication no\n")
		os.Chmod(inc, 0)
		loginsWrite(t, main, "Include sshd_config.d/*.conf\nPort 22\n")
		if v := sshdLoad(main).view(nil); v.State != "denied" {
			t.Errorf("include unreadable: %+v", v)
		}
		os.Chmod(main, 0)
		if v := sshdLoad(main).view(nil); v.State != "denied" {
			t.Errorf("unreadable: %+v", v)
		}
	}
}

func TestSSHDWords(t *testing.T) {
	for in, want := range map[string]string{
		"Port 22":                          "port [22]",
		"  PermitRootLogin=no  # comment":  "permitrootlogin [no]",
		"Port = 2222":                      "port [2222]",
		"AuthorizedKeysFile \"/a b/%u\" x": "authorizedkeysfile [/a b/%u x]",
		"# Port 22":                        " []",
		"":                                 " []",
		"Match":                            "match []",
	} {
		kw, args := sshdWords(in)
		if got := kw + " " + fmt.Sprint(args); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestAuthKeyLine(t *testing.T) {
	for _, c := range []struct {
		in               string
		typ              string
		forced, from, ok bool
	}{
		{"ssh-ed25519 AAAAC3Nz me@host", "ED25519", false, false, true},
		{"command=\"/usr/bin/rrsync -ro /srv\",no-pty,from=\"100.64.0.0/10\" ssh-rsa AAAAB3 backup", "RSA", true, true, true},
		{"no-port-forwarding,command=\"echo \\\"hi there\\\"\" ecdsa-sha2-nistp256 AAAAE2", "ECDSA", true, false, true},
		{"environment=\"A=b c\" sk-ssh-ed25519@openssh.com AAAAGn", "ED25519-SK", false, false, true},
		{"restrict,FROM=\"10.0.0.1\" sk-ecdsa-sha2-nistp256@openssh.com AAAAI", "ECDSA-SK", false, true, true},
		{"ssh-dss AAAAB3 old", "DSA", false, false, true},
		{"# ssh-ed25519 AAAA", "", false, false, false},
		{"", "", false, false, false},
		{"garbage here", "", false, false, false},
		{"command=\"x\" notakey AAAA", "", false, false, false},
	} {
		typ, forced, from, ok := authKeyLine(c.in)
		if typ != c.typ || forced != c.forced || from != c.from || ok != c.ok {
			t.Errorf("%q: %q %v %v %v", c.in, typ, forced, from, ok)
		}
	}
}

func TestLoginsKeysRead(t *testing.T) {
	home := t.TempDir()
	loginsWrite(t, filepath.Join(home, ".ssh", "authorized_keys"), "ssh-ed25519 AAAA a\n# x\ncommand=\"ls\" ssh-rsa AAAA b\n\nfrom=\"1.2.3.4\" ssh-ed25519 AAAA c\n")
	loginsWrite(t, filepath.Join(home, "keys", "me"), "ecdsa-sha2-nistp256 AAAA d\n")
	empty := t.TempDir()
	users := []loginsKeyUser{{"me", home, "1000"}, {"other", empty, "1001"}}
	got := loginsKeysRead([]string{".ssh/authorized_keys", "%h/keys/%u", "/nonexistent/%U"}, users)
	if len(got) != 2 {
		t.Fatalf("keys: %+v", got)
	}
	if k := got[0]; k.User != "me" || k.State != "ok" || k.N != 4 || fmt.Sprint(k.Types) != "[ECDSA ED25519 RSA]" || k.Forced != 1 || k.From != 1 {
		t.Errorf("me: %+v", k)
	}
	if k := got[1]; k.User != "other" || k.State != "none" || k.N != 0 {
		t.Errorf("other: %+v", k)
	}
	if os.Geteuid() != 0 && runtime.GOOS != "windows" {
		locked := t.TempDir()
		loginsWrite(t, filepath.Join(locked, ".ssh", "authorized_keys"), "ssh-ed25519 AAAA a\n")
		os.Chmod(filepath.Join(locked, ".ssh"), 0)
		t.Cleanup(func() { os.Chmod(filepath.Join(locked, ".ssh"), 0o755) })
		got = loginsKeysRead([]string{".ssh/authorized_keys"}, []loginsKeyUser{{"root", locked, "0"}})
		if got[0].State != "denied" {
			t.Errorf("locked: %+v", got[0])
		}
	}
}

func tAt(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestSSHDEvents(t *testing.T) {
	t0 := tAt("2026-12-06T10:00:00Z")
	raw := []struct{ ident, msg string }{
		{"sshd-session[100]", "Accepted publickey for ubuntu from 100.64.0.2 port 50000 ssh2: ED25519 SHA256:x"},
		{"sshd-session[101]", "Invalid user admin from 45.1.2.3 port 40000"},
		{"sshd-session[101]", "Connection closed by invalid user admin 45.1.2.3 port 40000 [preauth]"},
		{"sshd-session[102]", "Failed password for root from 45.1.2.4 port 40001 ssh2"},
		{"sshd-session[102]", "Failed password for root from 45.1.2.4 port 40001 ssh2"},
		{"sshd-session[102]", "error: maximum authentication attempts exceeded for root from 45.1.2.4 port 40001 ssh2 [preauth]"},
		{"sshd-session[102]", "Disconnecting authenticating user root 45.1.2.4 port 40001: Too many authentication failures [preauth]"},
		{"sshd-session[103]", "Connection closed by authenticating user git 45.1.2.5 port 40002 [preauth]"},
		{"sshd-session[104]", "Connection closed by 45.1.2.6 port 40003 [preauth]"},
		{"sshd-session[105]", "Failed password for invalid user oracle from 2001:db8::7 port 40004 ssh2"},
		{"sshd-session[105]", "Received disconnect from 2001:db8::7 port 40004:11: Bye Bye [preauth]"},
		{"sshd-session[105]", "Disconnected from invalid user oracle 2001:db8::7 port 40004 [preauth]"},
		{"sshd[106]", "Failed password for alice from 192.168.1.5 port 50001 ssh2"},
		{"sshd[106]", "Accepted password for alice from 192.168.1.5 port 50001 ssh2"},
		{"sshd-session[100]", "Received disconnect from 100.64.0.2 port 50000:11: disconnected by user"},
		{"sshd-session[100]", "Disconnected from user ubuntu 100.64.0.2 port 50000"},
		{"sshd-session[100]", "pam_unix(sshd:session): session closed for user ubuntu"},
		{"sshd-session[107]", "User bob from 45.1.2.8 not allowed because not listed in AllowUsers"},
		// A name with an address of its own: the address is read from the
		// line's end, where sshd writes it.
		{"sshd-session[109]", "Invalid user x from 9.9.9.9 port 1 from 45.1.2.10 port 40010"},
		{"sshd-session[109]", "Failed password for invalid user x from 9.9.9.9 port 1 ssh2: y from 45.1.2.10 port 40010 ssh2"},
		{"sshd-session[109]", "Connection closed by invalid user x from 9.9.9.9 port 1 45.1.2.10 port 40010 [preauth]"},
		// A certificate's ID with an address in it, after the real one:
		// that line could be read two ways and is not taken; the next is.
		{"sshd-session[110]", "Failed publickey for root from 45.1.2.11 port 40011 ssh2: ED25519-CERT SHA256:x ID a from 9.9.9.9 port 1 ssh2: b (serial 0) CA ED25519 SHA256:y"},
		{"sshd-session[110]", "Connection closed by authenticating user root 45.1.2.11 port 40011 [preauth]"},
		{"sshd-session[111]", "Failed publickey for invalid user z from 45.1.2.12 port 40012 ssh2: ED25519 SHA256:z"},
		{"sshd-session[111]", "Connection closed by invalid user z 45.1.2.12 port 40012 [preauth]"},
		{"cron[5]", "Failed password for root from 9.9.9.9 port 1 ssh2"},
		// The same process number again, a new connection; and one with
		// no end in the log yet.
		{"sshd-session[101]", "Accepted publickey for deploy from 100.64.0.3 port 50010 ssh2: ED25519 SHA256:y"},
		{"sshd-session[108]", "Failed password for root from 45.1.2.9 port 40009 ssh2"},
	}
	var lines []logLine
	for i, r := range raw {
		l, ok := parseIdentMsg(r.ident + ": " + r.msg)
		if !ok {
			t.Fatalf("line %d", i)
		}
		l.at = t0.Add(time.Duration(i) * time.Second)
		lines = append(lines, l)
	}
	var got []string
	for _, e := range sshdEvents(lines) {
		got = append(got, fmt.Sprintf("%v %s %s", e.ok, e.ip, e.user))
	}
	want := []string{
		"true 100.64.0.2 ubuntu", "false 45.1.2.3 admin", "false 45.1.2.4 root", "false 45.1.2.5 git",
		"false 2001:db8::7 oracle", "true 192.168.1.5 alice",
		"false 45.1.2.10 x from 9.9.9.9 port 1", "false 45.1.2.11 root", "false 45.1.2.12 z",
		"true 100.64.0.3 deploy",
		// No end in the log: settled when the log is read to its end.
		"false 45.1.2.8 bob", "false 45.1.2.9 root",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s", strings.Join(got, "\n"))
	}
}

func TestTSEvents(t *testing.T) {
	raw := []string{
		"1796558400.000000 host tailscaled[9]: ssh-conn-20261206T100000-aa: handling conn: 100.71.181.111:53466->ubuntu@100.91.179.57:22",
		"1796558401.000000 host tailscaled[9]: ssh-conn-20261206T100000-aa: starting session: sess-20261206T100001-s1",
		"1796558401.000000 host tailscaled[9]: ssh-session(sess-20261206T100001-s1): handling new SSH connection from someone@example.com (100.71.181.111) to ssh-user \"ubuntu\"",
		"1796558401.000000 host tailscaled[9]: ssh-session(sess-20261206T100001-s1): starting pty command: [/usr/sbin/tailscaled be-child ssh]",
		"1796558460.000000 host tailscaled[9]: ssh-conn-20261206T100100-bb: handling conn: 100.64.0.9:1000->root@100.91.179.57:22",
		"1796558460.000000 host tailscaled[9]: ssh-conn-20261206T100100-bb: tailnet policy does not permit you to SSH to this node: failed to evaluate policy, result: rejected",
		"1796558470.000000 host tailscaled[9]: ssh-conn-20261206T100110-cc: handling conn: [fd7a:115c:a1e0::5]:1000->git@[fd7a:115c:a1e0::1]:22",
		"1796558471.000000 host tailscaled[9]: ssh-conn-20261206T100110-cc: starting session: sess-20261206T100111-s2",
		"1796558471.000000 host tailscaled[9]: ssh-session(sess-20261206T100111-s2): starting non-pty command: [x]",
		"1796558472.000000 host sshd[3]: ssh-conn-zz: handling conn: 1.2.3.4:1->x@1.2.3.5:22",
		"1796558472.000000 host sshd[3]: ssh-conn-20261206T100100-cc: tailnet policy does not permit you to SSH to this node: x",
		// Neither a session nor a refusal: a port forwarded, a check not
		// answered yet, or a rule that rejects; not counted.
		"1796565550.000000 host tailscaled[9]: ssh-conn-20261206T115910-dd: handling conn: 100.64.0.10:1000->root@100.91.179.57:22",
		"1796565560.000000 host tailscaled[9]: ssh-conn-20261206T115920-ee: handling conn: 100.64.0.11:1000->root@100.91.179.57:22",
		"1796565590.000000 host tailscaled[9]: ssh-conn-20261206T115920-ee: failed to fetch next SSH action: fetch failed from https://x: context deadline exceeded",
	}
	var lines []logLine
	for _, s := range raw {
		l, ok := parseShortUnix(s)
		if !ok {
			t.Fatalf("parse %q", s)
		}
		lines = append(lines, l)
	}
	var got []string
	for _, e := range tsEvents(lines) {
		got = append(got, fmt.Sprintf("%v %v %s %s %d", e.ok, e.pty, e.ip, e.user, e.at.Unix()))
	}
	want := "true true 100.71.181.111 ubuntu 1796558401|false false 100.64.0.9 root 1796558460|true false fd7a:115c:a1e0::5 git 1796558471|false false 100.64.0.11 root 1796565590"
	if strings.Join(got, "|") != want {
		t.Fatalf("events: %s", strings.Join(got, "|"))
	}
}

func TestLogLineParsers(t *testing.T) {
	l, ok := parseShortUnix("1796469137.360273 instance-1 tailscaled[2047050]: ssh-conn-x: hi: there")
	if !ok || l.ident != "tailscaled" || l.pid != 2047050 || l.msg != "ssh-conn-x: hi: there" || l.at.UnixMicro() != 1796469137360273 {
		t.Errorf("short-unix: %+v", l)
	}
	if _, ok := parseShortUnix("-- No entries --"); ok {
		t.Error("no entries")
	}
	utc := time.UTC
	now := tAt("2026-12-06T14:00:00Z")
	l, ok = parseSyslog("Dec  6 13:08:01 host sshd[123]: Accepted x", now, utc)
	if !ok || !l.at.Equal(tAt("2026-12-06T13:08:01Z")) || l.ident != "sshd" || l.pid != 123 || l.msg != "Accepted x" {
		t.Errorf("syslog: %+v", l)
	}
	ny := tAt("2027-01-01T00:30:00Z")
	if l, _ := parseSyslog("Dec 31 23:59:00 host sshd[1]: x", ny, utc); !l.at.Equal(tAt("2026-12-31T23:59:00Z")) {
		t.Errorf("year back: %v", l.at)
	}
	if l, _ := parseSyslog("Jan  1 00:10:00 host sshd[1]: x", ny, utc); !l.at.Equal(tAt("2027-01-01T00:10:00Z")) {
		t.Errorf("new year: %v", l.at)
	}
	l, ok = parseSyslog("2026-12-06T13:08:01.123456+00:00 host sshd-session[9]: Failed x", now, utc)
	if !ok || l.ident != "sshd-session" || l.pid != 9 || !l.at.Equal(tAt("2026-12-06T13:08:01.123456Z")) {
		t.Errorf("rfc3339: %+v", l)
	}
	l, ok = parseMacLog("2026-12-06 13:08:01.123456+0800  localhost sshd-session[123]: Accepted publickey for hopo from 100.64.0.2 port 5 ssh2")
	if !ok || l.ident != "sshd-session" || l.pid != 123 || !strings.HasPrefix(l.msg, "Accepted publickey") || !l.at.Equal(tAt("2026-12-06T05:08:01.123456Z")) {
		t.Errorf("mac: %+v", l)
	}
	l, ok = parseMacLog("2026-12-06 13:08:01.000000+0000  localhost sshd[5]: (libpam.2.dylib) Failed password for x from 1.2.3.4 port 5 ssh2")
	if !ok || !strings.HasPrefix(l.msg, "Failed password") {
		t.Errorf("mac sender: %+v", l)
	}
	if _, ok := parseMacLog("Timestamp                       (process)[PID]"); ok {
		t.Error("mac header")
	}
}

func TestListenTables(t *testing.T) {
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n" +
		"   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1\n" +
		"   2: 39B35B64:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1\n" +
		"   3: 00000000:0016 0100000A:D431 01 00000000:00000000 00:00000000 00000000     0        0 4 1\n"
	tcp6 := "  sl  local_address remote_address st\n" +
		"   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 0\n" +
		"   1: 0000000000000000FFFF00003900000A:08AE 00000000000000000000000000000000:0000 0A 0\n"
	want := map[int]bool{22: true, 2222: true}
	got := append(procListen(tcp, want), procListen(tcp6, want)...)
	if strings.Join(got, " ") != "0.0.0.0:22 100.91.179.57:22 [::]:22 10.0.0.57:2222" {
		t.Errorf("proc: %v", got)
	}
	ns := "Active Internet connections (including servers)\n" +
		"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n" +
		"tcp4       0      0  *.22                   *.*                    LISTEN\n" +
		"tcp6       0      0  *.22                   *.*                    LISTEN\n" +
		"tcp4       0      0  127.0.0.1.631          *.*                    LISTEN\n" +
		"tcp46      0      0  *.2222                 *.*                    LISTEN\n" +
		"tcp4       0      0  100.64.0.9.22          *.*                    LISTEN\n" +
		"tcp6       0      0  fe80::1%lo0.22         *.*                    LISTEN\n" +
		"tcp4       0      0  192.168.1.5.22         192.168.1.9.51000      ESTABLISHED\n"
	if got := strings.Join(netstatListen(ns, []int{22, 2222}), " "); got != "0.0.0.0:22 0.0.0.0:2222 100.64.0.9:22 [::]:22 [::]:2222 [fe80::1%lo0]:22" {
		t.Errorf("netstat: %s", got)
	}
}

func TestLoginsTally(t *testing.T) {
	now := tAt("2026-12-06T12:00:00Z")
	var evs []loginEvent
	evs = append(evs,
		loginEvent{at: now.Add(-30 * time.Minute), ip: "100.64.0.2", user: "ubuntu", ok: true, pty: true},
		loginEvent{at: now.Add(-90 * time.Minute), ip: "45.1.2.3", user: "root"},
		loginEvent{at: now.Add(-91 * time.Minute), ip: "45.1.2.3", user: "admin"},
		loginEvent{at: now.Add(-25 * time.Hour), ip: "45.1.2.3", user: "old"},
		loginEvent{at: now.Add(time.Minute), ip: "100.64.0.2", user: "ubuntu", ok: true},
	)
	for i := 0; i < 14; i++ {
		evs = append(evs, loginEvent{at: now.Add(-time.Duration(i+3) * time.Hour), ip: fmt.Sprintf("203.0.113.%d", i), user: fmt.Sprintf("u%02d", i)})
	}
	g := loginsTally(evs, "ok", now)
	if g.State != "ok" || g.Ok != 2 || g.Fail != 16 || g.Pty != 1 || g.OkH[0] != 2 || g.FailH[1] != 2 || g.FailH[3] != 1 || len(g.OkH) != 24 {
		t.Fatalf("tally: %+v", g)
	}
	// As many each: the latest first.
	if len(g.Src) != loginsMaxSrc || g.Src[1].IP != "45.1.2.3" || g.Src[1].Fail != 2 || fmt.Sprint(g.Src[1].As) != "[root admin]" ||
		g.Src[0].IP != "100.64.0.2" || g.Src[0].Ok != 2 || g.Src[0].Last != now.Add(time.Minute).Unix() {
		t.Fatalf("src: %+v", g.Src[:2])
	}
	if g.Rest == nil || g.Rest.N != 4 || g.Rest.Fail != 4 || g.Rest.IP != "" {
		t.Fatalf("rest: %+v", g.Rest)
	}
	if len(g.Users) != loginsMaxUsers || g.Users[0].Name != "admin" || g.Users[0].N != 1 {
		t.Errorf("users: %+v", g.Users)
	}
	if g.Last != now.Add(time.Minute).Unix() {
		t.Errorf("last: %d", g.Last)
	}
	// From the internet: every source counts, whether or not among Src.
	if g.PubN != 1 || g.PubFail != 2 || g.PubOk != 0 || len(g.PubOkH) != 24 {
		t.Errorf("public: %d %d %d %v", g.PubN, g.PubFail, g.PubOk, g.PubOkH)
	}
	p := loginsTally([]loginEvent{
		{at: now.Add(-150 * time.Minute), ip: "45.9.9.7", user: "deploy", ok: true},
		{at: now.Add(-15 * time.Minute), ip: "198.51.100.7", user: "doc"},
		{at: now.Add(-10 * time.Minute), ip: "192.168.1.5", user: "alice", ok: true},
		{at: now.Add(-11 * time.Minute), ip: "fd7a:115c:a1e0::5", user: "x"},
		{at: now.Add(-12 * time.Minute), ip: "100.64.0.7", user: "y"},
		{at: now.Add(-13 * time.Minute), ip: "2001:db8::7", user: "oracle"},
		{at: now.Add(-14 * time.Minute), ip: "127.0.0.1", user: "z"},
	}, "ok", now)
	if p.PubN != 2 || p.PubOk != 1 || p.PubOkH[2] != 1 || p.PubFail != 1 {
		t.Errorf("public: %d %d %d %v", p.PubN, p.PubOk, p.PubFail, p.PubOkH)
	}
	if e := loginsTally(evs, "denied", now); e.State != "denied" || e.Ok != 0 || len(e.OkH) != 24 || e.Src == nil || len(e.PubOkH) != 24 {
		t.Errorf("denied: %+v", e)
	}
}

func loginsGet(t *testing.T, h http.Handler, peer *key.NodePublic) (*httptest.ResponseRecorder, loginsBody) {
	t.Helper()
	rec := speedCall(t, h, peer, "GET", "/v1/logins", nil)
	var b loginsBody
	if rec.Code == 200 {
		f, err := transport.Decode(rec.Body.Bytes())
		if err != nil || f.Type != transport.TypeLogins {
			t.Fatalf("frame: %v %+v", err, f)
		}
		if err := json.Unmarshal(f.Body, &b); err != nil {
			t.Fatal(err)
		}
	}
	return rec, b
}

func TestLoginsView(t *testing.T) {
	if !loginsSupported() {
		t.Skip("logins are read on Linux and the Mac")
	}
	f := newFilesFixture(t)
	dir := t.TempDir()
	loginsWrite(t, filepath.Join(dir, "sshd_config"), "PasswordAuthentication no\nPermitRootLogin yes\n")
	home := t.TempDir()
	loginsWrite(t, filepath.Join(home, ".ssh", "authorized_keys"), "ssh-ed25519 AAAA a\nssh-ed25519 AAAA b\n")
	reads := 0
	var mu sync.Mutex
	loginsUse(t, filepath.Join(dir, "sshd_config"), []string{"0.0.0.0:22", "[::]:22"}, func(_ context.Context, since, now time.Time) loginsLogs {
		mu.Lock()
		reads++
		mu.Unlock()
		return loginsLogs{
			open:   []loginEvent{{at: now.Add(-time.Hour), ip: "45.1.2.3", user: "root"}},
			openSt: "ok",
			ts:     []loginEvent{{at: now.Add(-time.Minute), ip: "100.64.0.2", user: "ubuntu", ok: true}},
			tsSt:   "ok",
			from:   since.Add(2 * time.Hour),
		}
	}, []loginsKeyUser{{"me", home, "1000"}})
	rec, b := loginsGet(t, f.h, &f.peer)
	// Windows has no root to let in, so the frame there says nothing of it.
	root := "yes"
	if runtime.GOOS == "windows" {
		root = ""
	}
	if rec.Code != 200 || b.V != 1 || b.Busy || b.SSHD.State != "ok" || b.SSHD.Root != root || b.SSHD.Pw || !b.SSHD.Key || len(b.SSHD.Listen) != 2 {
		t.Fatalf("view: %d %+v", rec.Code, b)
	}
	if len(b.Keys) != 1 || b.Keys[0].N != 2 || b.Open.Fail != 1 || b.TS.Ok != 1 || b.From != b.At-22*3600 {
		t.Fatalf("view: %+v", b)
	}
	// Read once within the TTL.
	loginsGet(t, f.h, &f.peer)
	if reads != 1 {
		t.Errorf("reads: %d", reads)
	}
	// Only a browser on the list.
	stranger := key.NewNode().Public()
	if rec, _ := loginsGet(t, f.h, &stranger); rec.Code != http.StatusForbidden {
		t.Errorf("stranger: %d", rec.Code)
	}
	if rec := speedCall(t, f.h.mux, nil, "GET", "/v1/logins", nil); rec.Code != http.StatusForbidden {
		t.Errorf("no peer: %d", rec.Code)
	}
	if !tailnetInnerOK("/v1/logins") {
		t.Error("/v1/logins is not served on the tailnet road")
	}
	rec = speedCall(t, f.h, &f.peer, "GET", "/v1/hello", nil)
	fr, _ := transport.Decode(rec.Body.Bytes())
	var hello transport.Hello
	json.Unmarshal(fr.Body, &hello)
	if !containsStr(hello.Caps, transport.CapLogins) {
		t.Fatalf("hello caps: %v", hello.Caps)
	}
}

// A slow read does not hold the page: it is told to ask again, with the
// last reading when there is one.
func TestLoginsBusy(t *testing.T) {
	release := make(chan struct{})
	loginsUse(t, filepath.Join(t.TempDir(), "none"), nil, func(_ context.Context, since, now time.Time) loginsLogs {
		<-release
		return loginsLogs{openSt: "ok", tsSt: "ok"}
	}, nil)
	loginsWait = 20 * time.Millisecond
	b := loginsNow()
	if !b.Busy || b.Open.State != "error" || b.Keys == nil || b.SSHD.Listen == nil {
		t.Fatalf("first: %+v", b)
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for {
		loginsCache.Lock()
		done := loginsCache.running == nil && loginsCache.body != nil
		loginsCache.Unlock()
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the read did not end")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if b := loginsNow(); b.Busy || b.Open.State != "ok" || b.SSHD.State != "absent" {
		t.Fatalf("after: %+v", b)
	}
	// Stale: the next read is slow, and the last reading comes back, marked.
	slow := make(chan struct{})
	loginsReadLogs = func(context.Context, time.Time, time.Time) loginsLogs {
		<-slow
		return loginsLogs{openSt: "ok", tsSt: "ok"}
	}
	loginsCache.Lock()
	loginsCache.at = time.Now().Add(-time.Hour)
	loginsCache.Unlock()
	if b := loginsNow(); !b.Busy || b.Open.State != "ok" {
		t.Fatalf("stale: %+v", b)
	}
	close(slow)
	for {
		loginsCache.Lock()
		done := loginsCache.running == nil
		loginsCache.Unlock()
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}
