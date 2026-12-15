//go:build linux

package main

// Reading a phone (phone.go) on Android: androidprobe's line every minute,
// a fresh position every five, and the switches beside it, all in one
// goroutine of their own so a slow modem never holds a reading up. The
// reading in hand is what linuxAndroid puts on the system.

import (
	"bytes"
	"context"
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed androidprobe/probe.dex
var phoneProbeDex []byte

const (
	phoneEvery    = time.Minute
	phoneFixEvery = 5 * time.Minute
	// How long a fresh position is waited for: GPS outdoors answers in a
	// few seconds from warm, the network's and the fused providers sooner.
	phoneFixWait = 20
	// Where a root helper leaves the probe for the shell user to read: its
	// own folder is root's alone (uninstall_unix.go takes it away).
	phoneProbeShared  = "/data/local/tmp/subnsub-probe.dex"
	androidAppProcess = "/system/bin/app_process"
	androidCmd        = "/system/bin/cmd"
)

// The shell user's groups, as adbd gives them, for a root helper that runs
// the probe as that user.
var androidShellGroups = []uint32{1004, 1007, 1011, 1015, 1028, 3001, 3002, 3003, 3006, 3009, 3011}

var phoneNow struct {
	sync.Mutex
	p       *Phone
	started bool
	said    string
}

// phoneCurrent is the reading in hand, started on the first ask.
func phoneCurrent() *Phone {
	if !onAndroid() {
		return nil
	}
	phoneNow.Lock()
	defer phoneNow.Unlock()
	if !phoneNow.started {
		phoneNow.started = true
		go phoneLoop()
	}
	return phoneNow.p
}

// phoneOnce is one reading, made now (main.go phone).
func phoneOnce(fix int) *Phone {
	if !onAndroid() {
		return nil
	}
	return phoneRead(fix)
}

func phoneLoop() {
	if _, err := os.Stat(androidAppProcess); err != nil {
		return
	}
	var lastFix time.Time
	var prev *Phone
	for {
		fix := 0
		if time.Since(lastFix) >= phoneFixEvery {
			fix, lastFix = phoneFixWait, time.Now()
		}
		p := phoneRead(fix)
		if p != nil {
			if fix > 0 && p.Location != nil {
				p.Location.AskedAt = time.Now().Unix()
			}
			// A minute without a fresh position keeps the last one, with its
			// own time on it, rather than saying the phone is nowhere.
			if prev != nil && prev.Location != nil && p.Location != nil {
				if p.Location.Best == nil || (prev.Location.Best != nil && prev.Location.Best.At > p.Location.Best.At) {
					p.Location.Best = prev.Location.Best
				}
				if p.Location.AskedAt == 0 {
					p.Location.AskedAt = prev.Location.AskedAt
				}
			}
			prev = p
			phoneNow.Lock()
			phoneNow.p = p
			phoneNow.Unlock()
		}
		time.Sleep(phoneEvery)
	}
}

// phoneRead runs the probe, then reads the switches.
func phoneRead(fix int) *Phone {
	var p *Phone
	if out, err := phoneProbe(fix); err == nil {
		q, errs, perr := parsePhoneProbe(out)
		if perr == nil {
			p = q
		}
		phoneSay(perr, errs)
	} else {
		phoneSay(err, nil)
	}
	if p == nil {
		p = &Phone{}
	}
	p.At = time.Now().Unix()
	p.State = phoneState()
	if p.Location != nil && p.State != nil && p.State.LocationOn == nil {
		p.State.LocationOn = p.Location.Enabled
	}
	return p
}

// phoneSay logs what the probe could not do, once for each new answer.
func phoneSay(err error, errs map[string]string) {
	s := ""
	if err != nil {
		s = err.Error()
	}
	for k, v := range errs {
		s += " " + k + ": " + v
	}
	phoneNow.Lock()
	same := s == phoneNow.said
	phoneNow.said = s
	phoneNow.Unlock()
	if s != "" && !same {
		warnf("phone probe: %s", strings.TrimSpace(s))
	}
}

// phoneProbe runs androidprobe as the shell user and returns its line.
func phoneProbe(fix int) ([]byte, error) {
	root := os.Geteuid() == 0
	dex := filepath.Join(configDir(), "phone-probe.dex")
	if root {
		dex = phoneProbeShared
	}
	if err := phoneDexHere(dex, root); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(fix+25)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, androidAppProcess, "/system/bin", "com.subnsub.probe.Main", strconv.Itoa(fix))
	cmd.Env = append(os.Environ(), "CLASSPATH="+dex)
	cmd.Dir = "/"
	if root {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 2000, Gid: 2000, Groups: androidShellGroups}}
	}
	var out bytes.Buffer
	cmd.Stdout = &limitedBuffer{b: &out, max: 256 << 10}
	if err := cmd.Run(); err != nil && out.Len() == 0 {
		return nil, err
	}
	line := bytes.TrimSpace(out.Bytes())
	if i := bytes.LastIndexByte(line, '\n'); i >= 0 {
		line = line[i+1:]
	}
	return line, nil
}

// phoneDexHere writes the probe where it is run from, when it is not
// already there as this build has it. A root helper's copy is the shell
// user's to read and nobody's to change.
func phoneDexHere(path string, root bool) error {
	if b, err := os.ReadFile(path); err == nil && bytes.Equal(b, phoneProbeDex) {
		return nil
	}
	mode := os.FileMode(0o600)
	if root {
		mode = 0o644
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".part"
	os.Remove(tmp)
	if err := os.WriteFile(tmp, phoneProbeDex, mode); err != nil {
		return err
	}
	os.Chmod(tmp, mode)
	return os.Rename(tmp, path)
}

type limitedBuffer struct {
	b   *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.b.Len(); room > 0 {
		if len(p) > room {
			l.b.Write(p[:room])
		} else {
			l.b.Write(p)
		}
	}
	return len(p), nil
}

// phoneState reads the switches with Android's own `cmd`, one short call each.
func phoneState() *PhoneState {
	if _, err := os.Stat(androidCmd); err != nil {
		return nil
	}
	s := &PhoneState{}
	setting := func(ns, key string) string { return phoneCmd("settings", "get", ns, key) }
	on := func(v string) *bool {
		switch v {
		case "1":
			t := true
			return &t
		case "0":
			f := false
			return &f
		}
		return nil
	}
	s.Airplane = on(setting("global", "airplane_mode_on"))
	s.MobileData = on(setting("global", "mobile_data"))
	s.Bluetooth = on(setting("global", "bluetooth_on"))
	s.PowerSave = on(setting("global", "low_power"))
	if v := setting("secure", "location_mode"); v != "" && v != "null" {
		t := v != "0"
		s.LocationOn = &t
	}
	if v, err := strconv.Atoi(setting("system", "screen_brightness")); err == nil && v >= 0 {
		pct := v * 100 / 255
		if pct > 100 {
			pct = 100
		}
		s.Brightness = &pct
	}
	s.BrightnessAuto = on(setting("system", "screen_brightness_mode"))
	switch setting("global", "mode_ringer") {
	case "0":
		s.Ringer = "silent"
	case "1":
		s.Ringer = "vibrate"
	case "2":
		s.Ringer = "normal"
	}
	if v := phoneCmd("deviceidle", "get", "deep"); v != "" && !strings.ContainsAny(v, " :") {
		s.Idle = phoneStr(v)
	}
	if out, ok := androidDump("power"); ok {
		if i := strings.Index(out, "mWakefulness="); i >= 0 {
			v := out[i+len("mWakefulness="):]
			if j := strings.IndexAny(v, " \n\r"); j >= 0 {
				v = v[:j]
			}
			s.Screen = strings.ToLower(phoneStr(v))
		}
	}
	phoneApps.Lock()
	if time.Since(phoneApps.at) >= 10*time.Minute {
		phoneApps.at = time.Now()
		phoneApps.all = phoneCount("package", "list", "packages")
		phoneApps.user = phoneCount("package", "list", "packages", "-3")
	}
	s.Apps, s.UserApps = phoneApps.all, phoneApps.user
	phoneApps.Unlock()
	return s
}

var phoneApps struct {
	sync.Mutex
	at        time.Time
	all, user *int
}

// phoneCmd runs `cmd ARGS…` and returns its one line of answer.
func phoneCmd(args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, androidCmd, args...)
	var out bytes.Buffer
	cmd.Stdout = &limitedBuffer{b: &out, max: 4 << 10}
	if cmd.Run() != nil {
		return ""
	}
	return strings.TrimSpace(out.String())
}

// phoneCount counts the lines `cmd ARGS…` prints.
func phoneCount(args ...string) *int {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, androidCmd, args...)
	var out bytes.Buffer
	cmd.Stdout = &limitedBuffer{b: &out, max: 1 << 20}
	if cmd.Run() != nil {
		return nil
	}
	n := 0
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(l, "package:") {
			n++
		}
	}
	return &n
}
