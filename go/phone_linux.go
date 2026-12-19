//go:build linux

package main

// Reading a phone (phone.go) on Android: androidprobe's line every minute
// (with the full catalog on start and every ten minutes, and a fresh position
// every five), plus the switches and sysfs counters beside it, in a goroutine
// of its own so a slow modem never holds up the 1 Hz stream.

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed androidprobe/probe.dex
var phoneProbeDex []byte

const (
	phoneEvery     = time.Minute
	phoneFixEvery  = 5 * time.Minute
	phoneFullEvery = 10 * time.Minute
	phoneFixWait   = 20
	// Where a root helper leaves the probe for the shell user to read: its
	// own folder is root's alone (uninstall_unix.go takes it away).
	phoneProbeShared  = "/data/local/tmp/subnsub-probe.dex"
	androidAppProcess = "/system/bin/app_process"
	androidCmd        = "/system/bin/cmd"
	androidScreencap  = "/system/bin/screencap"
)

// The shell user's groups, as adbd gives them, for a root helper that runs
// the probe as that user.
var androidShellGroups = []uint32{1004, 1007, 1011, 1015, 1028, 3001, 3002, 3003, 3006, 3009, 3011}

var phoneNow struct {
	sync.Mutex
	stream  *Phone
	full    *Phone
	started bool
	ready   chan struct{}
	said    string
}

func phoneEnsureStartedLocked() {
	if !phoneNow.started {
		phoneNow.started = true
		phoneNow.ready = make(chan struct{})
		go phoneLoop()
	}
}

// phoneCurrent is the compact reading in hand for System.Phone, started on the first ask.
func phoneCurrent() *Phone {
	if !onAndroid() {
		return nil
	}
	phoneNow.Lock()
	defer phoneNow.Unlock()
	phoneEnsureStartedLocked()
	return phoneNow.stream
}

// phoneFullCurrent is the full, un-trimmed reading for GET /v1/phone.
func phoneFullCurrent() *Phone {
	if !onAndroid() {
		return nil
	}
	phoneNow.Lock()
	phoneEnsureStartedLocked()
	p := phoneNow.full
	ready := phoneNow.ready
	phoneNow.Unlock()
	if p != nil || ready == nil {
		return p
	}
	select {
	case <-ready:
	case <-time.After(12 * time.Second):
	}
	phoneNow.Lock()
	defer phoneNow.Unlock()
	return phoneNow.full
}

// phoneOnce is one full reading, made now (main.go phone & GET /v1/phone?fresh=1).
func phoneOnce(fix int) *Phone {
	if !onAndroid() {
		return nil
	}
	p := phoneRead(fix, true)
	if p != nil {
		stream := p.forStream()
		phoneNow.Lock()
		phoneNow.full = p
		phoneNow.stream = stream
		phoneNow.Unlock()
	}
	return p
}

func phoneLoop() {
	if _, err := os.Stat(androidAppProcess); err != nil {
		phoneNow.Lock()
		if phoneNow.ready != nil {
			close(phoneNow.ready)
			phoneNow.ready = nil
		}
		phoneNow.Unlock()
		return
	}
	var lastFix, lastFull time.Time
	var prev, prevFull *Phone
	first := true
	for {
		// Off the full pace (phonepace.go) there is no position and no
		// catalog: both come at once when the pace is full again.
		gear := paceGear()
		fix := 0
		if gear == paceFull && time.Since(lastFix) >= phoneFixEvery {
			fix, lastFix = phoneFixWait, time.Now()
		}
		full := first || (gear == paceFull && time.Since(lastFull) >= phoneFullEvery)
		if full {
			lastFull = time.Now()
		}
		p := phoneRead(fix, full)
		if p != nil {
			if fix > 0 && p.Location != nil {
				p.Location.AskedAt = time.Now().Unix()
			}
			// Keep the last valid location fix across non-fix minutes.
			if prev != nil && prev.Location != nil && p.Location != nil {
				if p.Location.Best == nil || (prev.Location.Best != nil && prev.Location.Best.At > p.Location.Best.At) {
					p.Location.Best = prev.Location.Best
				}
				if p.Location.AskedAt == 0 {
					p.Location.AskedAt = prev.Location.AskedAt
				}
			}
			if full {
				prevFull = p
			} else if prevFull != nil {
				carryFullCatalog(p, prevFull)
			}
			prev = p
			stream := p.forStream()
			phoneNow.Lock()
			phoneNow.full = p
			phoneNow.stream = stream
			if phoneNow.ready != nil {
				close(phoneNow.ready)
				phoneNow.ready = nil
			}
			phoneNow.Unlock()
			first = false
		} else if first {
			phoneNow.Lock()
			if phoneNow.ready != nil {
				close(phoneNow.ready)
				phoneNow.ready = nil
			}
			phoneNow.Unlock()
			first = false
		}
		pacePhoneWait()
	}
}

// carryFullCatalog keeps the 10-minute catalog sections (and any errors they
// reported) on the 1-minute readings between full passes.
func carryFullCatalog(dst, full *Phone) {
	if dst.Contacts == nil {
		dst.Contacts = full.Contacts
	}
	if dst.Calendar == nil {
		dst.Calendar = full.Calendar
	}
	if dst.MediaStore == nil {
		dst.MediaStore = full.MediaStore
	}
	if dst.Cameras == nil {
		dst.Cameras = full.Cameras
	}
	if dst.PowerUse == nil {
		dst.PowerUse = full.PowerUse
	}
	if full.Traffic != nil && full.Traffic.Month != nil {
		if dst.Traffic == nil {
			cp := *full.Traffic
			dst.Traffic = &cp
		} else if dst.Traffic.Month == nil {
			dst.Traffic.Month = full.Traffic.Month
		}
	}
	if full.AppsDetail != nil {
		if dst.AppsDetail == nil {
			cp := *full.AppsDetail
			dst.AppsDetail = &cp
		} else {
			if dst.AppsDetail.Total == nil {
				dst.AppsDetail.Total = full.AppsDetail.Total
			}
			if dst.AppsDetail.User == nil {
				dst.AppsDetail.User = full.AppsDetail.User
			}
			if len(dst.AppsDetail.Items) == 0 {
				dst.AppsDetail.Items = full.AppsDetail.Items
			}
		}
	}
	for k, v := range full.Errors {
		if k == "contacts" || k == "calendar" || k == "cameras" || k == "apps.packages" || k == "power_use" || strings.HasPrefix(k, "traffic.month.") || strings.HasPrefix(k, "media_store.") {
			if dst.Errors == nil {
				dst.Errors = make(map[string]string)
			}
			if _, exists := dst.Errors[k]; !exists {
				dst.Errors[k] = v
			}
		}
	}
}

// phoneRead runs the probe, then reads the switches and sysfs counters.
func phoneRead(fix int, full bool) *Phone {
	var p *Phone
	if out, err := phoneProbe(fix, full); err == nil {
		q, errs, perr := parsePhoneProbe(out)
		if perr == nil {
			p = q
		}
		phoneSay(perr, errs)
	} else {
		phoneSay(err, nil)
		p = &Phone{Errors: map[string]string{"probe": phoneStrN(err.Error(), phoneMaxErrLen)}}
	}
	if p == nil {
		p = &Phone{}
	}
	p.At = time.Now().Unix()
	uid := os.Geteuid()
	p.UID = &uid
	phoneEnrichSys(p)
	phoneEnrichRootDB(p)
	p.State = phoneState(p)
	if p.Location != nil && p.State != nil && p.State.LocationOn == nil {
		p.State.LocationOn = p.Location.Enabled
	}
	return p
}

func phoneEnrichSys(p *Phone) {
	if p.Device != nil && p.Device.SELinux == "" {
		if b, err := os.ReadFile("/sys/fs/selinux/enforce"); err == nil {
			switch strings.TrimSpace(string(b)) {
			case "1":
				p.Device.SELinux = "enforcing"
			case "0":
				p.Device.SELinux = "permissive"
			}
		}
	}
	for _, path := range []string{
		"/sys/class/power_supply/battery/cycle_count",
		"/sys/class/power_supply/Battery/cycle_count",
	} {
		if b, err := os.ReadFile(path); err == nil {
			if v, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && v >= 0 {
				if p.BatteryExtra == nil {
					p.BatteryExtra = &PhoneBatteryExtra{}
				}
				p.BatteryExtra.CycleCount = &v
				break
			}
		}
	}
	if b, err := os.ReadFile("/sys/class/power_supply/battery/voltage_now"); err == nil {
		if v, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && v > 0 {
			mv := v / 1000
			if mv > 0 {
				if p.BatteryExtra == nil {
					p.BatteryExtra = &PhoneBatteryExtra{}
				}
				p.BatteryExtra.VoltageMV = &mv
			}
		}
	}
}

// phoneSay logs what the probe could not do, once for each new answer.
func phoneSay(err error, errs map[string]string) {
	s := ""
	if err != nil {
		s = err.Error()
	}
	if len(errs) > 0 {
		keys := make([]string, 0, len(errs))
		for k := range errs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s += " " + k + ": " + errs[k]
		}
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
func phoneProbe(fix int, full bool) ([]byte, error) {
	root := os.Geteuid() == 0
	dex := filepath.Join(configDir(), "phone-probe.dex")
	if root {
		dex = phoneProbeShared
	}
	if err := androidDexHere(dex, phoneProbeDex, root); err != nil {
		return nil, err
	}
	wait := fix + 25
	if full {
		wait += 15
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(wait)*time.Second)
	defer cancel()
	args := []string{"/system/bin", "com.subnsub.probe.Main", strconv.Itoa(fix)}
	if full {
		args = append(args, "full")
	}
	cmd := exec.CommandContext(ctx, androidAppProcess, args...)
	cmd.Env = append(os.Environ(), "CLASSPATH="+dex)
	cmd.Dir = "/"
	if root {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 2000, Gid: 2000, Groups: androidShellGroups}}
	}
	var out bytes.Buffer
	cmd.Stdout = &limitedBuffer{b: &out, max: 1 << 20}
	if err := cmd.Run(); err != nil && out.Len() == 0 {
		return nil, err
	}
	line := bytes.TrimSpace(out.Bytes())
	if i := bytes.LastIndexByte(line, '\n'); i >= 0 {
		line = line[i+1:]
	}
	return line, nil
}

// androidDexHere writes a dex (the probe, the screen host) where it is run
// from, when it is not already there as this build has it.
func androidDexHere(path string, dex []byte, root bool) error {
	if b, err := os.ReadFile(path); err == nil && bytes.Equal(b, dex) {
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
	if err := os.WriteFile(tmp, dex, mode); err != nil {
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
func phoneState(p *Phone) *PhoneState {
	if _, err := os.Stat(androidCmd); err != nil {
		return nil
	}
	s := &PhoneState{}
	setting := func(ns, key string) string { return phoneCmd("settings", "get", ns, key) }
	valid := func(v string) string {
		if v == "" || v == "null" {
			return ""
		}
		return v
	}
	on := func(v string) *bool {
		switch v {
		case "1", "true":
			t := true
			return &t
		case "0", "false":
			f := false
			return &f
		}
		return nil
	}
	s.Airplane = on(setting("global", "airplane_mode_on"))
	s.MobileData = on(setting("global", "mobile_data"))
	s.Bluetooth = on(setting("global", "bluetooth_on"))
	s.PowerSave = on(setting("global", "low_power"))
	s.ADB = on(setting("global", "adb_enabled"))
	s.DevOptions = on(setting("global", "development_settings_enabled"))
	if v := valid(setting("global", "stay_on_while_plugged_in")); v != "" {
		t := v != "0"
		s.StayAwake = &t
	}
	s.AutoRotate = on(setting("system", "accelerometer_rotation"))
	if v := valid(setting("secure", "ui_night_mode")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && (n == 1 || n == 2) {
			t := n == 2
			s.DarkMode = &t
		}
	}
	if v, err := strconv.Atoi(setting("system", "screen_off_timeout")); err == nil && v > 0 {
		sec := v / 1000
		s.ScreenTimeoutS = &sec
	}
	if v, err := strconv.ParseFloat(setting("system", "font_scale"), 64); err == nil && v > 0 {
		v = float64(int(v*100+0.5)) / 100
		s.FontScale = &v
	}
	if v := valid(setting("secure", "location_mode")); v != "" {
		t := v != "0"
		s.LocationOn = &t
	}
	if p != nil && p.Display != nil && p.Display.NFC != nil {
		s.NFC = p.Display.NFC
	}
	if v := phoneCmd("netpolicy", "get", "restrict-background"); v != "" {
		if strings.Contains(v, "enabled") {
			t := !strings.Contains(v, "disabled")
			s.DataSaver = &t
		}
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
	if v := valid(setting("secure", "default_input_method")); v != "" {
		s.DefaultIME = phoneStrN(v, 96)
	}
	if v := valid(setting("secure", "enabled_accessibility_services")); v != "" {
		s.Accessibility = phoneStrN(v, 160)
	}
	if v := valid(setting("secure", "enabled_notification_listeners")); v != "" {
		s.NotificationListeners = phoneStrN(v, 160)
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
	if p != nil && p.AppsDetail != nil && p.AppsDetail.Total != nil && p.AppsDetail.User != nil {
		s.Apps, s.UserApps = p.AppsDetail.Total, p.AppsDetail.User
	} else {
		phoneApps.Lock()
		if time.Since(phoneApps.at) >= 10*time.Minute {
			phoneApps.at = time.Now()
			phoneApps.all = phoneCount("package", "list", "packages")
			phoneApps.user = phoneCount("package", "list", "packages", "-3")
		}
		s.Apps, s.UserApps = phoneApps.all, phoneApps.user
		phoneApps.Unlock()
	}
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

var androidMMSSMSPaths = []string{
	"/data/user_de/0/com.android.providers.telephony/databases/mmssms.db",
	"/data/data/com.android.providers.telephony/databases/mmssms.db",
	"/data/user/0/com.android.providers.telephony/databases/mmssms.db",
}

var androidCallLogPaths = []string{
	"/data/data/com.android.providers.contacts/databases/calllog.db",
	"/data/user/0/com.android.providers.contacts/databases/calllog.db",
	"/data/user_de/0/com.android.providers.contacts/databases/calllog.db",
	"/data/data/com.android.providers.contacts/databases/contacts2.db",
}

// phoneEnrichRootDB fills SMS and CallLog straight from Android's SQLite files
// when a root helper runs on a ROM that blocks com.android.shell ContentProvider reads.
func phoneEnrichRootDB(p *Phone) {
	if os.Geteuid() != 0 || p == nil {
		return
	}
	if p.SMS == nil || (p.SMS.Count == 0 && p.Errors["sms"] != "") {
		if box, _, err := phoneReadSQLiteSMS(androidMMSSMSPaths, "", 0, 0, 25); err == nil && box != nil {
			p.SMS = box
			delete(p.Errors, "sms")
		}
	}
	if p.Calls == nil || (p.Calls.Count == 0 && p.Errors["calls"] != "") {
		if box, err := phoneReadSQLiteCalls(androidCallLogPaths, 25); err == nil && box != nil {
			p.Calls = box
			delete(p.Errors, "calls")
		}
	}
	if len(p.Errors) == 0 {
		p.Errors = nil
	}
}

func phoneProbeSub(subArgs []string, stdin string, timeout time.Duration) ([]byte, error) {
	root := os.Geteuid() == 0
	dex := filepath.Join(configDir(), "phone-probe.dex")
	if root {
		dex = phoneProbeShared
	}
	if err := androidDexHere(dex, phoneProbeDex, root); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	args := append([]string{"/system/bin", "com.subnsub.probe.Main"}, subArgs...)
	cmd := exec.CommandContext(ctx, androidAppProcess, args...)
	cmd.Env = append(os.Environ(), "CLASSPATH="+dex)
	cmd.Dir = "/"
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	if root {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 2000, Gid: 2000, Groups: androidShellGroups}}
	}
	var out bytes.Buffer
	cmd.Stdout = &limitedBuffer{b: &out, max: 1 << 20}
	if err := cmd.Run(); err != nil && out.Len() == 0 {
		return nil, err
	}
	line := bytes.TrimSpace(out.Bytes())
	if i := bytes.LastIndexByte(line, '\n'); i >= 0 {
		line = line[i+1:]
	}
	return line, nil
}

func phoneThreadSMS(addr string, before, beforeID int64, limit int) (*PhoneSMSThread, error) {
	if !onAndroid() {
		return nil, errNotAPhone
	}
	raw, err := phoneProbeSub([]string{"sms-thread", strconv.FormatInt(before, 10), strconv.Itoa(limit), strconv.FormatInt(beforeID, 10)}, addr+"\n", 15*time.Second)
	if err == nil && len(raw) > 0 {
		var resp struct {
			OK      bool       `json:"ok"`
			Items   []PhoneSMS `json:"items"`
			HasMore bool       `json:"has_more"`
		}
		if json.Unmarshal(raw, &resp) == nil && resp.OK {
			for i := range resp.Items {
				m := &resp.Items[i]
				m.Address = phoneStr(m.Address)
				m.Kind = phoneStr(m.Kind)
				m.Body = phoneTextN(m.Body, 4000)
			}
			return &PhoneSMSThread{Items: resp.Items, HasMore: resp.HasMore}, nil
		}
	}
	if os.Geteuid() == 0 {
		if _, th, serr := phoneReadSQLiteSMS(androidMMSSMSPaths, addr, before, beforeID, limit); serr == nil && th != nil {
			return th, nil
		}
	}
	if err != nil {
		return nil, err
	}
	return nil, os.ErrPermission
}

func phoneSendSMSExec(subID int, to, body string) (string, string) {
	raw, err := phoneProbeSub([]string{"send-sms", strconv.Itoa(subID)}, to+"\n"+body, 20*time.Second)
	if err != nil || len(raw) == 0 {
		return "", "probe-failed"
	}
	var resp struct {
		OK     bool   `json:"ok"`
		Parts  int    `json:"parts"`
		SubID  int    `json:"sub_id"`
		Error  string `json:"error"`
		Detail string `json:"detail"`
	}
	if json.Unmarshal(raw, &resp) != nil {
		return "", "bad-probe-reply"
	}
	if !resp.OK {
		code := phoneStrN(resp.Error, 40)
		if code == "" {
			code = "send-failed"
		}
		return "", code
	}
	go func() {
		time.Sleep(450 * time.Millisecond)
		phoneOnce(0)
		wakePush()
	}()
	out, _ := json.Marshal(struct {
		Parts int `json:"parts"`
		SubID int `json:"sub_id,omitempty"`
	}{Parts: max(1, resp.Parts), SubID: resp.SubID})
	return string(out), ""
}

func phoneScreencapOnce(asShell bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, androidScreencap, "-p")
	cmd.Dir = "/"
	if asShell {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 2000, Gid: 2000, Groups: androidShellGroups}}
	}
	var out bytes.Buffer
	cmd.Stdout = &limitedBuffer{b: &out, max: 24 << 20}
	err := cmd.Run()
	return out.Bytes(), err
}

func phoneScreencapExec() ([]byte, string) {
	if !onAndroid() {
		return nil, "unsupported"
	}
	if _, err := os.Stat(androidScreencap); err != nil {
		return nil, "unsupported"
	}
	raw, _ := phoneScreencapOnce(false)
	if !hasPNGHeader(raw) && os.Geteuid() == 0 {
		raw, _ = phoneScreencapOnce(true)
	}
	if !hasPNGHeader(raw) {
		return nil, "screencap-blocked"
	}
	return raw, ""
}
