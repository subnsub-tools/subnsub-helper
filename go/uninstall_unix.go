//go:build unix

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// uninstallCheck is what would stop a removal, asked before the answer goes.
// Only one thing does: something mounted inside what is about to be deleted
// (the phone's Linux under root binds the phone's own directories, and a
// share can be mounted anywhere). The rest is best effort.
func uninstallCheck(p uninstallPlan) string {
	if p.phone {
		if mountedUnder(p.home) {
			return "uninstall-mounted"
		}
		return ""
	}
	if mountedUnder(p.conf) {
		return "uninstall-mounted"
	}
	return ""
}

// mountedUnder reports whether any mount point lies inside dir, by the
// kernel's own table where there is one (Linux, Android). Elsewhere the
// helper mounts nothing under its own directories, and false is the answer.
func mountedUnder(dir string) bool {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	return mountinfoUnder(b, dir)
}

// mountinfoUnder: field 5 of each line is the mount point, with spaces and
// the like written as octal escapes.
func mountinfoUnder(b []byte, dir string) bool {
	dir = filepath.Clean(dir)
	for _, line := range bytes.Split(b, []byte("\n")) {
		f := strings.Fields(string(line))
		if len(f) < 5 {
			continue
		}
		mp := unescapeMount(f[4])
		if mp == dir || strings.HasPrefix(mp, dir+"/") {
			return true
		}
	}
	return false
}

func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				out.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

// endOwnProcesses ends what the helper started that outlives it: the
// terminal sessions' holders (started outside the service on purpose, so an
// update leaves the shells running), the phone's Linux, the Telegram client.
func endOwnProcesses(p uninstallPlan) {
	// Every other process of this binary, or of one under the helper's own
	// directories: the pty holders, a Telegram client, a stray. By the
	// kernel's word for what each one runs, never by a command line.
	if runtime.GOOS == "darwin" {
		// No /proc: the holders end by themselves once their sockets are gone
		// (removeOwnFiles), as install.sh's uninstall ends them.
		return
	}
	self := os.Getpid()
	mine := []string{p.conf}
	if p.phone {
		mine = []string{p.home}
	}
	bin := p.bin
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == self || pid == os.Getppid() {
			continue
		}
		exe, err := os.Readlink("/proc/" + e.Name() + "/exe")
		if err != nil {
			continue
		}
		exe = strings.TrimSuffix(exe, " (deleted)")
		hit := exe == bin
		for _, d := range mine {
			if strings.HasPrefix(exe, d+"/") {
				hit = true
			}
		}
		if hit {
			syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

// removeOwnFiles deletes everything the helper put on the machine.
func removeOwnFiles(p uninstallPlan) {
	if p.phone {
		// The phone's Linux first, through its own removal (which checks
		// that nothing of the phone is mounted in it), then the whole home:
		// the binary, the identity, the Terminal's files. The boot entry and
		// what a USB install may have left staged go with it.
		if err := phoneLinuxGone(); err != nil {
			// Not the home either: what made Linux refuse is inside it.
			warnf("uninstall: the phone's Linux: %v", err)
			return
		}
		if err := removeAllOwn(p.home); err != nil {
			warnf("uninstall: %v", err)
		}
		for _, f := range []string{
			"/data/adb/service.d/subnsub.sh", "/data/adb/service.d/subnsub-helper.sh", "/data/adb/service.d/subnsub-monitor.sh",
			"/data/local/tmp/subnsub-monitor", "/data/local/tmp/subnsub-setup.sh",
			// A root helper's phone probe, left where the shell user reads it (phone_linux.go).
			"/data/local/tmp/subnsub-probe.dex",
		} {
			os.Remove(f)
		}
		os.RemoveAll("/data/adb/subnsub-stage")
		return
	}
	if err := removeAllOwn(p.conf); err != nil {
		warnf("uninstall: %v", err)
	}
	// An older name's directory left as a link to the new one.
	for _, n := range installNames {
		l := filepath.Join(p.home, ".config", n)
		if fi, err := os.Lstat(l); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			os.Remove(l)
		}
	}
	if p.bin != "" {
		dir := filepath.Dir(p.bin)
		os.Remove(p.bin)
		os.Remove(p.bin + ".prev")
		os.Remove(p.bin + ".back")
		// What an update cut short left beside it (update.go).
		for _, pre := range []string{updateTmpPrefix, "." + priorName + "-", "." + legacyName + "-"} {
			tmp, _ := filepath.Glob(filepath.Join(dir, pre+"*"))
			for _, f := range tmp {
				if fi, err := os.Lstat(f); err == nil && fi.Mode().IsRegular() {
					os.Remove(f)
				}
			}
		}
		// The links between the names (name.go): links only.
		for _, n := range installNames {
			if l := filepath.Join(dir, n); ownLink(l) {
				os.Remove(l)
			}
		}
	}
	// Its pictures in the account's icon theme (appicon_xdg.go).
	data := os.Getenv("XDG_DATA_HOME")
	if data == "" || !filepath.IsAbs(data) {
		data = filepath.Join(p.home, ".local", "share")
	}
	for _, s := range []string{"32", "48", "256"} {
		for _, n := range append([]string{"subnsub-telegram"}, installNames...) {
			os.Remove(filepath.Join(data, "icons", "hicolor", s+"x"+s, "apps", n+".png"))
		}
	}
	// The app it is listed under in System Settings (appicon_darwin.go).
	if runtime.GOOS == "darwin" {
		os.RemoveAll(filepath.Join(p.home, "Library", "Application Support", macAppFolder))
	}
	// Termux:Boot's entry, on a phone installed under Termux.
	for _, n := range installNames {
		os.Remove(filepath.Join(p.home, ".termux", "boot", n))
	}
	removeEmptyDirs(p, data)
}

// supervisorsDown takes away whatever starts the helper, and with that, on
// most systems, ends this process: the last thing it does.
func supervisorsDown(p uninstallPlan) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	run := func(name string, args ...string) error {
		return exec.CommandContext(ctx, name, args...).Run()
	}
	if p.phone {
		// Nothing starts a page-installed helper but its boot entry, gone
		// with the files.
		return
	}
	switch runtime.GOOS {
	case "darwin":
		labels := []string{"com.subnsub.helper", "com.subnsub.monitor"}
		if p.label != "" {
			labels = append([]string{p.label}, labels...)
		}
		// The job launchd runs this process as, in its own words.
		if l := os.Getenv("XPC_SERVICE_NAME"); labelOK(l) && strings.HasPrefix(l, "com.subnsub.") {
			labels = append([]string{l}, labels...)
		}
		ours := ""
		for _, l := range labels {
			plist := filepath.Join(p.home, "Library", "LaunchAgents", l+".plist")
			if _, err := os.Stat(plist); err == nil {
				os.Remove(plist)
				if ours == "" {
					ours = l
				}
			}
		}
		if ours == "" {
			ours = labels[0]
		}
		// Ends this process: launchd stops the job and forgets it.
		run("launchctl", "bootout", fmt.Sprintf("gui/%d/%s", os.Getuid(), ours))
		run("launchctl", "remove", ours)
	default:
		// The OpenWrt boot entry the helper wrote for itself (autostart.go).
		for _, n := range installNames {
			init := "/etc/init.d/" + n
			if b, err := os.ReadFile(init); err == nil && autostartOurs(b) {
				run(init, "disable")
				os.Remove(init)
			}
		}
		// The keeper's @reboot line (install.sh keeper_start).
		if out, err := exec.CommandContext(ctx, "crontab", "-l").Output(); err == nil {
			var keep [][]byte
			changed := false
			for _, l := range bytes.SplitAfter(out, []byte("\n")) {
				if keeperLine(l) {
					changed = true
					continue
				}
				keep = append(keep, l)
			}
			if changed {
				c := exec.CommandContext(ctx, "crontab", "-")
				c.Stdin = bytes.NewReader(bytes.Join(keep, nil))
				c.Run()
			}
		}
		// The systemd user unit: disabled and its file gone first, so the
		// stop below is the last word and nothing starts it again.
		unit := ""
		for _, n := range append([]string{p.name}, installNames...) {
			f := filepath.Join(p.home, ".config", "systemd", "user", n+".service")
			if _, err := os.Stat(f); err == nil {
				run("systemctl", "--user", "disable", n+".service")
				os.Remove(f)
				if unit == "" {
					unit = n + ".service"
				}
			}
		}
		if unit != "" {
			run("systemctl", "--user", "daemon-reload")
			// The unit's folder held its file when the files went.
			removeEmptyDirs(p, "")
		}
		// The keeper loop, by the pid it kept for itself (read before its
		// directory went): TERM, which it traps to stop the helper it
		// watches, this one.
		for _, pid := range p.keepers {
			syscall.Kill(pid, syscall.SIGTERM)
		}
		if unit != "" {
			// Ends this process.
			run("systemctl", "--user", "stop", "--no-block", unit)
			time.Sleep(5 * time.Second)
		}
	}
}

// removeEmptyDirs takes the folders the installer made for the helper's
// files, deepest first, where nothing else came to live in them: os.Remove
// takes a directory only when it is empty, so a folder that holds anything
// of anyone else's stays. data is the icon theme's base when it was set
// apart from the home (XDG_DATA_HOME); "" is the home's own.
func removeEmptyDirs(p uninstallPlan, data string) {
	own := data == "" || data == filepath.Join(p.home, ".local", "share")
	if own {
		data = filepath.Join(p.home, ".local", "share")
	}
	dirs := []string{
		filepath.Join(p.home, ".termux", "boot"), filepath.Join(p.home, ".termux"),
		filepath.Join(p.home, ".config", "systemd", "user"), filepath.Join(p.home, ".config", "systemd"),
	}
	if p.bin != "" {
		dirs = append(dirs, filepath.Dir(p.bin))
	}
	for _, s := range []string{"32", "48", "256"} {
		dirs = append(dirs, filepath.Join(data, "icons", "hicolor", s+"x"+s, "apps"), filepath.Join(data, "icons", "hicolor", s+"x"+s))
	}
	dirs = append(dirs, filepath.Join(data, "icons", "hicolor"), filepath.Join(data, "icons"))
	if own {
		dirs = append(dirs, data, filepath.Join(p.home, ".local"))
	}
	dirs = append(dirs, filepath.Dir(p.conf))
	for _, d := range dirs {
		if d != p.home && strings.HasPrefix(d, p.home+string(filepath.Separator)) || !own && strings.HasPrefix(d, data) {
			os.Remove(d)
		}
	}
}

// keeperLine: a crontab line that starts the keeper, under any of the names.
func keeperLine(l []byte) bool {
	for _, n := range installNames {
		if bytes.Contains(l, []byte("/.config/"+n+"/keeper.sh")) {
			return true
		}
	}
	return false
}

// keeperPids are the keep-alive loops install.sh started where there is no
// systemd (keeper_start), by the pid each keeps in its lock directory, and
// only where that pid is still a shell running the keeper script.
func keeperPids(home string) []int {
	var out []int
	for _, n := range installNames {
		dir := filepath.Join(home, ".config", n)
		b, err := os.ReadFile(filepath.Join(dir, "keeper.lock", "pid"))
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || pid <= 1 || pid == os.Getpid() {
			continue
		}
		if cmd, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline"); err == nil &&
			!bytes.Contains(cmd, []byte(filepath.Join(dir, "keeper.sh"))) {
			continue
		}
		out = append(out, pid)
	}
	return out
}

// The identifiers macOS keeps permissions under: the app the service is
// listed as, the helper, the Telegram client (sign-darwin.sh). A variable so
// a trial build beside a real install can leave the real one's alone.
var uninstallTCCIDs = "com.subnsub.helper-app com.subnsub.helper com.subnsub.telegram"

// uninstallExtras: what the system keeps about the helper outside its files.
func uninstallExtras(p uninstallPlan) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	run := func(name string, args ...string) {
		exec.CommandContext(ctx, name, args...).Run()
	}
	// firewall-read, where the helper runs as root and can turn it off.
	fwUninstall()
	switch {
	case runtime.GOOS == "darwin":
		// The app the service is listed under, out of Launch Services, and
		// the permissions macOS recorded for it and for the programs
		// (Full Disk Access, folders, Local Network).
		app := filepath.Join(p.home, "Library", "Application Support", macAppFolder, "subnsub-helper.app")
		run("/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister", "-u", app)
		for _, id := range strings.Fields(uninstallTCCIDs) {
			run("tccutil", "reset", "All", id)
		}
	case strings.Contains(p.home, "/com.termux/"):
		// The wake lock install.sh took so Termux would keep it running.
		run("termux-wake-unlock")
	}
}
