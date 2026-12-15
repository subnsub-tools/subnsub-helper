//go:build linux

package main

// firewallread_linux.go — "firewall-read on" and "off": lets the firewall's
// rules be read for one account's helper, which does not run as root
// (the user, 2026-12-12: rules are shown only once someone asks for them,
// and what is needed for that is done on the computer itself).
//
// WHAT "on" SETS UP, as root (run with sudo, from an SSH or local terminal:
// the helper's own Terminal and SSH run with no new privileges):
//   - a fixed script, root's own (/usr/local/libexec/subnsub-helper/
//     firewall-read), that reads ufw's status, firewalld's zones, nft's and
//     iptables' rules and ss's listening sockets, changes nothing, and takes
//     no input but the account's number;
//   - a folder for what it reads, root's own (/var/lib/subnsub-helper/
//     firewall/<uid>), its file readable by that account alone;
//   - a systemd path unit that runs the script when that account's helper
//     writes its config folder's firewall/ask — when a page looks — and a
//     template service it starts. The account never runs anything as root:
//     root runs its own script, and never this helper's binary, which the
//     account may replace.
// Without systemd the script runs once, now, and "on" again reads again.
// "off" removes all of it.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	fwJobDir     = "/usr/local/libexec/subnsub-helper"
	fwJobScript  = fwJobDir + "/firewall-read"
	fwJobService = "/etc/systemd/system/subnsub-helper-firewall@.service"
)

const fwJobScriptText = `#!/bin/sh
# Written by "subnsub-helper firewall-read on", removed by "firewall-read off".
# Reads this computer's firewall rules for one account's helper. It changes
# nothing, and takes no input but the account's number.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
uid="$1"
case "$uid" in ''|*[!0-9]*) exit 2 ;; esac
dir=/var/lib/subnsub-helper/firewall/$uid
[ -d "$dir" ] && [ ! -L "$dir" ] || exit 2
out="$dir/rules"
if [ -f "$out" ]; then
  age=$(( $(date +%s) - $(stat -c %Y "$out" 2>/dev/null || echo 0) ))
  [ "$age" -lt 5 ] && exit 0
fi
tmp=$(mktemp "$dir/.rules.XXXXXX") || exit 1
{
  echo "subnsub-firewall 1"
  echo "@ $(date +%s)"
  if command -v ufw >/dev/null 2>&1; then echo "== ufw"; timeout 10 ufw status verbose 2>&1; fi
  if command -v firewall-cmd >/dev/null 2>&1; then
    state=$(timeout 10 firewall-cmd --state 2>&1)
    echo "== firewalld"; echo "$state"
    if [ "$state" = running ]; then
      echo "== firewalld-default"; timeout 10 firewall-cmd --get-default-zone 2>&1
      echo "== firewalld-zones"; timeout 20 firewall-cmd --list-all-zones 2>&1
    fi
  fi
  if command -v nft >/dev/null 2>&1; then echo "== nft"; timeout 10 nft -j list ruleset 2>&1; fi
  if command -v iptables-save >/dev/null 2>&1; then echo "== iptables"; timeout 10 iptables-save 2>&1; fi
  if command -v ip6tables-save >/dev/null 2>&1; then echo "== ip6tables"; timeout 10 ip6tables-save 2>&1; fi
  if command -v ss >/dev/null 2>&1; then echo "== ss"; timeout 10 ss -Hlntup 2>&1; fi
} 2>/dev/null | head -c 8388608 > "$tmp"
if chown "$uid" "$tmp" && chmod 0400 "$tmp" && mv -f "$tmp" "$out"; then exit 0; fi
rm -f "$tmp"
exit 1
`

const fwJobServiceText = `[Unit]
Description=Read the firewall's rules for a helper (subnsub-helper firewall-read)

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/subnsub-helper/firewall-read %i
TimeoutStartSec=90
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
`

func runFirewallReadCLI(args []string) int {
	way, name := "", ""
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "on", "off", "status":
			way = a
		case "--user":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "--user needs a name")
				return 2
			}
			i++
			name = args[i]
		case "-h", "--help", "help":
			fwReadUsage()
			return 0
		default:
			fmt.Fprintf(os.Stderr, "unknown argument %q\n", a)
			fwReadUsage()
			return 2
		}
	}
	if way == "" {
		way = "status"
	}
	u, err := fwJobUser(name)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	uid, _ := strconv.Atoi(u.Uid)
	self := fwSelfCommand()
	switch way {
	case "status":
		if uid == 0 {
			fmt.Println("This helper runs as root and reads the firewall's rules itself.")
			return 0
		}
		if _, err := os.Stat(fwPathUnit(uid)); err == nil {
			fmt.Printf("On: the firewall's rules are read for %s's helper when its Security page is open.\nTo undo: sudo %s firewall-read off\n", u.Username, self)
			return 0
		}
		if _, err := os.Stat(fwDumpPath(uid)); err == nil {
			fmt.Printf("Read once: the rules were read for %s's helper by hand.\nTo read them again: sudo %s firewall-read on\nTo remove them: sudo %s firewall-read off\n", u.Username, self, self)
			return 0
		}
		fmt.Printf("Off. To let %s's helper show the firewall's rules: sudo %s firewall-read on\n", u.Username, self)
		return 0
	case "on":
		if os.Geteuid() != 0 {
			fmt.Fprintf(os.Stderr, "This needs root. Run: sudo %s firewall-read on\n", self)
			return 1
		}
		if uid == 0 {
			fmt.Println("Nothing to do: a helper that runs as root reads the firewall's rules itself.")
			return 0
		}
		return fwJobOn(u, uid, self)
	default:
		if os.Geteuid() != 0 {
			fmt.Fprintf(os.Stderr, "This needs root. Run: sudo %s firewall-read off\n", self)
			return 1
		}
		return fwJobOff(uid)
	}
}

func fwReadUsage() {
	fmt.Println(`Usage: sudo subnsub-helper firewall-read on|off [--user NAME]
       subnsub-helper firewall-read [status]

on    lets this computer's firewall rules be read for the account's helper:
      a fixed read-only script run as root when the helper's Security page
      is open. It changes no rule.
off   removes the script, its units and what it read.

The account is the one that ran sudo, or --user NAME.`)
}

// fwJobUser is whose helper: --user, else the account that ran sudo, else
// this one.
func fwJobUser(name string) (*user.User, error) {
	if name != "" {
		return user.Lookup(name)
	}
	if os.Geteuid() == 0 {
		if s := os.Getenv("SUDO_UID"); s != "" {
			if n, err := strconv.Atoi(s); err == nil && n > 0 {
				return user.LookupId(s)
			}
		}
	}
	return user.Current()
}

// fwSelfCommand is how a person would run this binary again: its path, with
// the home folder written as ~ where it is under the one that ran sudo.
func fwSelfCommand() string {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return "~/.local/bin/subnsub-helper"
	}
	if u, err := fwJobUser(""); err == nil && u.HomeDir != "" && strings.HasPrefix(exe, u.HomeDir+"/") {
		return "~/" + strings.TrimPrefix(exe, u.HomeDir+"/")
	}
	return exe
}

func fwSystemd() bool {
	st, err := os.Stat("/run/systemd/system")
	if err != nil || !st.IsDir() {
		return false
	}
	_, err = exec.LookPath("systemctl")
	return err == nil
}

// fwRootDir makes a folder root's own, or finds it so; never one that is a
// link, or another's.
func fwRootDir(dir string, mode os.FileMode) error {
	if err := os.MkdirAll(dir, mode); err != nil {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New(dir + " is not a folder")
	}
	if err := os.Chown(dir, 0, 0); err != nil {
		return err
	}
	return os.Chmod(dir, mode)
}

func fwWriteRoot(path, text string, mode os.FileMode) error {
	tmp := path + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	os.Chown(tmp, 0, 0)
	os.Chmod(tmp, mode)
	return os.Rename(tmp, path)
}

func fwJobOn(u *user.User, uid int, self string) int {
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "firewall-read on:", err)
		return 1
	}
	if u.HomeDir == "" {
		return fail(errors.New("no home folder for " + u.Username))
	}
	ask := filepath.Join(configDirIn(u.HomeDir), "firewall", "ask")
	if strings.ContainsAny(ask, "\n\r\t%\\") || strings.Contains(ask, " ") {
		return fail(errors.New("the helper's folder has a name a systemd unit cannot hold: " + ask))
	}
	if err := fwRootDir(fwJobDir, 0o755); err != nil {
		return fail(err)
	}
	if err := fwWriteRoot(fwJobScript, fwJobScriptText, 0o755); err != nil {
		return fail(err)
	}
	for _, d := range []string{"/var/lib/subnsub-helper", fwDumpRoot, filepath.Join(fwDumpRoot, strconv.Itoa(uid))} {
		if err := fwRootDir(d, 0o755); err != nil {
			return fail(err)
		}
	}
	if !fwSystemd() {
		out, err := exec.Command("/bin/sh", fwJobScript, strconv.Itoa(uid)).CombinedOutput()
		if err != nil {
			return fail(fmt.Errorf("%v %s", err, strings.TrimSpace(string(out))))
		}
		fmt.Printf("Read once: this system has no systemd to read the rules again when the page asks.\nTo read them again: sudo %s firewall-read on\nTo remove them: sudo %s firewall-read off\n", self, self)
		return 0
	}
	unit := fmt.Sprintf("[Unit]\nDescription=Read the firewall's rules for the helper of account %d (subnsub-helper firewall-read)\n\n[Path]\nPathModified=%s\nUnit=subnsub-helper-firewall@%d.service\n\n[Install]\nWantedBy=paths.target\n", uid, ask, uid)
	if err := fwWriteRoot(fwJobService, fwJobServiceText, 0o644); err != nil {
		return fail(err)
	}
	if err := fwWriteRoot(fwPathUnit(uid), unit, 0o644); err != nil {
		return fail(err)
	}
	name := filepath.Base(fwPathUnit(uid))
	for _, c := range [][]string{{"daemon-reload"}, {"enable", "--now", name}, {"start", fmt.Sprintf("subnsub-helper-firewall@%d.service", uid)}} {
		if out, err := exec.Command("systemctl", c...).CombinedOutput(); err != nil {
			return fail(fmt.Errorf("systemctl %s: %v %s", strings.Join(c, " "), err, strings.TrimSpace(string(out))))
		}
	}
	fmt.Printf("On: the firewall's rules are read for %s's helper when its Security page is open. No rule changes.\nTo undo: sudo %s firewall-read off\n", u.Username, self)
	return 0
}

func fwJobOff(uid int) int {
	if fwSystemd() {
		name := filepath.Base(fwPathUnit(uid))
		if _, err := os.Stat(fwPathUnit(uid)); err == nil {
			exec.Command("systemctl", "disable", "--now", name).Run()
		}
	}
	os.Remove(fwPathUnit(uid))
	os.RemoveAll(filepath.Join(fwDumpRoot, strconv.Itoa(uid)))
	others, _ := filepath.Glob("/etc/systemd/system/subnsub-helper-firewall-*.path")
	left, _ := os.ReadDir(fwDumpRoot)
	if len(others) == 0 && len(left) == 0 {
		os.Remove(fwJobService)
		os.Remove(fwJobScript)
		os.Remove(fwJobDir)
		os.Remove(fwDumpRoot)
		os.Remove("/var/lib/subnsub-helper")
	}
	if fwSystemd() {
		exec.Command("systemctl", "daemon-reload").Run()
	}
	fmt.Println("Off: the firewall's rules are no longer read for this account's helper, and what was read is removed.")
	return 0
}

// fwUninstall turns firewall-read off with the helper (uninstall.go), where
// the helper runs as root and can.
func fwUninstall() {
	uid := os.Getuid()
	if _, err := os.Stat(fwPathUnit(uid)); err == nil && os.Geteuid() == 0 {
		fwJobOff(uid)
	}
}

// fwUninstallLines are the lines root would run for what the helper cannot
// take away itself: firewall-read, turned on with sudo for this account.
// "" where it is not on, or where the helper is root and takes it itself.
func fwUninstallLines() string {
	uid := os.Getuid()
	unit := fwPathUnit(uid)
	if _, err := os.Stat(unit); err != nil || os.Geteuid() == 0 {
		return ""
	}
	return "sudo systemctl disable --now " + filepath.Base(unit) +
		" && sudo rm -rf " + unit + " " + filepath.Join(fwDumpRoot, strconv.Itoa(uid)) +
		" && { ls /etc/systemd/system/subnsub-helper-firewall-*.path >/dev/null 2>&1 || sudo rm -rf " +
		fwJobService + " " + fwJobDir + " /var/lib/subnsub-helper; }" +
		" && sudo systemctl daemon-reload"
}
