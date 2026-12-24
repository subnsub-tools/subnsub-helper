package main

import (
	"os"
	"os/user"
	"runtime"
	"sort"
	"strconv"
)

// What the system lets this helper do on the computer it runs on, for the
// Security tab (user 2026-12-24: where can the permissions a helper has be
// seen, Full Disk Access on macOS, root on Linux; a column for them in
// Security).
//
// The page already knows what the OWNER lets a browser do here — the remote
// terminal, the remote update: the helper's own switches, in its hello. What
// it could not see is how far those reach once they are on, which is the
// system's side of it:
//
//	as      who the helper runs as. "root"; "admin", an account that is one
//	        step from root (a member of one of the groups in Groups: it may
//	        sudo, or start a container as root); or "user".
//	groups  those groups, by name, of the ones this process is in. Read
//	        from the process's own group and group list and nothing tried: no sudo is
//	        run to find out, which would be a line in the machine's auth
//	        log every time the page is opened.
//	disk    on a Mac, whether the helper has Full Disk Access (access.go):
//	        without it the folders macOS guards are asked about one at a
//	        time, at the screen.
//
// Neither the account's name nor its id is said. Served on request to a
// browser on the allowlist, over the direct roads only, as the other
// Security reads are (logins.go, firewall.go); never pushed to the relay.

type permsBody struct {
	OS     string      `json:"os"`
	As     string      `json:"as"`
	Groups []string    `json:"groups,omitempty"`
	Disk   *accessBody `json:"disk,omitempty"`
}

// permsStepGroups: membership is one step from root. sudo, wheel and admin
// are whom sudoers lets in on the systems this helper runs on; the docker,
// lxd and incus-admin sockets start a container that is root on the host.
var permsStepGroups = map[string]bool{
	"sudo": true, "wheel": true, "admin": true,
	"docker": true, "lxd": true, "incus-admin": true,
}

// The system's part, replaced in tests.
var (
	permsEuid = os.Geteuid
	// The group the process acts as: getgroups(2) need not list it.
	permsEgid     = os.Getegid
	permsGroupIDs = os.Getgroups
	permsGroupOf  = func(gid int) string {
		g, err := user.LookupGroupId(strconv.Itoa(gid))
		if err != nil {
			return ""
		}
		return g.Name
	}
)

// permsSupported: where "who it runs as" is a user id and a group list.
func permsSupported() bool { return runtime.GOOS != "windows" }

// permsWho: who the helper runs as, and by which groups it is one step
// from root.
func permsWho() (string, []string) {
	// root is past every group: the list would say nothing more.
	if permsEuid() == 0 {
		return "root", nil
	}
	// The group it acts as, then the rest of its list: a list that cannot
	// be read still leaves the first.
	gids := []int{permsEgid()}
	if more, err := permsGroupIDs(); err == nil {
		gids = append(gids, more...)
	}
	var groups []string
	seen := map[string]bool{}
	for _, gid := range gids {
		if name := permsGroupOf(gid); permsStepGroups[name] && !seen[name] {
			seen[name] = true
			groups = append(groups, name)
		}
	}
	sort.Strings(groups)
	if len(groups) > 0 {
		return "admin", groups
	}
	return "user", nil
}

func permsNow() permsBody {
	b := permsBody{OS: runtime.GOOS}
	b.As, b.Groups = permsWho()
	if accessOn {
		d := accessNow()
		b.Disk = &d
	}
	return b
}
