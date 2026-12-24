package main

import (
	"errors"
	"reflect"
	"runtime"
	"testing"
)

// permsUse stands in for the system: the user id, the process's groups by
// name, and whether this is a Mac with or without Full Disk Access.
func permsUse(t *testing.T, euid int, groups []string, mac bool, full bool) {
	t.Helper()
	oldE, oldEg, oldG, oldN, oldOn, oldFull := permsEuid, permsEgid, permsGroupIDs, permsGroupOf, accessOn, accessFull
	t.Cleanup(func() {
		permsEuid, permsEgid, permsGroupIDs, permsGroupOf, accessOn, accessFull = oldE, oldEg, oldG, oldN, oldOn, oldFull
	})
	permsEuid = func() int { return euid }
	// A group of its own that is none of the named ones, unless a test
	// says otherwise.
	permsEgid = func() int { return 99 }
	permsGroupIDs = func() ([]int, error) {
		ids := make([]int, len(groups))
		for i := range groups {
			ids[i] = 100 + i
		}
		return ids, nil
	}
	permsGroupOf = func(gid int) string {
		if i := gid - 100; i >= 0 && i < len(groups) {
			return groups[i]
		}
		return ""
	}
	accessOn = mac
	accessFull = func() bool { return full }
}

func TestPermsNow(t *testing.T) {
	setHome(t, t.TempDir())
	// An ordinary account: its groups are nobody's business.
	permsUse(t, 1000, []string{"staff", "everyone", "users"}, false, false)
	if b := permsNow(); b.As != "user" || b.Groups != nil || b.Disk != nil || b.OS != runtime.GOOS {
		t.Fatalf("user: %+v", b)
	}
	// One step from root, and by which groups; each once, in order.
	permsUse(t, 1000, []string{"users", "sudo", "docker", "sudo", "audio"}, false, false)
	if b := permsNow(); b.As != "admin" || !reflect.DeepEqual(b.Groups, []string{"docker", "sudo"}) {
		t.Fatalf("admin: %+v", b)
	}
	// root is past the groups.
	permsUse(t, 0, []string{"wheel", "docker"}, false, false)
	if b := permsNow(); b.As != "root" || b.Groups != nil {
		t.Fatalf("root: %+v", b)
	}
	// A Mac says whether the helper has Full Disk Access; nothing else does.
	permsUse(t, 501, []string{"staff", "admin"}, true, false)
	if b := permsNow(); b.As != "admin" || b.Disk == nil || b.Disk.Full {
		t.Fatalf("mac without: %+v", b)
	}
	permsUse(t, 501, []string{"staff"}, true, true)
	if b := permsNow(); b.As != "user" || b.Disk == nil || !b.Disk.Full {
		t.Fatalf("mac with: %+v", b)
	}
	// A group list that cannot be read is no claim of anything.
	permsUse(t, 1000, nil, false, false)
	permsGroupIDs = func() ([]int, error) { return nil, errors.New("no") }
	if b := permsNow(); b.As != "user" || b.Groups != nil {
		t.Fatalf("no list: %+v", b)
	}
	// The group the process acts as counts, in the list or not (a unit
	// started with Group=docker), and with no list at all.
	permsUse(t, 1000, []string{"users", "docker"}, false, false)
	permsEgid = func() int { return 101 }
	if b := permsNow(); b.As != "admin" || !reflect.DeepEqual(b.Groups, []string{"docker"}) {
		t.Fatalf("own group, listed too: %+v", b)
	}
	permsGroupIDs = func() ([]int, error) { return nil, errors.New("no") }
	if b := permsNow(); b.As != "admin" || !reflect.DeepEqual(b.Groups, []string{"docker"}) {
		t.Fatalf("own group alone: %+v", b)
	}
}
