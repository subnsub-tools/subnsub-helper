//go:build linux

package main

// The one mounts test that is about LINUX rather than about mounts: the
// function it exercises parses /proc/self/mountinfo and is defined in
// system_linux.go, behind that file's own build tag.
//
// Split out rather than left where it was written, because the test file it
// came from has no tag and `GOOS=windows go vet ./...` is what build.sh relies
// on to keep the Windows port from rotting while it is switched off. One
// untagged reference to a Linux-only symbol turns that guard into a failure
// nobody reads, and it had been failing since 2026-08-07.

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// The kernel escapes space, tab, newline and backslash in /proc/mounts as
// three-digit octal. A parser that misses that reads one path as two fields
// and measures the wrong filesystem.
func TestUnescapeMountField(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`/mnt/my\040disk`, "/mnt/my disk"},
		{`/mnt/a\011b`, "/mnt/a\tb"},
		{`/mnt/a\012b`, "/mnt/a\nb"},
		{`/mnt/a\134b`, `/mnt/a\b`},
		{"/mnt/plain", "/mnt/plain"},
		// Not an escape this understands: left exactly as found rather than
		// given an invented meaning.
		{`/mnt/a\zzb`, `/mnt/a\zzb`},
		{`/mnt/trailing\`, `/mnt/trailing\`},
		{`/mnt/short\04`, `/mnt/short\04`},
	} {
		if got := unescapeMountField(c.in); got != c.want {
			t.Errorf("unescapeMountField(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A made-up sysfs: a drive with three partitions, a second drive, a mapped
// volume on one partition and one spread over both drives.
func fakeSysfs(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	mk := func(parts ...string) string {
		p := filepath.Join(append([]string{root}, parts...)...)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	touch := func(p string) {
		if err := os.WriteFile(p, []byte("1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, at string) {
		if err := os.MkdirAll(filepath.Dir(at), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, at); err != nil {
			t.Fatal(err)
		}
	}
	sda := mk("devices", "pci0", "block", "sda")
	sdb := mk("devices", "pci0", "block", "sdb")
	devs := map[string]string{"8:0": sda, "8:16": sdb}
	for i, n := range []string{"sda1", "sda15", "sda16"} {
		p := mk("devices", "pci0", "block", "sda", n)
		touch(filepath.Join(p, "partition"))
		devs["8:"+strconv.Itoa(i+1)] = p
	}
	sdb1 := mk("devices", "pci0", "block", "sdb", "sdb1")
	touch(filepath.Join(sdb1, "partition"))
	devs["8:17"] = sdb1
	// dm-0 stands on sda1 alone; dm-1 on sda1 and sdb1; dm-2 on dm-0.
	dm0 := mk("devices", "virtual", "block", "dm-0")
	link(filepath.Join(sda, "sda1"), filepath.Join(dm0, "slaves", "sda1"))
	dm1 := mk("devices", "virtual", "block", "dm-1")
	link(filepath.Join(sda, "sda1"), filepath.Join(dm1, "slaves", "sda1"))
	link(sdb1, filepath.Join(dm1, "slaves", "sdb1"))
	dm2 := mk("devices", "virtual", "block", "dm-2")
	link(dm0, filepath.Join(dm2, "slaves", "dm-0"))
	devs["253:0"], devs["253:1"], devs["253:2"] = dm0, dm1, dm2
	// md0 is an array over both drives and md1 one on sda alone, each with a
	// partition of its own.
	md0 := mk("devices", "virtual", "block", "md0")
	link(filepath.Join(sda, "sda1"), filepath.Join(md0, "slaves", "sda1"))
	link(sdb1, filepath.Join(md0, "slaves", "sdb1"))
	md0p1 := mk("devices", "virtual", "block", "md0", "md0p1")
	touch(filepath.Join(md0p1, "partition"))
	md1 := mk("devices", "virtual", "block", "md1")
	link(filepath.Join(sda, "sda15"), filepath.Join(md1, "slaves", "sda15"))
	md1p1 := mk("devices", "virtual", "block", "md1", "md1p1")
	touch(filepath.Join(md1p1, "partition"))
	devs["259:0"], devs["259:1"] = md0p1, md1p1
	for id, dir := range devs {
		link(dir, filepath.Join(root, "dev", "block", id))
	}
	return root
}

func TestBlockDiskName(t *testing.T) {
	sysfs := fakeSysfs(t)
	cases := []struct {
		name         string
		major, minor uint64
		want         string
	}{
		{"the root partition", 8, 1, "sda"},
		{"the EFI partition of the same drive", 8, 2, "sda"},
		{"the boot partition of the same drive", 8, 3, "sda"},
		{"a whole drive with a filesystem on it", 8, 16, "sdb"},
		{"a partition of the second drive", 8, 17, "sdb"},
		{"a mapped volume on one partition", 253, 0, "sda"},
		{"a mapped volume on a mapped volume", 253, 2, "sda"},
		{"a mapped volume spread over two drives", 253, 1, ""},
		{"a partition of an array over two drives", 259, 0, ""},
		{"a partition of an array on one drive", 259, 1, "sda"},
		{"an overlay or a subvolume: no block device", 0, 42, ""},
		{"a device sysfs does not know", 9, 9, ""},
	}
	for _, c := range cases {
		if got := blockDiskName(sysfs, c.major, c.minor); got != c.want {
			t.Errorf("%s: blockDiskName(%d:%d) = %q, want %q", c.name, c.major, c.minor, got, c.want)
		}
	}
}

// On the machine the suite runs on: "/" is of some disk or of none, and the
// answer does not change between two looks.
func TestBlockDiskOfPathIsSteady(t *testing.T) {
	a, b := blockDiskOfPath("/"), blockDiskOfPath("/")
	if a != b {
		t.Errorf("blockDiskOfPath(/) = %q then %q", a, b)
	}
	if got := blockDiskOfPath("/no/such/path/here"); got != "" {
		t.Errorf("blockDiskOfPath(a path that is not there) = %q, want none", got)
	}
}
