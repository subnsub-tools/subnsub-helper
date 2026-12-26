package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// The privacy rule, exhaustively. Every case here is a path a real machine
// mounts something on, and the assertion is that what leaves this helper
// describes a DISK and never a person.
func TestFoldMountPath(t *testing.T) {
	cases := []struct{ in, want string }{
		// The ordinary ones, untouched.
		{"/data", "/data"},
		{"/mnt/backup", "/mnt/backup"},
		{"/var/lib/docker", "/var/lib/docker"},
		{"/System/Volumes/Data", "/System/Volumes/Data"},

		// Home directories: the segment after the home is a username by
		// construction, and everything below it is somebody's work.
		{"/home/alice", "/home"},
		{"/home/alice/projects", "/home"},
		{"/home/alice/projects/client-acme/secret", "/home"},
		{"/Users/alice/Library", "/Users"},
		{"/export/home/alice", "/export/home"},

		// Depth: three segments, so a path stops before it describes what
		// somebody is working on.
		{"/var/lib/docker/overlay2/f3a9/merged", "/var/lib/docker"},
		{"/srv/www/customer-acme/releases", "/srv/www/customer-acme"},

		// Shapes that are not a path this can reason about.
		{"/", ""},
		{"", ""},
		{"   ", ""},
		{"/a/../../etc", ""},

		// Anchors beyond the two home directories, all of them places where the
		// NEXT segment is generated from an identity rather than chosen for a
		// disk. Depth alone kept these, which is what a review caught.
		{"/root", "/root"},
		{"/root/projects/acme", "/root"},
		{"/media/alice/usb-stick", "/media"},
		{"/run/media/alice/usb-stick", "/run/media"},

		// …and the paths that still go out whole, because a mount point somebody
		// chose for a disk is the thing this section exists to report.
		{"/mnt/backup-acme", "/mnt/backup-acme"},
		{"/srv/data", "/srv/data"},
		// A Mac's external disks, one row each under the name Finder shows.
		{"/Volumes/Alice Tax Backup", "/Volumes/Alice Tax Backup"},
		{"/Volumes/T7", "/Volumes/T7"},
		{"/Volumes/MacBook Pro Time Machine Backup A", "/Volumes/MacBook Pro Time Machine Backup A"},
		{"/srv/home/data", "/srv/home/data"},

		// Windows volume roots, and ONLY volume roots.
		{`D:\`, `D:\`},
		{"D:", "D:"},
		{`d:/`, `d:/`},
		{`C:\Users\alice`, ""},
		{"relative/path", ""},
		{"alice/private-project", ""},

		// Slash noise the kernel is entitled to produce.
		{"//mnt//backup//", "/mnt/backup"},
		{"/mnt/./backup", "/mnt/backup"},
	}
	for _, c := range cases {
		if got := foldMountPath(c.in); got != c.want {
			t.Errorf("foldMountPath(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A single absurd segment must not become an absurd wire field, and the cut
// must land on a rune boundary — a byte-level truncation would put an invalid
// UTF-8 sequence on the wire, which is exactly the sort of thing that survives
// every test written in English.
func TestFoldMountPathCaps(t *testing.T) {
	long := "/mnt/" + string(make([]byte, 0))
	for i := 0; i < 120; i++ {
		long += "x"
	}
	got := foldMountPath(long)
	if len([]rune(got)) > maxMountPath {
		t.Fatalf("path not capped: %d runes", len([]rune(got)))
	}

	wide := "/mnt/"
	for i := 0; i < 120; i++ {
		wide += "\u5bbd"
	}
	got = foldMountPath(wide)
	if len([]rune(got)) > maxMountPath {
		t.Fatalf("wide path not capped: %d runes", len([]rune(got)))
	}
	for _, r := range got {
		if r == '\uFFFD' {
			t.Fatalf("cut split a rune: %q", got)
		}
	}
}

// Folding is lossy on purpose, so duplicates are the normal case rather than
// an edge one: two users' home directories and four btrfs subvolumes all
// collapse onto one row. The row that survives is the FULLEST — they are not
// necessarily the same filesystem, and first-one-wins hid a 99% disk behind a
// 10% one depending on mount order.
func TestCapMountsFoldsDuplicatesOntoTheWorstReading(t *testing.T) {
	in := []Mount{
		{Path: "/home/alice", Total: fp(100), UsedPercent: fp(10)},
		{Path: "/home/bob", Total: fp(200), UsedPercent: fp(99)},
		{Path: "/mnt/data", Total: fp(300), UsedPercent: fp(50)},
	}
	got := capMounts(in)
	if len(got) != 2 {
		t.Fatalf("want 2 rows, got %d: %+v", len(got), got)
	}
	if got[0].Path != "/home" || got[0].UsedPercent == nil || *got[0].UsedPercent != 99 {
		t.Errorf("want /home at its worst (99%%), got %+v", got[0])
	}
	if got[1].Path != "/mnt/data" {
		t.Errorf("want /mnt/data second, got %+v", got[1])
	}
	// Order must not decide the answer.
	rev := capMounts([]Mount{in[1], in[0], in[2]})
	if rev[0].UsedPercent == nil || *rev[0].UsedPercent != 99 {
		t.Errorf("mount order changed the reading: %+v", rev[0])
	}
}

// The cap keeps what needs attention, not what is largest: a small full
// partition is exactly the row worth sending, and eight healthy volumes used
// to push it off the list — out of the page's hot-flag reach with it.
func TestCapMountsKeepsTheFullestNotTheBiggest(t *testing.T) {
	in := []Mount{{Path: "/mnt/tiny", Total: fp(2e9), UsedPercent: fp(100)}}
	for i := 0; i < maxMounts; i++ {
		in = append(in, Mount{
			Path:        "/mnt/big" + string(rune('a'+i)),
			Total:       fp(4e12),
			UsedPercent: fp(12),
		})
	}
	got := capMounts(in)
	if len(got) != maxMounts {
		t.Fatalf("want %d rows, got %d", maxMounts, len(got))
	}
	for _, m := range got {
		if m.Path == "/mnt/tiny" {
			return
		}
	}
	t.Errorf("the full partition was dropped in favour of larger healthy ones: %+v", got)
}

func TestCapMountsRanksBySizeAmongEquals(t *testing.T) {
	var in []Mount
	// Same fullness across the board, so size is the tie-break that decides.
	for i := 0; i < maxMounts+6; i++ {
		in = append(in, Mount{Path: "/mnt/d" + string(rune('a'+i)),
			Total: fp(float64(i)), UsedPercent: fp(40)})
	}
	got := capMounts(in)
	if len(got) != maxMounts {
		t.Fatalf("want %d rows, got %d", maxMounts, len(got))
	}
	for _, m := range got {
		if m.Total == nil || *m.Total < 6 {
			t.Errorf("kept a small filesystem over a large one: %+v", m)
		}
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].Path >= got[i].Path {
			t.Fatalf("rows are not in display order: %+v", got)
		}
	}
}

// A row with no measurement still folds and still counts against the cap —
// what it must not do is crash the sort that reads its total.
func TestCapMountsSurvivesMissingTotals(t *testing.T) {
	in := []Mount{{Path: "/mnt/a"}, {Path: "/mnt/b", Total: fp(5)}}
	if got := capMounts(in); len(got) != 2 {
		t.Fatalf("want both rows, got %+v", got)
	}
}

// The sampler calls the collector once a second and a scan costs a statfs per
// filesystem, so the second call inside the window must reuse the first's
// answer rather than repeat the work.
func TestFillMountsThrottlesScans(t *testing.T) {
	resetMountsCache()
	scans := 0
	scan := func() ([]Mount, bool) {
		scans++
		return []Mount{{Path: "/mnt/data", Total: fp(10)}}, true
	}
	var a, b System
	fillMounts(&a, scan)
	fillMounts(&b, scan)
	if scans != 1 {
		t.Fatalf("want one scan inside the window, got %d", scans)
	}
	if len(a.Mounts) != 1 || len(b.Mounts) != 1 || b.Mounts[0].Path != "/mnt/data" {
		t.Fatalf("both snapshots should carry the row: %+v / %+v", a.Mounts, b.Mounts)
	}
	// Each snapshot gets its own slice: the cache hands the same rows to every
	// frame for thirty seconds, and one caller editing them in place would be
	// editing what all the others report.
	a.Mounts[0].Path = "/edited"
	if b.Mounts[0].Path != "/mnt/data" {
		t.Fatal("snapshots share a backing array")
	}
	expireMountsCache()
	var c System
	fillMounts(&c, scan)
	if scans != 2 {
		t.Fatalf("want a rescan once the window passed, got %d scans", scans)
	}
}

// A scan that comes back empty must not leave the previous answer standing in
// the cache — an unmounted disk should disappear from the card.
func TestFillMountsForgetsUnmounted(t *testing.T) {
	resetMountsCache()
	fillMounts(&System{}, func() ([]Mount, bool) { return []Mount{{Path: "/mnt/gone", Total: fp(1)}}, true })
	expireMountsCache()
	var s System
	fillMounts(&s, func() ([]Mount, bool) { return nil, true })
	if len(s.Mounts) != 0 {
		t.Fatalf("want no rows, got %+v", s.Mounts)
	}
}

// A scan that could not READ the mount table is not a machine with no extra
// filesystems. Caching the first as the second would hide a masked /proc for
// thirty seconds at a time instead of retrying.
func TestFillMountsKeepsTheLastGoodAnswerWhenAScanFails(t *testing.T) {
	resetMountsCache()
	fillMounts(&System{}, func() ([]Mount, bool) { return []Mount{{Path: "/mnt/data", Total: fp(1)}}, true })
	expireMountsCache()
	var s System
	fillMounts(&s, func() ([]Mount, bool) { return nil, false })
	if len(s.Mounts) != 1 || s.Mounts[0].Path != "/mnt/data" {
		t.Fatalf("a failed scan replaced the last good answer: %+v", s.Mounts)
	}
	// …and it did not become the cached answer either, so the next collection
	// tries again rather than serving the failure for the rest of the window.
	mountsCache.Lock()
	cachedAt := mountsCache.at
	mountsCache.Unlock()
	var s2 System
	scans := 0
	fillMounts(&s2, func() ([]Mount, bool) { scans++; return []Mount{{Path: "/mnt/data2"}}, true })
	if scans != 1 {
		t.Error("a failed scan was cached as a fresh answer")
	}
	mountsCache.Lock()
	moved := mountsCache.at > cachedAt
	mountsCache.Unlock()
	if !moved {
		t.Error("the successful retry did not refresh the cache")
	}
}

// Two collections can overlap, and the one that STARTED first must not
// overwrite the fresher answer just because it finished last.
func TestFillMountsPrefersTheLaterScan(t *testing.T) {
	resetMountsCache()
	var wg sync.WaitGroup
	release := make(chan struct{})
	begun := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		var s System
		// Starts first, finishes last.
		fillMounts(&s, func() ([]Mount, bool) {
			close(begun)
			<-release
			return []Mount{{Path: "/mnt/stale"}}, true
		})
	}()
	// The slow scan has begun; a fast one runs to completion behind it.
	<-begun
	var fast System
	fillMounts(&fast, func() ([]Mount, bool) { return []Mount{{Path: "/mnt/fresh"}}, true })
	close(release)
	wg.Wait()

	mountsCache.Lock()
	got := append([]Mount(nil), mountsCache.out...)
	mountsCache.Unlock()
	if len(got) != 1 || got[0].Path != "/mnt/fresh" {
		t.Fatalf("an older scan overwrote a newer one: %+v", got)
	}
}

// Both windows the cache checks move together — a helper so the tests do not
// each have to know which fields those are.
func expireMountsCache() {
	mountsCache.Lock()
	mountsCache.at -= mountsRefreshSec + 1
	mountsCache.started -= mountsRefreshSec + 1
	mountsCache.Unlock()
}

func resetMountsCache() {
	mountsCache.Lock()
	mountsCache.at, mountsCache.started, mountsCache.out, mountsCache.done = 0, 0, nil, false
	mountsCache.seq, mountsCache.won = 0, 0
	mountsCache.Unlock()
}

// Invisible and direction-changing characters are REFUSED, not stripped. A
// rule that removed them and folded the remainder let `/ho<ZWSP>me/alice` past
// the /home anchor with the username intact — and it made three sides of this
// protocol disagree about what the same string means.
func TestFoldMountPathRefusesInvisibleCharacters(t *testing.T) {
	for _, in := range []string{
		"/ho\u200bme/alice", // zero-width space walks past the anchor
		"/ho\u200dme/alice", // zero-width joiner, same trick
		"/ho\u202eme/alice", // right-to-left override
		"/mnt\u2028/data",   // line separator
		"/mnt/\u061cdata",   // arabic letter mark
		"/mnt/\u2060data",   // word joiner
		"/mnt/\ufeffdata",   // byte order mark
		"/mnt/data\ufffd",   // information already lost upstream
		"/mnt/\u0007data",   // a bell, in a path
	} {
		if got := foldMountPath(in); got != "" {
			t.Errorf("foldMountPath(%q) = %q, want refusal", in, got)
		}
	}
	// An ordinary non-ASCII path is not affected by any of that.
	if got := foldMountPath("/mnt/\u5907\u4efd"); got != "/mnt/\u5907\u4efd" {
		t.Errorf("a legitimate non-ASCII path was refused: %q", got)
	}
}

// A Mac's own volumes stay off the card; a disk somebody plugged in does not.
// The flags are what getfsstat hands back for each on an Apple-silicon Mac.
func TestMacMountHidden(t *testing.T) {
	cases := []struct {
		path  string
		flags uint32
		want  bool
	}{
		{"/System/Volumes/Data", macMntDontBrowse, true},
		{"/System/Volumes/VM", macMntDontBrowse, true},
		{"/System/Volumes/xarts", macMntDontBrowse, true},
		{"/System/Volumes/Preboot", 0, true}, // should a release drop nobrowse
		{"/Library/Developer/CoreSimulator/Volumes/iOS_22A3351", macMntRdonly | macMntDontBrowse, true},
		{"/Library/Developer/CoreSimulator", 0, true}, // the same, once folded
		{"/Volumes/com.apple.TimeMachine.localsnapshots", macMntRdonly | macMntDontBrowse, true},
		{"/Volumes/Backup", 0, false},
		{"/Volumes/Backup", macMntDontBrowse, false}, // kept out of Finder by its owner
		{"/Volumes/NTFS", macMntRdonly, false},       // macOS mounts NTFS read-only
		{"/Volumes/Work", 0x00001000, false},         // MNT_LOCAL alone
		{"/mnt/CoreSimulator-backup", 0, false},
		{"/Systems", 0, false},
	}
	for _, c := range cases {
		if got := macMountHidden(c.path, c.flags); got != c.want {
			t.Errorf("macMountHidden(%q, %#x) = %v, want %v", c.path, c.flags, got, c.want)
		}
	}
}

// A volume of the startup disk's own container is the Disk tile again; a disk
// of its own is not, and neither is a volume with a size of its own. Device
// names as getfsstat gives them on an Apple-silicon Mac whose Recovery volume
// is mounted at /Volumes/Recovery.
func TestMacInRootContainer(t *testing.T) {
	const size = 494384795648.0 // the container, in bytes
	const drift = 30 << 20      // how far one volume's figure stood from the others' on a MacBook
	cases := []struct {
		name            string
		rootFS, rootDev string
		fs, dev         string
		size            float64
		want            bool
	}{
		{"the Recovery volume", "apfs", "/dev/disk3s1s1", "apfs", "/dev/disk3s3", size, true},
		{"a second volume on the internal disk", "apfs", "/dev/disk3s1s1", "apfs", "/dev/disk3s7", size, true},
		{"a snapshot of a volume there", "apfs", "/dev/disk3s1s1", "apfs", "/dev/disk3s5s1", size, true},
		{"a snapshot there, mounted by name", "apfs", "/dev/disk3s1s1", "apfs", "com.apple.TimeMachine.2026-12-26-091500.local@/dev/disk3s5", size, true},
		{"a snapshot on another disk, named after a slice of this one", "apfs", "/dev/disk3s1s1", "apfs", "disk3s5@/dev/disk5s1", size, false},
		{"a name that only starts like a slice of this disk", "apfs", "/dev/disk3s1s1", "apfs", "disk3s5", size, false},
		{"root not mounted from a snapshot", "apfs", "/dev/disk1s1", "apfs", "/dev/disk1s4", size, true},
		{"a volume there with a size of its own", "apfs", "/dev/disk3s1s1", "apfs", "/dev/disk3s7", size / 4, false},
		{"the Recovery volume, its figure 30 MiB under root's", "apfs", "/dev/disk3s1s1", "apfs", "/dev/disk3s3", size - drift, true},
		{"the Recovery volume, its figure 30 MiB over root's", "apfs", "/dev/disk3s1s1", "apfs", "/dev/disk3s3", size + drift, true},
		{"a volume there given all but a fiftieth of the disk", "apfs", "/dev/disk3s1s1", "apfs", "/dev/disk3s7", size * 0.98, false},
		{"a volume there whose size could not be read", "apfs", "/dev/disk3s1s1", "apfs", "/dev/disk3s7", 0, false},
		{"an external APFS disk", "apfs", "/dev/disk3s1s1", "apfs", "/dev/disk5s1", 2 * size, false},
		{"an external APFS disk of the same size", "apfs", "/dev/disk3s1s1", "apfs", "/dev/disk5s1", size, false},
		{"disk30 is not disk3", "apfs", "/dev/disk3s1s1", "apfs", "/dev/disk30s1", size, false},
		{"an HFS+ disk", "apfs", "/dev/disk3s1s1", "hfs", "/dev/disk4s2", size, false},
		{"two HFS+ partitions of one disk", "hfs", "/dev/disk1s2", "hfs", "/dev/disk1s3", size, false},
		{"a disk image, not a slice", "apfs", "/dev/disk3s1s1", "apfs", "/dev/disk3", size, false},
		{"a network share", "apfs", "/dev/disk3s1s1", "apfs", "//user@server/share", size, false},
		{"no device name", "apfs", "/dev/disk3s1s1", "apfs", "", size, false},
		{"root could not be read", "", "", "apfs", "/dev/disk3s3", size, false},
	}
	for _, c := range cases {
		rootSize := size
		if c.rootDev == "" {
			rootSize = 0
		}
		if got := macInRootContainer(c.rootFS, c.rootDev, rootSize, c.fs, c.dev, c.size); got != c.want {
			t.Errorf("%s: macInRootContainer(%q, %q, …, %q, %q) = %v, want %v", c.name, c.rootFS, c.rootDev, c.fs, c.dev, got, c.want)
		}
	}
	for in, want := range map[string]string{
		"/dev/disk3s5": "disk3", "/dev/disk3s1s1": "disk3", "/dev/disk12s2": "disk12",
		"snap@/dev/disk3s5": "disk3", "a@b@/dev/disk7s1": "disk7", "disk3s5@/dev/disk5s1": "disk5",
		"disk3s5": "", "/dev/disk3": "", "/dev/disks1": "", "/dev/disk3x1": "", "/dev/disk3s": "",
		"/dev/disk3s5x": "", "/dev/disk3s5-bak": "", "/dev/disk3s1s": "", "snap@/dev/disk3": "",
		"/dev/sda1": "", "//user@server/share": "", "": "",
	} {
		if got := macContainer(in); got != want {
			t.Errorf("macContainer(%q) = %q, want %q", in, got, want)
		}
	}
}

// A root with a size of its own is told by a volume of its container that
// answers with more; equal sizes then prove nothing.
// A file is no disk; a directory, or a path that cannot be looked at, is left
// to the rest of the scan.
func TestMountOnFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "docker-init")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !mountOnFile(file) {
		t.Errorf("mountOnFile(a file) = false, want true")
	}
	if mountOnFile(dir) {
		t.Errorf("mountOnFile(a directory) = true, want false")
	}
	if mountOnFile(filepath.Join(dir, "gone")) {
		t.Errorf("mountOnFile(a path that is not there) = true, want false")
	}
}

// A volume of the startup container is on the startup disk at any size; a
// disk of its own, or anything that is not APFS on both sides, is not.
func TestMacSameContainer(t *testing.T) {
	cases := []struct {
		name            string
		rootFS, rootDev string
		fs, dev         string
		want            bool
	}{
		{"a volume of the startup container", "apfs", "/dev/disk3s1s1", "apfs", "/dev/disk3s7", true},
		{"a snapshot there, mounted by name", "apfs", "/dev/disk3s1s1", "apfs", "snap@/dev/disk3s5", true},
		{"an external APFS disk", "apfs", "/dev/disk3s1s1", "apfs", "/dev/disk5s1", false},
		{"an HFS+ disk", "apfs", "/dev/disk3s1s1", "hfs", "/dev/disk3s9", false},
		{"an HFS+ startup disk", "hfs", "/dev/disk1s2", "hfs", "/dev/disk1s3", false},
		{"a network share", "apfs", "/dev/disk3s1s1", "apfs", "//user@server/share", false},
		{"root could not be read", "", "", "apfs", "/dev/disk3s3", false},
	}
	for _, c := range cases {
		if got := macSameContainer(c.rootFS, c.rootDev, c.fs, c.dev); got != c.want {
			t.Errorf("%s: macSameContainer = %v, want %v", c.name, got, c.want)
		}
	}
}

// The mark travels with its row through the fold and the cap, and is sent
// under the name the relay and the page read.
func TestCapMountsKeepsSameDisk(t *testing.T) {
	yes, no := true, false
	out := capMounts([]Mount{
		{Path: "/boot/efi", UsedPercent: fp(6), SameDisk: &yes},
		{Path: "/data", UsedPercent: fp(40), SameDisk: &no},
		{Path: "/boot", UsedPercent: fp(25), SameDisk: &yes},
		{Path: "/mnt/share", UsedPercent: fp(10)},
	})
	got := map[string]string{}
	for _, m := range out {
		switch {
		case m.SameDisk == nil:
			got[m.Path] = "unknown"
		case *m.SameDisk:
			got[m.Path] = "same"
		default:
			got[m.Path] = "other"
		}
	}
	if len(out) != 4 || got["/boot"] != "same" || got["/boot/efi"] != "same" || got["/data"] != "other" || got["/mnt/share"] != "unknown" {
		t.Fatalf("capMounts lost or moved the mark: %v", got)
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), `"same_disk":true`); n != 2 {
		t.Errorf("want same_disk true for the two partitions, got %d in %s", n, b)
	}
	if n := strings.Count(string(b), `"same_disk":false`); n != 1 {
		t.Errorf("want same_disk false for the other disk, got %d in %s", n, b)
	}
	if n := strings.Count(string(b), `"same_disk"`); n != 3 {
		t.Errorf("a row that could not be told sends no same_disk: %s", b)
	}
}

func TestMacRootSized(t *testing.T) {
	const size = 494384795648.0
	const drift = 30 << 20
	cases := []struct {
		name            string
		rootFS, rootDev string
		rootSize        float64
		fs, dev         string
		size            float64
		want            bool
	}{
		{"a system volume with the container's size", "apfs", "/dev/disk1s1", size / 2, "apfs", "/dev/disk1s4", size, true},
		{"a volume as big as root", "apfs", "/dev/disk1s1", size / 2, "apfs", "/dev/disk1s5", size / 2, false},
		{"the Update volume, its figure 30 MiB over root's", "apfs", "/dev/disk3s1s1", size - drift, "apfs", "/dev/disk3s4", size, false},
		{"a volume a fiftieth bigger than root", "apfs", "/dev/disk1s1", size * 0.98, "apfs", "/dev/disk1s4", size, true},
		{"a smaller volume", "apfs", "/dev/disk1s1", size, "apfs", "/dev/disk1s5", size / 2, false},
		{"a bigger disk of its own", "apfs", "/dev/disk1s1", size / 2, "apfs", "/dev/disk5s1", size, false},
		{"a bigger HFS+ disk", "apfs", "/dev/disk1s1", size / 2, "hfs", "/dev/disk4s2", size, false},
		{"root could not be read", "", "", 0, "apfs", "/dev/disk1s4", size, false},
	}
	for _, c := range cases {
		if got := macRootSized(c.rootFS, c.rootDev, c.rootSize, c.fs, c.dev, c.size); got != c.want {
			t.Errorf("%s: macRootSized = %v, want %v", c.name, got, c.want)
		}
	}
}
