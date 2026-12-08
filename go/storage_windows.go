//go:build windows

package main

// The Storage Manager (storage.go) on Windows.
//
// A volume is a drive letter: the system's and the fixed and removable ones
// besides it (system_windows_more.go). A walk stays on its volume by not
// entering what stands for another place: a junction, a mounted folder, a
// link. What Windows does not say with a file's listing, and is not asked
// of every file apart: the room its blocks take (its length stands for
// it, so a compressed or sparse file counts for more than it takes) and
// whether it has another name (a file with two is counted twice; most of
// those are in the system's own folder).

import (
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

// A folder that stands for another place is given this for its filesystem,
// which no walk has in its set.
const winElsewhereDev = ^uint64(0)

func storageSupported() bool { return true }

func storageStat(fi os.FileInfo) (dev, ino, nlink uint64, blocks int64, ok bool) {
	d, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	if !ok || d == nil {
		return 0, 0, 0, 0, false
	}
	if d.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		dev = winElsewhereDev
	}
	if fi.Mode().IsRegular() {
		blocks = fi.Size()
	}
	return dev, 0, 1, blocks, true
}

// storageSpace: a volume's size and what this account may still write.
func storageSpace(path string) (total, free uint64, ok bool) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, false
	}
	var avail, size, all uint64
	if windows.GetDiskFreeSpaceEx(p, &avail, &size, &all) != nil || size == 0 {
		return 0, 0, false
	}
	return size, avail, true
}

// storageDevOf: the serial number of the volume a path is on, which stays
// with the volume and tells a scan kept from one from a disk that took its
// letter since.
func storageDevOf(path string) (uint64, bool) {
	if filepath.VolumeName(path) == "" {
		return 0, false
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, false
	}
	// Where the volume the path is on is mounted: its drive's root, or the
	// folder a volume is mounted in.
	at := make([]uint16, 512)
	if windows.GetVolumePathName(p, &at[0], uint32(len(at))) != nil {
		return 0, false
	}
	var serial uint32
	if windows.GetVolumeInformation(&at[0], nil, 0, &serial, nil, nil, nil, 0) != nil {
		return 0, false
	}
	// Never 0, which is what every file on a walk is given.
	return uint64(serial) | 1<<32, true
}

func storageVolumes() []storageVolume {
	out := []storageVolume{}
	roots := []string{winSystemRoot()}
	if ms, ok := scanWinMounts(); ok {
		for _, m := range ms {
			roots = append(roots, m.Path+`\`)
		}
	}
	for _, p := range roots {
		if t, f, ok := storageSpace(p); ok {
			out = append(out, storageVolume{Path: p, Total: t, Free: f})
		}
	}
	return out
}

// storageDevs: what a walk from root stays on. Every file and folder is
// given 0 (storageStat), and the volume's own number is there for what is
// asked by path (storageDevOf).
func storageDevs(root string) (map[uint64]bool, map[string]bool) {
	devs := map[uint64]bool{0: true}
	if d, ok := storageDevOf(root); ok {
		devs[d] = true
	}
	return devs, map[string]bool{}
}

// storageMountPoints: the drive letters' roots. A volume mounted in a
// folder is not listed; it is not walked into either (storageStat).
func storageMountPoints() []string {
	var out []string
	for _, v := range storageVolumes() {
		out = append(out, v.Path)
	}
	return out
}

func storageGuard(string) map[string]bool { return nil }
