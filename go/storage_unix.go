//go:build linux || darwin

package main

import (
	"os"
	"syscall"
)

func storageSupported() bool { return true }

// storageStat: the filesystem a file is on, its number there, how many names
// it has, and the bytes its blocks take.
func storageStat(fi os.FileInfo) (dev, ino, nlink uint64, blocks int64, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, 0, 0, 0, false
	}
	return uint64(st.Dev), uint64(st.Ino), uint64(st.Nlink), int64(st.Blocks) * 512, true
}

// storageSpace: a filesystem's size and what this account may still write.
func storageSpace(path string) (total, free uint64, ok bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, false
	}
	bs := fsBlockSize(&st)
	if bs <= 0 || st.Blocks == 0 {
		return 0, 0, false
	}
	return uint64(float64(st.Blocks) * bs), uint64(float64(st.Bavail) * bs), true
}

func storageDevOf(path string) (uint64, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	dev, _, _, _, ok := storageStat(fi)
	return dev, ok
}

func storageVolumesFrom(root string, rest []Mount) []storageVolume {
	out := []storageVolume{}
	for _, p := range append([]string{root}, mountPaths(rest)...) {
		if t, f, ok := storageSpace(p); ok {
			out = append(out, storageVolume{Path: p, Total: t, Free: f})
		}
	}
	return out
}

func mountPaths(ms []Mount) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.Path)
	}
	return out
}
