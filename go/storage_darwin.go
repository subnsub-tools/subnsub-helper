package main

import (
	"context"
	"path/filepath"
	"syscall"
	"time"
)

func storageVolumes() []storageVolume {
	ms, _ := scanMacMounts()
	return storageVolumesFrom("/", ms)
}

// storageDevs: the filesystems a walk from root stays on, and the folders it
// does not enter. The startup disk is two volumes of one container: "/" is
// the sealed system, and what people keep (/Users, /Applications, …) is the
// Data volume, reached from "/" by firmlinks; both are walked as one, and
// the Data volume's own mount point is not entered a second time.
func storageDevs(root string) (map[uint64]bool, map[string]bool) {
	devs := map[uint64]bool{}
	if d, ok := storageDevOf(root); ok {
		devs[d] = true
	}
	skip := map[string]bool{"/dev": true}
	if root == "/" {
		if d, ok := storageDevOf("/System/Volumes/Data"); ok {
			devs[d] = true
		}
		skip["/System/Volumes"] = true
	}
	return devs, skip
}

// storageMountPoints: where every filesystem is mounted.
func storageMountPoints() []string {
	n, err := syscall.Getfsstat(nil, mntNoWait)
	if err != nil || n <= 0 {
		return nil
	}
	buf := make([]syscall.Statfs_t, n+8)
	n, err = syscall.Getfsstat(buf, mntNoWait)
	if err != nil {
		return nil
	}
	var out []string
	for i := 0; i < n && i < len(buf); i++ {
		out = append(out, cstr(buf[i].Mntonname[:]))
	}
	return out
}

// storageGuard: the folders a walk leaves unopened. macOS answers the first
// open of each of these by asking the person at the screen, and the open
// waits for the answer; with Full Disk Access it asks nothing. Whether the
// helper has that is told by a file only it unlocks, which is refused at
// once and without a question.
func storageGuard(home string) map[string]bool {
	if home == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if f, err := storageOpen(ctx, filepath.Join(home, "Library/Application Support/com.apple.TCC/TCC.db")); err == nil {
		f.Close()
		return nil
	}
	m := map[string]bool{}
	for _, d := range []string{"Desktop", "Documents", "Downloads", "Music", "Movies", "Pictures",
		"Library/Mobile Documents", "Library/CloudStorage", "Library/Containers", "Library/Group Containers", "Library/Daemon Containers"} {
		m[filepath.Join(home, d)] = true
	}
	return m
}
