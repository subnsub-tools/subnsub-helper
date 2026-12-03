package main

import "strings"

func storageVolumes() []storageVolume {
	ms, _ := scanLinuxMounts()
	return storageVolumesFrom(linuxRootPath(), ms)
}

// storageDevs: the filesystems a walk from root stays on, and the folders it does not enter.
func storageDevs(root string) (map[uint64]bool, map[string]bool) {
	devs := map[uint64]bool{}
	if d, ok := storageDevOf(root); ok {
		devs[d] = true
	}
	return devs, map[string]bool{"/proc": true, "/sys": true, "/dev": true}
}

// storageMountPoints: where every filesystem is mounted, binds included.
func storageMountPoints() []string {
	raw, ok := readSmall("/proc/self/mounts")
	if !ok {
		return nil
	}
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		if f := strings.Fields(line); len(f) >= 2 {
			out = append(out, unescapeMountField(f[1]))
		}
	}
	return out
}

func storageGuard(string) map[string]bool { return nil }
