//go:build !linux && !darwin

package main

// No Storage Manager here yet: Windows is not read.

import "os"

func storageSupported() bool { return false }

func storageStat(os.FileInfo) (dev, ino, nlink uint64, blocks int64, ok bool) {
	return 0, 0, 0, 0, false
}

func storageSpace(string) (total, free uint64, ok bool) { return 0, 0, false }

func storageVolumes() []storageVolume { return nil }

func storageDevs(string) (map[uint64]bool, map[string]bool) { return map[uint64]bool{}, nil }

func storageDevOf(string) (uint64, bool) { return 0, false }

func storageMountPoints() []string { return nil }

func storageGuard(string) map[string]bool { return nil }
