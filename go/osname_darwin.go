//go:build darwin

package main

import "syscall"

// readOS on a Mac: kern.osproductversion is the version About This Mac shows
// ("15.6.1"), a C string like kern.osrelease, cut to "15.6".
func readOS() OSInfo {
	o := OSInfo{ID: "macos", Name: "macOS"}
	if v, err := syscall.Sysctl("kern.osproductversion"); err == nil {
		o.Version = shortVersion(v)
	}
	return o
}
