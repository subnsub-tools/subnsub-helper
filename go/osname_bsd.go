//go:build freebsd || openbsd || netbsd || dragonfly

package main

import (
	"runtime"
	"syscall"
)

var bsdNames = map[string]string{
	"freebsd": "FreeBSD", "openbsd": "OpenBSD", "netbsd": "NetBSD", "dragonfly": "DragonFly BSD",
}

// readOS on the BSDs, where the system and its kernel are one release:
// kern.osrelease ("14.1-RELEASE-p5") is a C string, the one sysctl shape this
// build reads (system_other.go), cut to "14.1".
func readOS() OSInfo {
	o := OSInfo{ID: runtime.GOOS, Name: bsdNames[runtime.GOOS]}
	if v, err := syscall.Sysctl("kern.osrelease"); err == nil {
		o.Version = shortVersion(v)
	}
	return o
}
