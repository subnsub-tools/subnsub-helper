//go:build darwin

package main

import (
	"os"
	"testing"
	"unsafe"
)

// The struct is the size sys/resource.h gives (checked against clang on
// macOS 15), the counters where it puts them.
func TestRusageInfoV2Layout(t *testing.T) {
	var ri rusageInfoV2
	if off := unsafe.Offsetof(ri.diskRead); off != 144 {
		t.Fatalf("ri_diskio_bytesread at %d", off)
	}
	if off := unsafe.Offsetof(ri.diskWritten); off != 152 {
		t.Fatalf("ri_diskio_byteswritten at %d", off)
	}
}

// This process's counters are read; launchd's (root's) are not, unless
// this runs as root.
func TestProcsIO(t *testing.T) {
	io := procsIO()
	if _, ok := io[os.Getpid()]; !ok {
		t.Fatalf("no counters for this process (%d programs read)", len(io))
	}
	if _, ok := io[1]; ok && os.Geteuid() != 0 {
		t.Fatal("launchd's counters read from another account")
	}
}
