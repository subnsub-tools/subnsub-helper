//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

// VER_NT_WORKSTATION: every other product type is a server.
const winWorkstation = 1

// readOS on Windows, from the same RtlGetVersion the kernel version comes
// from (system_windows.go says why not GetVersionEx).
func readOS() OSInfo {
	if !winReady(procRtlGetVersion) {
		return OSInfo{ID: "windows", Name: "Windows"}
	}
	var v osVersionInfoExW
	v.OSVersionInfoSize = uint32(unsafe.Sizeof(v))
	if st, _, _ := syscall.SyscallN(procRtlGetVersion.Addr(), uintptr(unsafe.Pointer(&v))); st != 0 {
		return OSInfo{ID: "windows", Name: "Windows"}
	}
	return windowsOS(v.MajorVersion, v.MinorVersion, v.BuildNumber, v.ProductType != winWorkstation)
}
