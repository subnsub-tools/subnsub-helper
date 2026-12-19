package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetSystemPowerStatus = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemPowerStatus")

// powerOnMains: ACLineStatus of GetSystemPowerStatus, 1 online, 0 offline,
// 255 not known.
func powerOnMains() (on, known bool) {
	var st struct {
		ACLineStatus        byte
		BatteryFlag         byte
		BatteryLifePercent  byte
		SystemStatusFlag    byte
		BatteryLifeTime     uint32
		BatteryFullLifeTime uint32
	}
	if r, _, _ := procGetSystemPowerStatus.Call(uintptr(unsafe.Pointer(&st))); r == 0 {
		return false, false
	}
	switch st.ACLineStatus {
	case 1:
		return true, true
	case 0:
		return false, true
	}
	return false, false
}
