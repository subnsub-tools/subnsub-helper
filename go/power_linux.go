package main

import (
	"os"
	"path/filepath"
	"strings"
)

// powerSupplyDir is where the kernel lists what powers the machine. A test
// points it elsewhere.
var powerSupplyDir = "/sys/class/power_supply"

// powerOnMains: a supply that is not a battery and is online is mains; a
// battery that discharges with none is not. A machine that lists no battery
// is not asked: it has nothing else to run on.
func powerOnMains() (on, known bool) {
	ents, err := os.ReadDir(powerSupplyDir)
	if err != nil {
		return false, false
	}
	read := func(name, file string) string {
		b, err := os.ReadFile(filepath.Join(powerSupplyDir, name, file))
		if err != nil || len(b) > 64 {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	battery, draining := false, false
	for _, e := range ents {
		switch typ := read(e.Name(), "type"); typ {
		case "Battery":
			// A mouse's or a headset's battery says nothing of the machine.
			if read(e.Name(), "scope") == "Device" {
				continue
			}
			battery = true
			if read(e.Name(), "status") == "Discharging" {
				draining = true
			}
		case "":
		default:
			if read(e.Name(), "online") == "1" {
				return true, true
			}
		}
	}
	if !battery {
		return false, false
	}
	return !draining, true
}
