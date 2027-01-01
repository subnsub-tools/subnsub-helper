package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const smiEvery = smiEveryIdle

// A test points these elsewhere.
var (
	pciDevices  = "/sys/bus/pci/devices"
	smiInstalls = []string{"/usr/bin/nvidia-smi", "/opt/bin/nvidia-smi", "/usr/lib/wsl/lib/nvidia-smi", "/run/current-system/sw/bin/nvidia-smi"}
)

func smiFixed() []string { return smiInstalls }

func smiOnPath() string {
	p, err := exec.LookPath("nvidia-smi")
	if err != nil || !filepath.IsAbs(p) {
		return ""
	}
	return p
}

func smiHide(*exec.Cmd) {}

// smiState: whether the NVIDIA cards may sleep, and whether they do. A card whose
// power/control is "on" never does, which is every server's. No card on the bus
// that this can see (WSL, some containers): nothing to spare, so it is streamed.
// The addresses are of the cards that are on, given when another one is off.
func smiState() (state int, on []string) {
	ents, _ := os.ReadDir(pciDevices)
	read := func(dev, file string) string {
		b, err := os.ReadFile(filepath.Join(pciDevices, dev, file))
		if err != nil || len(b) > 64 {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	sleepers, off := 0, 0
	for _, e := range ents {
		if read(e.Name(), "vendor") != "0x10de" || !strings.HasPrefix(read(e.Name(), "class"), "0x03") {
			continue
		}
		if read(e.Name(), "power/control") == "auto" {
			sleepers++
			if read(e.Name(), "power/runtime_status") == "suspended" {
				off++
				continue
			}
		}
		on = append(on, e.Name())
	}
	switch {
	case sleepers == 0:
		return smiAwake, nil
	case len(on) == 0:
		return smiAsleep, nil
	case off == 0:
		return smiAsks, nil
	}
	return smiAsks, on
}

// linuxGPU fills the GPUs in.
func linuxGPU(s *System) {
	if onAndroid() {
		s.GPUs = phoneGPU(s.Temps)
		return
	}
	s.GPUs = nvidiaGPUs()
}
