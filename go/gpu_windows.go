package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

const smiEvery = smiEveryWin

// The driver puts it in System32, and an older one in its own folder.
func smiFixed() []string {
	var list []string
	if r := os.Getenv("SystemRoot"); r != "" {
		list = append(list, filepath.Join(r, "System32", "nvidia-smi.exe"))
	}
	if r := os.Getenv("ProgramFiles"); r != "" {
		list = append(list, filepath.Join(r, "NVIDIA Corporation", "NVSMI", "nvidia-smi.exe"))
	}
	return list
}

func smiHide(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}

// PATH is not looked along: the driver is in one of the two, and a folder on
// PATH may be anybody's.
func smiOnPath() string { return "" }

func smiState() (state int, on []string) {
	if on, known := powerOnMains(); known && !on {
		return smiLeave, nil
	}
	return smiAsks, nil
}

func winGPU(s *System) { s.GPUs = gpuMergeSMI(winCounterGPUs(), nvidiaGPUs()) }
