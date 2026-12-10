//go:build windows

package main

import (
	"context"
	"os/exec"
	"syscall"
)

// privCommand runs a network's command line with no console window.
func privCommand(ctx context.Context, bin string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	return cmd
}
