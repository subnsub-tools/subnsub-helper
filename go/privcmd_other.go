//go:build !windows

package main

import (
	"context"
	"os/exec"
)

// privCommand runs a network's command line.
func privCommand(ctx context.Context, bin string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, bin, args...)
}
