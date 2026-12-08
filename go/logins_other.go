//go:build !linux && !darwin && !windows

package main

import (
	"context"
	"os"
	"time"
)

const loginsTTLOS = time.Minute

// Logins are read on Linux, the Mac and Windows.
func loginsSupported() bool { return false }

func loginsListenOS([]int) []string { return []string{} }

func loginsReadLogsOS(context.Context, time.Time, time.Time) loginsLogs {
	return loginsLogs{openSt: "unsupported", tsSt: "unsupported"}
}

func loginsOpen(path string) (*os.File, error) { return os.Open(path) }

func loginsKeysMoreOS() []loginsKeys { return nil }
