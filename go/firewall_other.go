//go:build !linux && !darwin && !windows

package main

import "context"

const fwSupported = false

func fwRead(ctx context.Context) *fwReading {
	return &fwReading{docker: map[string]bool{}}
}
