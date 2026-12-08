//go:build !linux && !darwin && !windows

package main

import (
	"context"
	"time"
)

func procsTicks(context.Context) map[int]taskRead { return nil }

func procsIO() map[int]uint64 { return nil }

func procsCPU(context.Context, map[int]taskRead, time.Duration) (map[int]float64, map[int]taskRead) {
	return nil, nil
}

func procsHung(context.Context, []portProc) (map[int]bool, bool) { return nil, false }

func procsRest(context.Context, map[int]bool) []portProc { return nil }
