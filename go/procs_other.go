//go:build !linux && !darwin

package main

import (
	"context"
	"time"
)

func procsTicks() map[int]uint64 { return nil }

func procsIO() map[int]uint64 { return nil }

func procsCPU(context.Context, map[int]uint64, time.Duration) map[int]float64 { return nil }

func procsRest(context.Context, map[int]bool) []portProc { return nil }
