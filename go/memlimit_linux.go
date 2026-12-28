//go:build linux

package main

import (
	"os"
	"runtime/debug"
)

// memLimitSmall has the collector keep this process's memory low on a
// machine with little of it: a third of the machine's under 2 GB, and not
// under 256 MB (2026-12-29: on a machine with 1 GB the helper held half of
// it, and the machine ran out). A GOMEMLIMIT in the environment stands.
func memLimitSmall() {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	if n := memLimitFor(linuxMemTotal()); n > 0 {
		debug.SetMemoryLimit(n)
	}
}

// memLimitFor is the limit for a machine's memory in bytes; 0 for none.
func memLimitFor(total float64) int64 {
	if total <= 0 || total >= 2<<30 {
		return 0
	}
	n := int64(total / 3)
	if n < 256<<20 {
		n = 256 << 20
	}
	return n
}
