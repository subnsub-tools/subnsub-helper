//go:build linux

package main

import (
	"os"
	"strconv"
)

// childPIDs: the programs whose parent is ppid (field 4 of /proc/<pid>/stat).
func childPIDs(ppid int) []int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid < 1 {
			continue
		}
		raw, ok := readSmall("/proc/" + e.Name() + "/stat")
		if !ok {
			continue
		}
		if st, ok := portsParseStat(raw); ok && st.ppid == ppid {
			out = append(out, pid)
		}
	}
	return out
}
