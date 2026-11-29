package main

import (
	"strconv"
	"strings"
)

// procsParsePcpu: ps -axo pid=,pcpu=, each program's share of a processor.
func procsParsePcpu(out string) map[int]float64 {
	res := map[int]float64{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		pid, e1 := strconv.Atoi(f[0])
		// A locale may write the decimal with a comma.
		v, e2 := strconv.ParseFloat(strings.Replace(f[1], ",", ".", 1), 64)
		if e1 != nil || e2 != nil || pid < 1 || v < 0 {
			continue
		}
		res[pid] = v
	}
	return res
}
