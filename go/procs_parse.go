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

// procsParseIO: /proc/<pid>/io, what reached storage (read_bytes plus
// write_bytes; rchar and wchar count the page cache as well).
func procsParseIO(raw string) (uint64, bool) {
	var r, w uint64
	var hr, hw bool
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		if err != nil {
			continue
		}
		switch k {
		case "read_bytes":
			r, hr = n, true
		case "write_bytes":
			w, hw = n, true
		}
	}
	return r + w, hr && hw
}
