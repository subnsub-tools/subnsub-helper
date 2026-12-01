package main

import (
	"encoding/json"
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

// procsParseMacStates: ps -axo pid=,state=, each program's state letter.
func procsParseMacStates(out string) map[int]taskRead {
	res := map[int]taskRead{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		if pid, err := strconv.Atoi(f[0]); err == nil && pid > 0 && f[1] != "" {
			res[pid] = taskRead{state: f[1][0]}
		}
	}
	return res
}

// procsParseMacPS: ps -axo pid=,pcpu=,state=,time=, each program's share of
// a processor, its state and the processor time it has used.
func procsParseMacPS(out string) (map[int]float64, map[int]taskRead) {
	cpu, now := map[int]float64{}, map[int]taskRead{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 4 || f[2] == "" {
			continue
		}
		pid, e1 := strconv.Atoi(f[0])
		// A locale may write the decimal with a comma.
		v, e2 := strconv.ParseFloat(strings.Replace(f[1], ",", ".", 1), 64)
		sec, ok := procsParseMacTime(f[3])
		if e1 != nil || e2 != nil || pid < 1 || v < 0 {
			continue
		}
		cpu[pid] = v
		t := taskRead{state: f[2][0]}
		if ok {
			t.cpuSec = sec
		}
		now[pid] = t
	}
	return cpu, now
}

// procsParseMacTime: ps's time, [[dd-]hh:]mm:ss.cc, in seconds.
func procsParseMacTime(s string) (float64, bool) {
	s = strings.Replace(s, ",", ".", 1)
	days := 0.0
	if d, rest, ok := strings.Cut(s, "-"); ok {
		n, err := strconv.Atoi(d)
		if err != nil || n < 0 {
			return 0, false
		}
		days, s = float64(n), rest
	}
	parts := strings.Split(s, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, false
	}
	total := 0.0
	for _, p := range parts {
		v, err := strconv.ParseFloat(p, 64)
		if err != nil || v < 0 {
			return 0, false
		}
		total = total*60 + v
	}
	return days*86400 + total, true
}

// procsParseThreads: ps -axM -o pid=, a line a thread whose last field is the
// pid it belongs to; a header or any line that does not end in one is not
// counted.
func procsParseThreads(out string) map[int]int {
	res := map[int]int{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if pid, err := strconv.Atoi(f[len(f)-1]); err == nil && pid > 0 {
			res[pid]++
		}
	}
	return res
}

// procsParseHung: what the hung child printed, a JSON list of pids.
func procsParseHung(out string) map[int]bool {
	var pids []int
	if json.Unmarshal([]byte(strings.TrimSpace(out)), &pids) != nil {
		return nil
	}
	res := map[int]bool{}
	for _, pid := range pids {
		if pid > 1 {
			res[pid] = true
		}
	}
	return res
}
