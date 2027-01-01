package main

// An Android phone's graphics processor, after the servers' and the Macs'.
//
// How busy it is, its model and its temperature are in the GPU driver's own
// files. Whether the shell user may read them is up to the phone: on a Galaxy
// S25 (Android 15) yes, on a Pixel 3 XL (Android 12) only root. The places, in
// the order they are asked:
//
//	/sys/class/kgsl/kgsl-3d0   Qualcomm's driver, any maker's phone
//	/sys/kernel/gpu            on some kernels, Samsung's and others'
//
// Any other phone is asked through Android itself, whatever its chip: the GPU
// service, `dumpsys gpu`, keeps
//
//	--gpumem    what all programs together hold of the phone's own memory,
//	            from Android 12 on; it has no total (gpu.go)
//	--gpuwork   how long the GPU worked for each program since it began to
//	            count; the driver of a phone released with Android 14 or later
//	            has to report it. Two readings make a percentage.
//
// The driver's file goes first because it costs nothing to read every second,
// and the service costs a process each time. A phone that gives neither its use
// nor its memory has no GPU row at all: a model alone says nothing.
//
// The half that parses, with no build tag (gpu_phone_test.go); the files and
// the service are read in gpu_phone_linux.go.

import (
	"regexp"
	"strconv"
	"strings"
)

// phoneGPUPercent reads "12 %", "12%" or "12".
func phoneGPUPercent(raw string) *float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), "%")), 64)
	if err != nil {
		return nil
	}
	return gpuNum(v, 0, 100)
}

// phoneGPUTemp reads thousandths of a degree, or degrees from a driver that
// writes those.
func phoneGPUTemp(raw string) *float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil {
		return nil
	}
	if v >= 1000 {
		v /= 1000
	}
	return gpuNum(round2(v), 1, 150)
}

var adrenoRE = regexp.MustCompile(`^Adreno ?(\d{3,4}[A-Z]{0,2})(?:v\d+(?:\.\d+)*)?$`)

// phoneGPUName: Qualcomm's driver writes "Adreno830v2", the chip's revision
// with it, and its OpenGL "Adreno (TM) 830". Both are the Adreno 830.
func phoneGPUName(raw string) string {
	s := strings.Join(strings.Fields(strings.Replace(strings.Trim(raw, "\x00"), "(TM)", " ", 1)), " ")
	if m := adrenoRE.FindStringSubmatch(s); m != nil {
		s = "Adreno " + m[1]
	}
	return gpuName(s)
}

var (
	gpuMemRE  = regexp.MustCompile(`(?m)^Global total: (\d+)\s*$`)
	gpuGLESRE = regexp.MustCompile(`(?m)^\s*GLES: [^,\n]*, ([^,\n]+),`)
)

// parseGPUMem reads `dumpsys gpu --gpumem`.
func parseGPUMem(out string) *float64 {
	m := gpuMemRE.FindStringSubmatch(out)
	if m == nil {
		return nil
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return nil
	}
	return gpuNum(v, 0, 1e15)
}

// A row may begin with "[errors:N]".
var gpuWorkRE = regexp.MustCompile(`(?m)^(?:\[errors:\d+\])?\s*(\d+) (\d+) (\d+) (\d+)\s*$`)

// parseGPUWork reads `dumpsys gpu --gpuwork`: the nanoseconds of work, by GPU
// and program. nil when the service keeps no such account.
func parseGPUWork(out string) map[string]float64 {
	if !strings.Contains(out, "total_active_duration_ns") {
		return nil
	}
	work := map[string]float64{}
	for _, m := range gpuWorkRE.FindAllStringSubmatch(out, -1) {
		if v, err := strconv.ParseFloat(m[3], 64); err == nil {
			work[m[1]+" "+m[2]] = v
		}
	}
	return work
}

// gpuWorkPercent is the work between two readings as a share of the time
// between them. ok is false when the service began its account again in
// between (a total is smaller, or gone): that pair says nothing. Programs can
// be at work side by side, so the sum is held to 100.
func gpuWorkPercent(before, after map[string]float64, ns float64) (float64, bool) {
	if before == nil || after == nil || ns <= 0 {
		return 0, false
	}
	sum := 0.0
	for k, v := range before {
		if now, there := after[k]; !there || now < v {
			return 0, false
		}
	}
	for k, v := range after {
		sum += v - before[k]
	}
	p := sum / ns * 100
	if p > 100 {
		p = 100
	}
	return round2(p), true
}

// parseGLESName reads the model out of `dumpsys SurfaceFlinger`, for a driver
// with no file that says it: "GLES: ARM, Mali-G715, OpenGL ES 3.2 …".
func parseGLESName(out string) string {
	m := gpuGLESRE.FindStringSubmatch(out)
	if m == nil {
		return ""
	}
	return phoneGPUName(m[1])
}
