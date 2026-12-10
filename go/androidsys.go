package main

// What Android keeps in its own services and Linux has no file for: the
// thermal service's sensors, limits and throttling status, and the battery.
//
// A phone's /sys/class/thermal is no use to a helper there. Started over USB
// it runs as the shell user, which SELinux lets list the zones and read none
// of them; started as root it reads all of them, eighty or more on a current
// phone, named by the vendor's board file, most of them virtual. What the
// platform itself goes by is the thermal HAL's short list: each sensor with
// a type (the processor, the skin, the battery), the temperatures at which
// the system throttles and shuts down, and one status for the whole device.
// `dumpsys thermalservice` prints it to the shell user and to root alike, and
// `dumpsys battery` the battery. This file reads those two printouts; the
// commands are run in androidsys_linux.go.
//
// No file here is tagged: the parsers are plain text in, rows out, so their
// tests run on every platform.

import (
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Battery is the battery as Android's battery service reports it.
type Battery struct {
	Percent float64  `json:"percent"`
	State   string   `json:"state,omitempty"`  // charging | discharging | full | idle
	Power   string   `json:"power,omitempty"`  // ac | usb | wireless | dock
	Health  string   `json:"health,omitempty"` // good | overheat | dead | overvoltage | failure | cold
	TempC   *float64 `json:"temp_c,omitempty"`
}

// android.os.Temperature's types, as a label the page may show and whether
// the value is a temperature at all (the three BCL types are a voltage, a
// current and a percentage).
var androidTempTypes = map[int]string{
	0: "CPU", 1: "GPU", 2: "Battery", 3: "Skin", 4: "USB port",
	5: "Power amplifier", 9: "NPU", 10: "TPU", 11: "Display", 12: "Modem",
	13: "SoC", 14: "Wi-Fi", 15: "Camera", 16: "Flashlight", 17: "Speaker",
	18: "Ambient", 19: "Pogo",
}

var (
	androidTempRE   = regexp.MustCompile(`Temperature\{mValue=([^,]+), mType=(-?\d+), mName=(.*), mStatus=(-?\d+)\}`)
	androidThreshRE = regexp.MustCompile(`TemperatureThreshold\{mType=(-?\d+), mName=(.*), mHotThrottlingThresholds=\[([^\]]*)\]`)
	// Before Android 14 the service printed the HAL's own structure, its type
	// as a word: {.type = CPU, .name = cpu0, .hotThrottlingThresholds = [...].
	androidThreshOldRE = regexp.MustCompile(`\{\.type = [A-Z_0-9]+, \.name = (.*?), \.hotThrottlingThresholds = \[([^\]]*)\]`)
	androidStatusRE    = regexp.MustCompile(`(?m)^Thermal Status: (\d+)\s*$`)
)

// Android's throttling thresholds are indexed by severity: 3 is SEVERE,
// where the platform starts cutting what the user notices, and 6 SHUTDOWN.
const (
	androidSevere   = 3
	androidShutdown = 6
)

// The lines of one section of a dumpsys printout: those indented under the
// line that is exactly head.
func dumpSection(out, head string) []string {
	var rows []string
	in := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == head {
			in = true
			continue
		}
		if !in {
			continue
		}
		if line == "" || (line[0] != '\t' && line[0] != ' ') {
			break
		}
		rows = append(rows, strings.TrimSpace(line))
	}
	return rows
}

// parseThermalService reads `dumpsys thermalservice`: the sensors the HAL
// answered with just now (or, from a HAL that did not, the ones the service
// last heard), each with the limits the HAL declares, and the device's
// throttling status, 0 (none) to 6 (shutdown), or -1 for a status that is
// none of those. ok is false when the printout is not the thermal service's.
func parseThermalService(out string) (temps []Temp, status int, ok bool) {
	m := androidStatusRE.FindStringSubmatch(out)
	if m == nil {
		return nil, 0, false
	}
	status, _ = strconv.Atoi(m[1])
	if status < 0 || status > 6 {
		status = -1
	}
	type limit struct{ max, crit *float64 }
	limits := map[string]limit{}
	for _, row := range dumpSection(out, "Temperature static thresholds from HAL:") {
		var key, list string
		if t := androidThreshRE.FindStringSubmatch(row); t != nil {
			key, list = t[1]+"\x00"+t[2], t[3]
		} else if t := androidThreshOldRE.FindStringSubmatch(row); t != nil {
			key, list = "\x00"+t[1], t[2] // by name alone: the type is a word here
		} else {
			continue
		}
		var l limit
		for i, f := range strings.Split(list, ",") {
			v, err := strconv.ParseFloat(strings.TrimSpace(f), 64)
			if err != nil || math.IsNaN(v) || v <= 0 || v > 300 {
				continue
			}
			switch i {
			case androidSevere:
				l.max = fp(round2(v))
			case androidShutdown:
				l.crit = fp(round2(v))
			}
		}
		limits[key] = l
	}
	rows := dumpSection(out, "Current temperatures from HAL:")
	if len(rows) == 0 {
		rows = dumpSection(out, "Cached temperatures:")
	}
	nth := map[string]int{}
	for _, row := range rows {
		t := androidTempRE.FindStringSubmatch(row)
		if t == nil {
			continue
		}
		kind, _ := strconv.Atoi(t[2])
		label, known := androidTempTypes[kind]
		if !known {
			continue
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(t[1]), 64)
		if err != nil || math.IsNaN(v) || v < -60 || v > 300 {
			continue
		}
		chip := tempChipName(t[3])
		if chip == "" {
			chip = "thermal"
		}
		nth[chip]++
		l, found := limits[t[2]+"\x00"+t[3]]
		if !found {
			l = limits["\x00"+t[3]]
		}
		temps = append(temps, Temp{
			ID:    chip + "/" + strconv.Itoa(nth[chip]) + "/hal",
			Chip:  chip,
			Label: label,
			TempC: round2(v),
			MaxC:  l.max,
			CritC: l.crit,
		})
		if len(temps) >= maxTempChips {
			break
		}
	}
	return temps, status, true
}

var androidBatteryRE = regexp.MustCompile(`(?m)^[ \t]*([A-Za-z][A-Za-z ]*?):[ \t]*(\S.*?)[ \t\r]*$`)

// parseBattery reads `dumpsys battery`. Nothing when the device has no
// battery (a TV box, an emulator told so) or the printout is not the
// battery service's.
func parseBattery(out string) *Battery {
	if !strings.Contains(out, "Battery Service state") {
		return nil
	}
	kv := map[string]string{}
	for _, m := range androidBatteryRE.FindAllStringSubmatch(out, -1) {
		if _, seen := kv[m[1]]; !seen {
			kv[m[1]] = m[2]
		}
	}
	if kv["present"] != "true" {
		return nil
	}
	// Whole numbers, as the service prints them: ParseFloat would take "NaN".
	level, err1 := strconv.Atoi(kv["level"])
	scale, err2 := strconv.Atoi(kv["scale"])
	if err1 != nil || err2 != nil || scale <= 0 || level < 0 || level > scale {
		return nil
	}
	b := &Battery{Percent: round2(float64(level) / float64(scale) * 100)}
	switch kv["status"] { // BatteryManager.BATTERY_STATUS_*
	case "2":
		b.State = "charging"
	case "3":
		b.State = "discharging"
	case "4":
		b.State = "idle"
	case "5":
		b.State = "full"
	}
	switch kv["health"] { // BatteryManager.BATTERY_HEALTH_*
	case "2":
		b.Health = "good"
	case "3":
		b.Health = "overheat"
	case "4":
		b.Health = "dead"
	case "5":
		b.Health = "overvoltage"
	case "6":
		b.Health = "failure"
	case "7":
		b.Health = "cold"
	}
	for _, p := range [][2]string{{"AC powered", "ac"}, {"USB powered", "usb"}, {"Wireless powered", "wireless"}, {"Dock powered", "dock"}} {
		if kv[p[0]] == "true" {
			b.Power = p[1]
			break
		}
	}
	// Tenths of a degree.
	if t, err := strconv.Atoi(kv["temperature"]); err == nil && t > -600 && t < 3000 {
		b.TempC = fp(round2(float64(t) / 10))
	}
	return b
}
