package main

import (
	"encoding/json"
	"testing"
)

// The Android 14 emulator's own printout (google_apis x86_64, 2026-12-09).
const thermalEmulator = "IsStatusOverride: false\n" +
	"ThermalEventListeners:\n\tcallbacks: 3\n\tkilled: false\n\tbroadcasts count: -1\n" +
	"ThermalStatusListeners:\n\tcallbacks: 2\n\tkilled: false\n\tbroadcasts count: -1\n" +
	"Thermal Status: 0\n" +
	"Cached temperatures:\n\tTemperature{mValue=30.8, mType=3, mName=test temperature sensor, mStatus=0}\n" +
	"HAL Ready: true\nHAL connection:\n\tThermalHAL 2.0 connected: yes\n" +
	"Current temperatures from HAL:\n\tTemperature{mValue=30.8, mType=3, mName=test temperature sensor, mStatus=0}\n" +
	"Current cooling devices from HAL:\n\tCoolingDevice{mValue=100, mType=0, mName=test cooling device}\n" +
	"Temperature static thresholds from HAL:\n\tTemperatureThreshold{mType=3, mName=test temperature sensor, mHotThrottlingThresholds=[NaN, NaN, NaN, 48.0, NaN, NaN, 60.0], mColdThrottlingThresholds=[NaN, NaN, NaN, NaN, NaN, NaN, NaN]}\n"

// The shape a phone prints: several sensors of a type, the three BCL rows
// that are not temperatures, a type this build does not know, a sensor that
// answered NaN, throttling under way.
const thermalPhone = "IsStatusOverride: false\n" +
	"Thermal Status: 2\n" +
	"Cached temperatures:\n\tTemperature{mValue=99.0, mType=0, mName=stale, mStatus=0}\n" +
	"HAL Ready: true\n" +
	"Current temperatures from HAL:\n" +
	"\tTemperature{mValue=61.3, mType=0, mName=cpu0-silver-usr, mStatus=0}\n" +
	"\tTemperature{mValue=67.25, mType=0, mName=cpu7-gold-usr, mStatus=1}\n" +
	"\tTemperature{mValue=55.1, mType=1, mName=gpuss-0-usr, mStatus=0}\n" +
	"\tTemperature{mValue=38.4, mType=2, mName=battery, mStatus=0}\n" +
	"\tTemperature{mValue=41.9, mType=3, mName=skin-therm, mStatus=2}\n" +
	"\tTemperature{mValue=4012.0, mType=6, mName=vbat, mStatus=0}\n" +
	"\tTemperature{mValue=1500.0, mType=7, mName=ibat, mStatus=0}\n" +
	"\tTemperature{mValue=81.0, mType=8, mName=soc, mStatus=0}\n" +
	"\tTemperature{mValue=NaN, mType=4, mName=usb-therm, mStatus=0}\n" +
	"\tTemperature{mValue=30.0, mType=77, mName=future, mStatus=0}\n" +
	"\tTemperature{mValue=36.5, mType=3, mName=Jane's phone, mStatus=0}\n" +
	"Current cooling devices from HAL:\n\tCoolingDevice{mValue=0, mType=2, mName=thermal-cpufreq-0}\n" +
	"Temperature static thresholds from HAL:\n" +
	"\tTemperatureThreshold{mType=0, mName=cpu7-gold-usr, mHotThrottlingThresholds=[NaN, NaN, NaN, 95.0, NaN, NaN, 125.0], mColdThrottlingThresholds=[NaN, NaN, NaN, NaN, NaN, NaN, NaN]}\n" +
	"\tTemperatureThreshold{mType=3, mName=skin-therm, mHotThrottlingThresholds=[NaN, 39.0, 41.0, 43.0, 45.0, 47.0, 55.0], mColdThrottlingThresholds=[NaN, NaN, NaN, NaN, NaN, NaN, NaN]}\n"

func TestThermalServiceOnTheEmulator(t *testing.T) {
	temps, status, ok := parseThermalService(thermalEmulator)
	if !ok || status != 0 {
		t.Fatalf("ok %v status %d", ok, status)
	}
	if len(temps) != 1 {
		t.Fatalf("want the one sensor, got %+v", temps)
	}
	got := temps[0]
	if got.ID != "test_temperature_sensor/1/hal" || got.Chip != "test_temperature_sensor" || got.Label != "Skin" || got.TempC != 30.8 {
		t.Fatalf("row %+v", got)
	}
	if got.MaxC == nil || *got.MaxC != 48 || got.CritC == nil || *got.CritC != 60 {
		t.Fatalf("limits %v %v", got.MaxC, got.CritC)
	}
}

func TestThermalServiceOnAPhone(t *testing.T) {
	temps, status, ok := parseThermalService(thermalPhone)
	if !ok || status != 2 {
		t.Fatalf("ok %v status %d", ok, status)
	}
	want := []struct {
		id, label string
		c         float64
	}{
		{"cpu0-silver-usr/1/hal", "CPU", 61.3},
		{"cpu7-gold-usr/1/hal", "CPU", 67.25},
		{"gpuss-0-usr/1/hal", "GPU", 55.1},
		{"battery/1/hal", "Battery", 38.4},
		{"skin-therm/1/hal", "Skin", 41.9},
		{"Jane_s_phone/1/hal", "Skin", 36.5},
	}
	if len(temps) != len(want) {
		t.Fatalf("want %d rows (no BCL, no NaN, no unknown type, nothing cached), got %+v", len(want), temps)
	}
	for i, w := range want {
		if temps[i].ID != w.id || temps[i].Label != w.label || temps[i].TempC != w.c {
			t.Fatalf("row %d: %+v, want %+v", i, temps[i], w)
		}
		if knownTempLabel(temps[i].Label) != temps[i].Label {
			t.Fatalf("label %q is not one the relay is sent", temps[i].Label)
		}
	}
	if temps[1].MaxC == nil || *temps[1].MaxC != 95 || *temps[1].CritC != 125 {
		t.Fatalf("the gold core's limits: %v %v", temps[1].MaxC, temps[1].CritC)
	}
	if temps[0].MaxC != nil || temps[0].CritC != nil {
		t.Fatal("a sensor with no thresholds has no limits")
	}
	if temps[4].MaxC == nil || *temps[4].MaxC != 43 || *temps[4].CritC != 55 {
		t.Fatalf("the skin's limits: %v %v", temps[4].MaxC, temps[4].CritC)
	}
	// The main temperature is the processor's hottest, not the hottest row
	// and not the battery.
	c, cpu := mainTemp(temps, false)
	if c != 67.25 || !cpu {
		t.Fatalf("main %v cpu %v", c, cpu)
	}
}

func TestThermalServiceCachedWhenTheHALIsSilent(t *testing.T) {
	out := "Thermal Status: 0\nCached temperatures:\n\tTemperature{mValue=33.0, mType=13, mName=soc_max, mStatus=0}\nHAL Ready: false\n"
	temps, _, ok := parseThermalService(out)
	if !ok || len(temps) != 1 || temps[0].Label != "SoC" || temps[0].TempC != 33 {
		t.Fatalf("%v %+v", ok, temps)
	}
	if c, cpu := mainTemp(temps, false); c != 33 || !cpu {
		t.Fatalf("a system-on-chip sensor stands for the processor: %v %v", c, cpu)
	}
}

func TestThermalServiceRefusals(t *testing.T) {
	for _, out := range []string{"", "Permission Denial: can't dump ThermalService from pid=1, uid=10123\n", "Can't find service: thermalservice\n"} {
		if temps, _, ok := parseThermalService(out); ok || len(temps) != 0 {
			t.Fatalf("%q read as the thermal service", out)
		}
	}
	// A status outside the platform's seven is not passed on.
	if _, st, ok := parseThermalService("Thermal Status: 9\n"); !ok || st != -1 {
		t.Fatalf("status %d ok %v", st, ok)
	}
}

// Before Android 14 the limits are printed as the HAL's own structure. The
// shape is the one the platform's generated code prints; no capture from
// such a phone was at hand.
func TestThermalServiceLimitsBeforeAndroid14(t *testing.T) {
	out := "IsStatusOverride: false\nThermalEventListeners:\n\tcallbacks: 1\nThermal Status: 0\nCached temperatures:\n" +
		"\tTemperature{mValue=41.5, mType=0, mName=cpu0, mStatus=0}\nHAL Ready: true\nHAL connection:\n\tThermalHAL 2.0 connected: yes\n" +
		"Current temperatures from HAL:\n\tTemperature{mValue=41.5, mType=0, mName=cpu0, mStatus=0}\n\tTemperature{mValue=33.0, mType=3, mName=skin, mStatus=0}\n" +
		"Current cooling devices from HAL:\nTemperature static thresholds from HAL:\n" +
		"\t{.type = CPU, .name = cpu0, .hotThrottlingThresholds = [NaN, NaN, NaN, 95.0, NaN, NaN, 125.0], .coldThrottlingThresholds = [NaN, NaN, NaN, NaN, NaN, NaN, NaN], .vrThrottlingThreshold = NaN}\n"
	temps, status, ok := parseThermalService(out)
	if !ok || status != 0 || len(temps) != 2 {
		t.Fatalf("ok %v status %d temps %+v", ok, status, temps)
	}
	if c := temps[0]; c.Chip != "cpu0" || c.MaxC == nil || *c.MaxC != 95 || c.CritC == nil || *c.CritC != 125 {
		t.Fatalf("cpu0 %+v", c)
	}
	if s := temps[1]; s.MaxC != nil || s.CritC != nil {
		t.Fatalf("a sensor with no limits printed has %+v", s)
	}
}

// A sensor's type decides, not its name: one the service calls the skin is
// not the processor for being named like a board's processor zone.
func TestMainTempGoesByTheThermalServicesType(t *testing.T) {
	v, ok := mainTemp([]Temp{
		{ID: "soc-thermal/1/hal", Chip: "soc-thermal", Label: "Skin", TempC: 31},
		{ID: "cpu7/1/hal", Chip: "cpu7", Label: "CPU", TempC: 58},
	}, false)
	if !ok || v != 58 {
		t.Fatalf("main %v, %v", v, ok)
	}
}

const batteryEmulator = "Current Battery Service state:\n  AC powered: true\n  USB powered: false\n  Wireless powered: false\n  Dock powered: false\n  Max charging current: 5000000\n  Max charging voltage: 5000000\n  Charge counter: 10000\n  status: 2\n  health: 2\n  present: true\n  level: 100\n  scale: 100\n  voltage: 5000\n  temperature: 250\n  technology: Li-ion\n"

func TestBattery(t *testing.T) {
	b := parseBattery(batteryEmulator)
	if b == nil || b.Percent != 100 || b.State != "charging" || b.Power != "ac" || b.Health != "good" || b.TempC == nil || *b.TempC != 25 {
		t.Fatalf("%+v", b)
	}
	raw, _ := json.Marshal(b)
	if string(raw) != `{"percent":100,"state":"charging","power":"ac","health":"good","temp_c":25}` {
		t.Fatalf("on the wire: %s", raw)
	}
	on := "Current Battery Service state:\n  AC powered: false\n  USB powered: false\n  status: 3\n  health: 3\n  present: true\n  level: 41\n  scale: 200\n  temperature: 437\n"
	b = parseBattery(on)
	if b == nil || b.Percent != 20.5 || b.State != "discharging" || b.Power != "" || b.Health != "overheat" || *b.TempC != 43.7 {
		t.Fatalf("%+v", b)
	}
	for _, out := range []string{
		"",
		"Permission Denial: can't dump Battery service\n",
		"Current Battery Service state:\n  present: false\n  level: 0\n  scale: 100\n",
		"Current Battery Service state:\n  present: true\n  level: 150\n  scale: 100\n",
		"Current Battery Service state:\n  present: true\n  level: x\n  scale: 100\n",
		"Current Battery Service state:\n  present: true\n  level: NaN\n  scale: 100\n",
		"Current Battery Service state:\n  present: true\n  level: 50\n  scale: NaN\n",
	} {
		if b := parseBattery(out); b != nil {
			t.Fatalf("%q read as a battery: %+v", out, b)
		}
	}
}
