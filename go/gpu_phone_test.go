package main

import "testing"

// As a Galaxy S25 (SM-S9310, Android 15) printed them to the shell user on
// 2027-01-01.
const gpuMemS25 = `Memory snapshot for GPU 0:
Global total: 340660224
Proc 1978 total: 16240640
Proc 2083 total: 162160640
`

const glesS25 = ` ------------RE GLES------------
GLES: Qualcomm, Adreno (TM) 830, OpenGL ES 3.2 V@0800.35 (GIT@d3c617e069, I657d20f80b, 1743766993) (Date:04/04/25)
`

func TestPhoneGPUParsers(t *testing.T) {
	for raw, want := range map[string]float64{"0 %\n": 0, "37 %": 37, "100%": 100, "5\n": 5} {
		if got := phoneGPUPercent(raw); got == nil || *got != want {
			t.Errorf("percent %q: %v", raw, got)
		}
	}
	for _, raw := range []string{"", "%", "-1 %", "101 %", "NaN %", "busy"} {
		if got := phoneGPUPercent(raw); got != nil {
			t.Errorf("percent %q: %v", raw, *got)
		}
	}
	for raw, want := range map[string]float64{"39900\n": 39.9, "36900": 36.9, "41": 41} {
		if got := phoneGPUTemp(raw); got == nil || *got != want {
			t.Errorf("temp %q: %v", raw, got)
		}
	}
	for _, raw := range []string{"", "0", "-40000", "999000", "Inf"} {
		if got := phoneGPUTemp(raw); got != nil {
			t.Errorf("temp %q: %v", raw, *got)
		}
	}
	for raw, want := range map[string]string{
		"Adreno830v2": "Adreno 830", "Adreno830v2\n": "Adreno 830", "Adreno (TM) 830": "Adreno 830", "Adreno630v2": "Adreno 630",
		"Adreno (TM) 642L": "Adreno 642L", "Mali-G715": "Mali-G715", "Mali-G715-Immortalis MC11": "Mali-G715-Immortalis MC11",
		"Samsung Xclipse 940": "Samsung Xclipse 940", "PowerVR Rogue GE8320": "PowerVR Rogue GE8320",
		"": "", "Jane's phone": "", "RFCY41B1N8M": "", "Adreno RFCY41B1N8M": "", "Android Emulator OpenGL ES Translator": "",
	} {
		if got := phoneGPUName(raw); got != want {
			t.Errorf("name %q: %q", raw, got)
		}
	}
	if got := parseGPUMem(gpuMemS25); got == nil || *got != 340660224 {
		t.Errorf("memory: %v", got)
	}
	if got := parseGPUMem("Can't find service: gpu\n"); got != nil {
		t.Errorf("memory out of nothing: %v", *got)
	}
	if got := parseGLESName(glesS25); got != "Adreno 830" {
		t.Errorf("GLES: %q", got)
	}
	if got := parseGLESName("GLES: ARM, Mali-G715, OpenGL ES 3.2 v1.r44p1\n"); got != "Mali-G715" {
		t.Errorf("GLES: %q", got)
	}
}

const gpuWorkS25 = `GPU work information.
gpu_id uid total_active_duration_ns total_inactive_duration_ns
1 1000 1326542207 61153246778
1 10046 586841148 94876775013
[errors:2]1 10156 18772235 9796304064
`

func TestGPUWork(t *testing.T) {
	a := parseGPUWork(gpuWorkS25)
	if len(a) != 3 || a["1 1000"] != 1326542207 || a["1 10156"] != 18772235 {
		t.Fatalf("%v", a)
	}
	if got := parseGPUWork("GPU work information is not available.\n"); got != nil {
		t.Fatalf("out of nothing: %v", got)
	}
	if got := parseGPUWork(gpuMemS25); got != nil {
		t.Fatalf("out of the memory's printout: %v", got)
	}
	both := parseGPUWork(gpuMemS25 + gpuWorkS25)
	if len(both) != 3 || parseGPUMem(gpuMemS25+gpuWorkS25) == nil {
		t.Fatalf("both in one printout: %v", both)
	}
	for _, c := range []struct {
		name          string
		before, after map[string]float64
		ns, want      float64
		ok            bool
	}{
		{"idle", map[string]float64{"1 1": 5e9}, map[string]float64{"1 1": 5e9}, 5e9, 0, true},
		{"a program more", map[string]float64{"1 1": 5e9}, map[string]float64{"1 1": 6e9, "1 2": 5e8}, 5e9, 30, true},
		{"side by side", map[string]float64{"1 1": 0, "1 2": 0}, map[string]float64{"1 1": 4e9, "1 2": 4e9}, 5e9, 100, true},
		{"counted anew", map[string]float64{"1 1": 5e9}, map[string]float64{"1 1": 1e9}, 5e9, 0, false},
		{"gone", map[string]float64{"1 1": 5e9}, map[string]float64{}, 5e9, 0, false},
		{"the first", nil, map[string]float64{"1 1": 5e9}, 5e9, 0, false},
		{"none kept", map[string]float64{"1 1": 5e9}, nil, 5e9, 0, false},
	} {
		if got, ok := gpuWorkPercent(c.before, c.after, c.ns); ok != c.ok || got != c.want {
			t.Errorf("%s: %v %v", c.name, got, ok)
		}
	}
}
