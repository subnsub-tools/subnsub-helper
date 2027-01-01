package main

// The machine's graphics processors: how busy each is, its memory, and how hot
// and how hard it runs where the driver says (user 2027-01-01: a Colab machine
// with an L4 at 92% showed its CPU and nothing else).
//
// Three sources:
//
//	NVIDIA, on Linux and Windows   nvidia-smi, which comes with the driver
//	                               (gpu_smi.go).
//	macOS                          the IORegistry, through Apple's own ioreg
//	                               (macGPUs below). One reading for both kinds
//	                               of Mac: every accelerator driver publishes
//	                               "PerformanceStatistics", and "Device
//	                               Utilization %" has the same name on Apple
//	                               Silicon and on an Intel Mac. The memory's
//	                               name differs, and so does what it means: an
//	                               Apple or Intel GPU works in the machine's
//	                               own memory, an AMD card in its own.
//	Android                        the driver's files and the GPU service
//	                               (gpu_phone.go).
//
// A machine with none is a configuration and not a gap, like one with no
// temperature sensor: nothing in `missing`.
//
// What is sent of a GPU is its model and numbers. Its serial, UUID and bus
// address are never asked for.
//
// This file is the half that parses, with no build tag, so that it is tested
// everywhere (gpu_test.go).

import (
	"math"
	"regexp"
	"strconv"
	"strings"
)

// GPU is one graphics processor. A number the driver does not give is absent.
type GPU struct {
	Name    string   `json:"name,omitempty"`
	Cores   int      `json:"cores,omitempty"` // Apple Silicon says how many
	Percent *float64 `json:"percent,omitempty"`
	// Bytes. MemTotal is the card's own memory, and absent for a GPU that
	// shares the machine's: there MemUsed is what it holds of that.
	MemUsed     *float64 `json:"mem_used,omitempty"`
	MemTotal    *float64 `json:"mem_total,omitempty"`
	TempC       *float64 `json:"temp_c,omitempty"`
	PowerW      *float64 `json:"power_w,omitempty"`
	PowerLimitW *float64 `json:"power_limit_w,omitempty"`
}

const maxGPUs = 16

// gpuBusiest is the machine's one GPU figure: the busiest one's. An average
// would say 50% of a Mac whose card is flat out beside an idle built-in one.
func gpuBusiest(list []GPU) *float64 {
	var top *float64
	for i := range list {
		if p := list[i].Percent; p != nil && (top == nil || *p > *top) {
			top = p
		}
	}
	if top == nil {
		return nil
	}
	return fp(*top)
}

// gpuNum keeps a number that can be true of a GPU.
func gpuNum(v, lo, hi float64) *float64 {
	if math.IsNaN(v) || v < lo || v > hi {
		return nil
	}
	return fp(v)
}

// ---- nvidia-smi ----

// The name last: it is the only field that is not a number.
const smiFields = "index,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,power.limit,name"

// parseSMILine reads one row of `--format=csv,noheader,nounits`. A field the
// card does not support is "[N/A]" or "[Not Supported]": that one is absent.
func parseSMILine(line string) (int, GPU, bool) {
	f := strings.SplitN(line, ",", 8)
	if len(f) != 8 {
		return 0, GPU{}, false
	}
	idx, err := strconv.Atoi(strings.TrimSpace(f[0]))
	if err != nil || idx < 0 || idx > 255 {
		return 0, GPU{}, false
	}
	num := func(i int, lo, hi, scale float64) *float64 {
		v, err := strconv.ParseFloat(strings.TrimSpace(f[i]), 64)
		if err != nil {
			return nil
		}
		return gpuNum(v*scale, lo, hi)
	}
	g := GPU{
		Name:        gpuName(f[7]),
		Percent:     num(1, 0, 100, 1),
		MemUsed:     num(2, 0, 1e15, 1<<20),
		MemTotal:    num(3, 1, 1e15, 1<<20),
		TempC:       num(4, 1, 150, 1),
		PowerW:      num(5, 0, 5000, 1),
		PowerLimitW: num(6, 1, 5000, 1),
	}
	return idx, g, g.Percent != nil || g.MemUsed != nil
}

// A model as a GPU's driver writes it: "NVIDIA L4", "Intel UHD Graphics 630",
// "Quadro RTX 6000/8000". Anything else is not repeated, and neither is a name
// with a long run of letters and digits in it: no model has one, and a serial
// number or a UUID does. The relay holds names to the same rule (clean.js).
var (
	gpuNameRE = regexp.MustCompile(`^(?:NVIDIA|Tesla|Quadro|GeForce|GRID|TITAN|Apple M\d|Intel|AMD|ATI|Radeon|Adreno|Mali|Immortalis|(?:Samsung )?Xclipse|PowerVR)[A-Za-z0-9 ()+./_@-]{0,56}$`)
	gpuRunRE  = regexp.MustCompile(`[A-Za-z0-9]{10,}`)
)

func gpuName(s string) string {
	s = strings.Join(strings.Fields(strings.Trim(s, "\x00")), " ")
	if !gpuNameRE.MatchString(s) {
		return ""
	}
	for _, run := range gpuRunRE.FindAllString(s, -1) {
		if strings.ContainsAny(run, "0123456789") {
			return ""
		}
	}
	return s
}

// ---- macOS ----

var (
	ioregEntry  = regexp.MustCompile(`^\+-o .*<class ([A-Za-z0-9_]+),`)
	ioregStat   = regexp.MustCompile(`"([^"]+)"=(-?\d+(?:\.\d+)?)`)
	ioregVendor = regexp.MustCompile(`^"vendor-id" = <([0-9a-f]{4})`)
	ioregClass  = regexp.MustCompile(`^"class-code" = <[0-9a-f]{4}03`)
	ioregModel  = regexp.MustCompile(`^"model" = <?"([^"]*)"`)
	ioregCores  = regexp.MustCompile(`^"gpu-core-count" = (\d+)$`)
	ioregVRAM   = regexp.MustCompile(`^"VRAM,totalMB" = (\d+)$`)
)

// macGPUs reads `ioreg -r -d 1 -w 0 -c IOAccelerator`. An entry with no
// utilization is not a row: a virtual Mac's display adapter is one.
//
// pci answers the models of the display adapters on the PCI bus by vendor id.
// It is asked only when an entry has no name of its own, which is an Intel
// Mac's (Apple Silicon's accelerator carries its model).
func macGPUs(out string, pci func() map[string]string) []GPU {
	var list []GPU
	var g GPU
	var class string
	var vram *float64
	open, off := false, false
	stats := map[string]float64{}
	first := func(keys ...string) *float64 {
		for _, k := range keys {
			if v, ok := stats[k]; ok {
				return &v
			}
		}
		return nil
	}
	flush := func() {
		if !open {
			return
		}
		if p := first("Device Utilization %", "GPU Activity(%)"); p != nil {
			g.Percent = gpuNum(*p, 0, 100)
		}
		if off { // an Intel MacBook's card, switched off while the built-in GPU draws
			g.Percent = fp(0)
		}
		if g.Percent == nil || len(list) >= maxGPUs {
			return
		}
		vendor := macGPUVendor(class)
		if vendor == "1002" || vendor == "10de" {
			if u := first("vramUsedBytes", "inUseVidMemoryBytes"); u != nil {
				g.MemUsed = gpuNum(*u, 0, 1e15)
			}
			g.MemTotal = vram
			if free := first("vramFreeBytes"); g.MemTotal == nil && free != nil && g.MemUsed != nil {
				g.MemTotal = gpuNum(*free+*g.MemUsed, 1, 1e15)
			}
		} else if u := first("In use system memory", "inUseSysMemoryBytes"); u != nil {
			g.MemUsed = gpuNum(*u, 0, 1e15)
		}
		if t := first("Temperature(C)"); t != nil {
			g.TempC = gpuNum(*t, 1, 150)
		}
		if w := first("Total Power(W)"); w != nil {
			g.PowerW = gpuNum(*w, 0, 5000)
		}
		if g.Name == "" && vendor != "" && pci != nil {
			g.Name = pci()[vendor]
		}
		list = append(list, g)
	}
	for _, line := range strings.Split(out, "\n") {
		if m := ioregEntry.FindStringSubmatch(line); m != nil {
			flush()
			g, class, vram, open, off = GPU{}, m[1], nil, true, false
			stats = map[string]float64{}
			continue
		}
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, `"PerformanceStatistics" = {`) {
			for _, m := range ioregStat.FindAllStringSubmatch(line, -1) {
				if v, err := strconv.ParseFloat(m[2], 64); err == nil {
					stats[m[1]] = v
				}
			}
		} else if strings.HasPrefix(line, `"AGCInfo" = {`) {
			off = strings.Contains(line, `"poweredOffByAGC"=Yes`)
		} else if m := ioregModel.FindStringSubmatch(line); m != nil {
			g.Name = gpuName(m[1])
		} else if m := ioregCores.FindStringSubmatch(line); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 && n <= 4096 {
				g.Cores = n
			}
		} else if m := ioregVRAM.FindStringSubmatch(line); m != nil {
			if n, err := strconv.ParseFloat(m[1], 64); err == nil {
				vram = gpuNum(n*(1<<20), 1, 1e15)
			}
		}
	}
	flush()
	return list
}

// The PCI vendor of an Intel Mac's accelerator, from its driver's class.
func macGPUVendor(class string) string {
	switch {
	case strings.HasPrefix(class, "Intel"):
		return "8086"
	case strings.HasPrefix(class, "AMD"), strings.HasPrefix(class, "ATI"):
		return "1002"
	case strings.HasPrefix(class, "NVDA"), strings.HasPrefix(class, "nv"), strings.HasPrefix(class, "Ge"):
		return "10de"
	}
	return ""
}

// macPCIModels reads `ioreg -r -d 1 -w 0 -c IOPCIDevice -k model`: the model of
// each display adapter (PCI base class 03), by vendor. Two different ones of one
// vendor are given no name: an accelerator does not say which of them it is.
func macPCIModels(out string) map[string]string {
	models := map[string]string{}
	vendor, model, display := "", "", false
	flush := func() {
		if display && vendor != "" && model != "" {
			if had, seen := models[vendor]; seen && had != model {
				model = ""
			}
			models[vendor] = model
		}
		vendor, model, display = "", "", false
	}
	for _, line := range strings.Split(out, "\n") {
		if ioregEntry.MatchString(line) {
			flush()
			continue
		}
		line = strings.TrimSpace(line)
		if m := ioregVendor.FindStringSubmatch(line); m != nil {
			vendor = m[1][2:] + m[1][:2] // little-endian
		} else if ioregClass.MatchString(line) {
			display = true
		} else if m := ioregModel.FindStringSubmatch(line); m != nil {
			model = gpuName(m[1])
		}
	}
	flush()
	return models
}

// macGPUTemp gives a Mac's one GPU the temperature its sensors say: the mean of
// the rows named GPU (mactemps.go), as the processor's is taken over its cores.
// Two GPUs are left without: no row says which of them it is in.
func macGPUTemp(list []GPU, temps []Temp) {
	if len(list) != 1 || list[0].TempC != nil {
		return
	}
	sum, n := 0.0, 0
	for _, t := range temps {
		if strings.HasPrefix(t.Label, "GPU") {
			sum += t.TempC
			n++
		}
	}
	if n > 0 {
		list[0].TempC = fp(round2(sum / float64(n)))
	}
}
