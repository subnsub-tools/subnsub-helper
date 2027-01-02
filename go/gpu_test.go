package main

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestParseSMILine(t *testing.T) {
	i, g, ok := parseSMILine("0, 88, 22387, 23034, 77, 70.09, 72.00, NVIDIA L4")
	if !ok || i != 0 || g.Name != "NVIDIA L4" || *g.Percent != 88 || *g.MemUsed != 22387*1048576 || *g.MemTotal != 23034*1048576 ||
		*g.TempC != 77 || *g.PowerW != 70.09 || *g.PowerLimitW != 72 {
		t.Fatalf("%d %v %s", i, ok, dump(g))
	}
	// A card in MIG mode, and a laptop's with no power reading.
	_, g, ok = parseSMILine("3, [N/A], 512, 81920, 41, [Not Supported], [Unknown Error], NVIDIA H100 PCIe")
	if !ok || g.Percent != nil || *g.MemUsed != 512*1048576 || g.PowerW != nil || g.PowerLimitW != nil {
		t.Fatalf("%v %s", ok, dump(g))
	}
	for _, bad := range []string{"", "No devices were found", "NVIDIA-SMI has failed because it couldn't communicate with the NVIDIA driver.",
		"x, 1, 2, 3, 4, 5, 6, NVIDIA", "0, [N/A], [N/A], 3, 4, 5, 6, NVIDIA", "0, 1, 2"} {
		if _, _, ok := parseSMILine(bad); ok {
			t.Errorf("taken: %q", bad)
		}
	}
	// Numbers no card has, and a name that is not one.
	_, g, ok = parseSMILine("1, 101, 5, 0, 900, -1, NaN, <b>x</b>")
	if !ok || g.Percent != nil || g.MemTotal != nil || g.TempC != nil || g.PowerW != nil || g.PowerLimitW != nil || g.Name != "" {
		t.Fatalf("%v %s", ok, dump(g))
	}
}

func TestGPUName(t *testing.T) {
	for _, ok := range []string{"NVIDIA L4", "Tesla V100-SXM2-16GB", "NVIDIA RTX PRO 6000 Blackwell Max-Q Workstation Edition", "NVIDIA GeForce RTX 4090 Laptop GPU",
		"Quadro RTX 6000/8000", "GRID T4-2Q", "Apple M2 Pro", "Intel(R) UHD Graphics 630", "Intel Iris Plus Graphics 655", "AMD Radeon RX 5500M"} {
		if gpuName(" "+ok+" ") != ok {
			t.Errorf("refused: %q", ok)
		}
	}
	for _, bad := range []string{"", "Jane's card", "C02XY1ZBJGH5", "NVIDIA L4 GPU-12345678-1234-1234-1234-123456789abc", "AMD C02XY1ZBJGH5", "NVIDIA 1652922016543", "NVIDIA GPU SN-1234-5678-9", "Qualcomm GPU alice@example.com", "Intel GPU build_7", "NVIDIA\nL4<b>", "Apple Paravirtual device"} {
		if got := gpuName(bad); got != "" {
			t.Errorf("let through: %q", got)
		}
	}
}

// As ioreg printed them on 2027-01-01, cut to the lines that are read and a few
// that must not be.
const ioregM2 = `+-o AGXAcceleratorG14X  <class AGXAcceleratorG14X, id 0x1000003a7, registered, matched, active, busy 0 (2652 ms), retain 94>
    {
      "AGCInfo" = {"fLastSubmissionPID"=588,"fSubmissionsSinceLastCheck"=0,"fBusyCount"=0}
      "PerformanceStatistics" = {"In use system memory (driver)"=7,"Alloc system memory"=1807220736,"Tiler Utilization %"=3,"Renderer Utilization %"=2,"Device Utilization %"=4,"In use system memory"=119209984}
      "model" = "Apple M2 Pro"
      "gpu-core-count" = 16
      "SurfaceList" = ()
    }
`
const ioregIntel = `+-o IntelAccelerator  <class IntelAccelerator, id 0x10000065c, registered, matched, active, busy 0 (17382 ms), retain 92>
    {
      "AGCInfo" = {"fBusyCount"=0,"poweredOffByAGC"=No,"fSubmissionsSinceLastCheck"=6470923,"fLastSubmissionPID"=149}
      "PerformanceStatisticsAccum" = {"inUseSysMemoryBytes"=1,"Device Utilization %"=99}
      "PerformanceStatistics" = {"Device Utilization % at cur p-state"=71,"Device Unit 0 Utilization %"=12,"inUseSysMemoryBytes"=94584832,"inUseVidMemoryBytes"=0,"Device Utilization %"=37}
      "VRAM,totalMB" = 1536
    }
`
const ioregAMD = `+-o AMDRadeonX6000_AMDNavi14GraphicsAccelerator  <class AMDRadeonX6000_AMDNavi14GraphicsAccelerator, id 0x100000, registered>
    {
      "AGCInfo" = {"poweredOffByAGC"=No}
      "PerformanceStatistics" = {"Device Utilization %"=81,"vramUsedBytes"=1073741824,"inUseSysMemoryBytes"=5,"Temperature(C)"=66,"Total Power(W)"=38}
      "VRAM,totalMB" = 4096
    }
`
const ioregPCI = `+-o XGBE@0  <class IOPCIDevice, id 0x1000003d8, registered, matched, active>
      "vendor-id" = <6a1d0000>
      "class-code" = <00000200>
      "model" = "Apple AQC107-AFW"
+-o IGPU@2  <class IOPCIDevice, id 0x1000003cc, registered, matched, active>
      "vendor-id" = <86800000>
      "class-code" = <00000300>
      "model" = <"Intel UHD Graphics 630">
+-o GFX0@0  <class IOPCIDevice, id 0x1000003cd, registered, matched, active>
      "model" = <"AMD Radeon RX 5500M">
      "vendor-id" = <02100000>
      "class-code" = <00000300>
`

func TestMacGPUs(t *testing.T) {
	never := func() map[string]string { t.Error("asked the bus for an Apple GPU"); return nil }
	g := macGPUs(ioregM2, never)
	if len(g) != 1 || g[0].Name != "Apple M2 Pro" || g[0].Cores != 16 || *g[0].Percent != 4 || *g[0].MemUsed != 119209984 || g[0].MemTotal != nil {
		t.Fatal(dump(g))
	}
	pci := func() map[string]string { return macPCIModels(ioregPCI) }
	g = macGPUs(ioregIntel, pci)
	if len(g) != 1 || g[0].Name != "Intel UHD Graphics 630" || *g[0].Percent != 37 || *g[0].MemUsed != 94584832 || g[0].MemTotal != nil {
		t.Fatal(dump(g))
	}
	// A MacBook Pro with both, and the same one with the card switched off.
	g = macGPUs(ioregIntel+ioregAMD, pci)
	if len(g) != 2 || g[1].Name != "AMD Radeon RX 5500M" || *g[1].Percent != 81 || *g[1].MemUsed != 1<<30 || *g[1].MemTotal != 4<<30 || *g[1].TempC != 66 || *g[1].PowerW != 38 {
		t.Fatal(dump(g))
	}
	if b := gpuBusiest(g); b == nil || *b != 81 {
		t.Fatal(b)
	}
	g = macGPUs(ioregIntel+strings.Replace(ioregAMD, `"poweredOffByAGC"=No`, `"poweredOffByAGC"=Yes`, 1), pci)
	if *g[1].Percent != 0 || *gpuBusiest(g) != 37 {
		t.Fatal(dump(g))
	}
	// A virtual Mac's adapter says nothing of its use; an unread bus costs the name alone.
	if g := macGPUs("+-o X  <class AppleParavirtGPU, id 0x1>\n  {\n \"PerformanceStatistics\" = {}\n }\n", pci); g != nil {
		t.Fatal(dump(g))
	}
	if g := macGPUs(ioregIntel, nil); len(g) != 1 || g[0].Name != "" {
		t.Fatal(dump(g))
	}
	// Two cards of one maker, and no saying which is which.
	twin := strings.Replace(strings.Replace(ioregPCI, "86800000", "02100000", 1), "Intel UHD Graphics 630", "AMD Radeon RX 5700", 1)
	if got := macPCIModels(twin)["1002"]; got != "" {
		t.Fatal(got)
	}
	if got := macPCIModels(strings.Replace(twin, "AMD Radeon RX 5700", "AMD Radeon RX 5500M", 1))["1002"]; got != "AMD Radeon RX 5500M" {
		t.Fatal(got)
	}
	if macGPUs("", pci) != nil || gpuBusiest(nil) != nil {
		t.Fatal("something out of nothing")
	}
}

func TestWinGPUFold(t *testing.T) {
	if luid, rest, ok := winGPUKey("pid_1234_luid_0x00000000_0x0000C5D1_phys_0_eng_3_engtype_3D"); !ok || luid != "00000000_0000c5d1" || rest != "0/3" {
		t.Fatal(luid, rest, ok)
	}
	if luid, rest, ok := winGPUKey("luid_0x00000000_0x0000C5D1_phys_0"); !ok || luid != "00000000_0000c5d1" || rest != "0/" {
		t.Fatal(luid, rest, ok)
	}
	for _, bad := range []string{"", "_Total", "pid_1_luid_0x1_0x2_phys_0", "xluid_0x00000000_0x0000C5D1_phys_0"} {
		if _, _, ok := winGPUKey(bad); ok {
			t.Errorf("read: %q", bad)
		}
	}
	nv, ig, basic := winLUID(0, 0xC5D1), winLUID(0, 0xA001), winLUID(0, 0xB002)
	adapters := []winAdapter{
		{LUID: nv, Name: "NVIDIA GeForce RTX 3080", Vendor: 0x10de, Dedicated: 10 << 30},
		{LUID: ig, Name: "Intel(R) UHD Graphics 630", Vendor: 0x8086, Dedicated: 128 << 20},
		{LUID: basic, Name: "Microsoft Basic Render Driver", Vendor: 0x1414, Software: true},
	}
	inst := func(luid string) string {
		return "luid_0x" + strings.ToUpper(luid[:8]) + "_0x" + strings.ToUpper(luid[9:]) + "_phys_0"
	}
	engines := map[string]float64{
		"pid_10_" + inst(nv) + "_eng_0_engtype_3D":          30.5,
		"pid_11_" + inst(nv) + "_eng_0_engtype_3D":          21,
		"pid_11_" + inst(nv) + "_eng_5_engtype_Cuda":        97.25,
		"pid_12_" + inst(nv) + "_eng_8_engtype_VideoDecode": 3,
		"pid_10_" + inst(ig) + "_eng_0_engtype_3D":          70,
		"pid_13_" + inst(ig) + "_eng_0_engtype_3D":          60, // 130 of one engine is 100
		"pid_10_" + inst(basic) + "_eng_0_engtype_3D":       9,
	}
	dedicated := map[string]float64{inst(nv): 4 << 30, inst(ig): 50 << 20, inst(basic): 1}
	shared := map[string]float64{inst(nv): 100 << 20, inst(ig): 300 << 20}
	g := winGPUFold(engines, dedicated, shared, adapters)
	if len(g) != 2 || g[0].Name != "NVIDIA GeForce RTX 3080" || *g[0].Percent != 97.25 || *g[0].MemUsed != 4<<30 || *g[0].MemTotal != 10<<30 ||
		g[1].Name != "Intel(R) UHD Graphics 630" || *g[1].Percent != 100 || *g[1].MemUsed != 350<<20 || g[1].MemTotal != nil {
		t.Fatal(dump(g))
	}
	// A card nothing draws on is idle, and is there; one whose memory is no
	// longer counted is gone.
	g = winGPUFold(map[string]float64{"pid_1_" + inst(ig) + "_eng_0_engtype_3D": 1}, nil, nil, adapters[:1])
	if len(g) != 1 || *g[0].Percent != 0 || g[0].MemUsed != nil || *g[0].MemTotal != 10<<30 {
		t.Fatal(dump(g))
	}
	g = winGPUFold(map[string]float64{"pid_1_" + inst(ig) + "_eng_0_engtype_3D": 1}, map[string]float64{inst(ig): 1}, nil, adapters[:2])
	if len(g) != 1 || g[0].Name != "Intel(R) UHD Graphics 630" {
		t.Fatal(dump(g))
	}
	// No counters, no adapters, a machine with the basic display alone: no row.
	if g := winGPUFold(nil, nil, nil, adapters); g != nil {
		t.Fatal(dump(g))
	}
	if g := winGPUFold(engines, dedicated, shared, nil); g != nil {
		t.Fatal(dump(g))
	}
	if g := winGPUFold(engines, dedicated, shared, adapters[2:]); g != nil {
		t.Fatal(dump(g))
	}
	if !winGPUUnknown(adapters[:1], engines) || winGPUUnknown(adapters, engines, dedicated) {
		t.Fatal("which adapters are known")
	}

	// nvidia-smi's temperature and power go to the NVIDIA rows, and to no other.
	g = winGPUFold(engines, dedicated, shared, adapters)
	smi := []GPU{{Name: "NVIDIA GeForce RTX 3080", Percent: fp(90), TempC: fp(71), PowerW: fp(250), PowerLimitW: fp(320), MemTotal: fp(1)}}
	m := gpuMergeSMI(g, smi)
	if *m[0].TempC != 71 || *m[0].PowerW != 250 || *m[0].Percent != 97.25 || *m[0].MemTotal != 10<<30 || m[1].TempC != nil {
		t.Fatal(dump(m))
	}
	// Compute, which the system's counters do not see: nvidia-smi's use is the greater.
	busy := []GPU{{Name: "NVIDIA GeForce RTX 3080", Percent: fp(99), TempC: fp(71)}}
	if m := gpuMergeSMI(winGPUFold(engines, dedicated, shared, adapters), busy); *m[0].Percent != 99 || *m[1].Percent != 100 {
		t.Fatal(dump(m))
	}
	if m := gpuMergeSMI(winGPUFold(engines, dedicated, shared, adapters), append(smi, smi[0])); m[0].TempC != nil {
		t.Fatal("two answers given to one card")
	}
	// Two cards in the two orders: each by its model; two of one model, neither.
	a, b := GPU{Name: "NVIDIA RTX A4000", Percent: fp(1)}, GPU{Name: "NVIDIA GeForce RTX 3080", Percent: fp(2)}
	m = gpuMergeSMI([]GPU{a, b}, []GPU{{Name: b.Name, TempC: fp(80)}, {Name: a.Name, TempC: fp(40)}})
	if *m[0].TempC != 40 || *m[1].TempC != 80 {
		t.Fatal(dump(m))
	}
	m = gpuMergeSMI([]GPU{a, a}, []GPU{{Name: a.Name, TempC: fp(80)}, {Name: a.Name, TempC: fp(40)}})
	if m[0].TempC != nil || m[1].TempC != nil {
		t.Fatal(dump(m))
	}
	// A compute-only card is no display adapter: nvidia-smi's row follows.
	m = gpuMergeSMI([]GPU{{Name: "Intel(R) UHD Graphics 630", Percent: fp(3)}}, smi)
	if len(m) != 2 || m[1].Name != "NVIDIA GeForce RTX 3080" || *m[1].TempC != 71 {
		t.Fatal(dump(m))
	}
	if m := gpuMergeSMI(nil, smi); len(m) != 1 || *m[0].Percent != 90 {
		t.Fatal(dump(m))
	}
	if gpuName("Qualcomm(R) Adreno(TM) X1-85 GPU") == "" {
		t.Fatal("a Windows on Arm laptop's GPU has no name")
	}
}

func TestMacGPUTemp(t *testing.T) {
	temps := []Temp{{Label: "CPU performance core 1", TempC: 90}, {Label: "GPU 1", TempC: 50}, {Label: "GPU 2", TempC: 53}}
	one := []GPU{{Name: "Apple M2 Pro"}}
	macGPUTemp(one, temps)
	if one[0].TempC == nil || *one[0].TempC != 51.5 {
		t.Fatal(dump(one))
	}
	two := []GPU{{Name: "a"}, {Name: "b"}}
	macGPUTemp(two, temps)
	if two[0].TempC != nil || two[1].TempC != nil {
		t.Fatal(dump(two))
	}
	macGPUTemp(one, []Temp{{Label: "GPU 1", TempC: 99}})
	if *one[0].TempC != 51.5 {
		t.Fatal("a card's own reading was written over")
	}
	none := []GPU{{Name: "a"}}
	macGPUTemp(none, temps[:1])
	if none[0].TempC != nil {
		t.Fatal(dump(none))
	}
}

func TestGPUSeriesAndHistory(t *testing.T) {
	at := 1000.0
	var fresh []sysSample
	for i, p := range []float64{10, 97.26, 20} {
		fresh = append(fresh, sysSample{at: at + float64(i), sys: System{CPUPercent: fp(5), GPUs: []GPU{{Percent: fp(3)}, {Percent: fp(p)}}}})
	}
	se := buildSysSeries(fresh, at+2)
	if se == nil || len(se.GPU) != 3 || *se.GPU[1] != 97.3 || *se.GPU[2] != 20 {
		t.Fatalf("%s", dump(se))
	}
	if top := peakOf(nil, gpuBusiest(fresh[2].sys.GPUs), se.GPU); math.Abs(*top-97.3) > 1e-9 {
		t.Fatal(*top)
	}
	for i := range fresh {
		fresh[i].sys.GPUs = nil
	}
	if se := buildSysSeries(fresh, at+2); se == nil || se.GPU != nil {
		t.Fatal("a lane for a machine with no GPU")
	}
	b, _ := json.Marshal(System{})
	if strings.Contains(string(b), "gpu") {
		t.Fatal(string(b))
	}
}
