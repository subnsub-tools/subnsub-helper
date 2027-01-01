package main

import (
	"path/filepath"
	"sync"
	"time"
)

// A test points these elsewhere.
var phoneGPUDirs = []struct{ dir, percent, model, temp string }{
	{"/sys/class/kgsl/kgsl-3d0", "gpu_busy_percentage", "gpu_model", "temp"},
	{"/sys/kernel/gpu", "gpu_busy", "gpu_model", "gpu_tmu"},
}

// What needs a process of its own is asked seldom: the model once, the memory
// and the work with the temperatures (phonepace.go), and a phone that says
// neither every ten minutes.
const phoneGPURetry = 10 * time.Minute

var phoneGPUAsked struct {
	sync.Mutex
	named bool
	name  string
	mem   *float64
	work  map[string]float64 // as of at
	at    time.Time
	use   *float64 // between the last two readings of work
	next  time.Time
}

// phoneGPU is the phone's GPU, or nothing where neither its use nor its memory
// can be read (an app's sandbox, for one). temps are the thermal service's: its
// GPU rows say how hot it is when the driver's file does not.
func phoneGPU(temps []Temp) []GPU {
	g := phoneGPUFiles()
	phoneGPUAsked.Lock()
	if g.Name == "" {
		if !phoneGPUAsked.named {
			phoneGPUAsked.named = true
			if out, ok := androidDump("SurfaceFlinger"); ok {
				phoneGPUAsked.name = parseGLESName(out)
			}
		}
		g.Name = phoneGPUAsked.name
	}
	if now := time.Now(); !now.Before(phoneGPUAsked.next) {
		ask := []string{"--gpumem"}
		if g.Percent == nil {
			ask = append(ask, "--gpuwork")
		}
		out, _ := androidDump("gpu", ask...)
		phoneGPUAsked.mem = parseGPUMem(out)
		work, at := parseGPUWork(out), time.Now()
		if p, ok := gpuWorkPercent(phoneGPUAsked.work, work, float64(at.Sub(phoneGPUAsked.at))); ok {
			phoneGPUAsked.use = &p
		} else if work == nil {
			phoneGPUAsked.use = nil
		}
		phoneGPUAsked.work, phoneGPUAsked.at = work, at
		wait := time.Duration(paceTempsSec() * float64(time.Second))
		if phoneGPUAsked.mem == nil && work == nil {
			wait = phoneGPURetry
		}
		phoneGPUAsked.next = time.Now().Add(wait)
	}
	if phoneGPUAsked.mem != nil {
		g.MemUsed = fp(*phoneGPUAsked.mem)
	}
	if g.Percent == nil && phoneGPUAsked.use != nil {
		g.Percent = fp(*phoneGPUAsked.use)
	}
	phoneGPUAsked.Unlock()
	if g.Percent == nil && g.MemUsed == nil {
		return nil
	}
	list := []GPU{g}
	macGPUTemp(list, temps)
	return list
}

// phoneGPUFiles takes each number from the first driver that gives it.
func phoneGPUFiles() GPU {
	var g GPU
	for _, d := range phoneGPUDirs {
		read := func(file string) string {
			s, _ := readSmall(filepath.Join(d.dir, file))
			return s
		}
		if g.Percent == nil {
			g.Percent = phoneGPUPercent(read(d.percent))
		}
		if g.Name == "" {
			g.Name = phoneGPUName(read(d.model))
		}
		if g.TempC == nil {
			g.TempC = phoneGPUTemp(read(d.temp))
		}
	}
	return g
}
