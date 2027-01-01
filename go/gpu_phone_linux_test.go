package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPhoneGPUFiles(t *testing.T) {
	dirs := phoneGPUDirs
	defer func() { phoneGPUDirs = dirs }()
	kgsl, samsung := t.TempDir(), t.TempDir()
	phoneGPUDirs = append(dirs[:0:0], dirs...)
	phoneGPUDirs[0].dir, phoneGPUDirs[1].dir = kgsl, samsung
	put := func(dir, file, text string) {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if g := phoneGPUFiles(); g.Percent != nil || g.Name != "" || g.TempC != nil {
		t.Fatalf("out of nothing: %s", dump([]GPU{g}))
	}
	// Samsung's alone, as on its phones with its own chip.
	put(samsung, "gpu_busy", "12 %\n")
	put(samsung, "gpu_model", "Samsung Xclipse 940")
	put(samsung, "gpu_tmu", "41000\n")
	if g := phoneGPUFiles(); g.Percent == nil || *g.Percent != 12 || g.Name != "Samsung Xclipse 940" || g.TempC == nil || *g.TempC != 41 {
		t.Fatalf("samsung: %s", dump([]GPU{g}))
	}
	// Qualcomm's first where both are there; what it lacks from the other.
	put(kgsl, "gpu_busy_percentage", "37 %\n")
	put(kgsl, "gpu_model", "Adreno830v2\n")
	if g := phoneGPUFiles(); g.Percent == nil || *g.Percent != 37 || g.Name != "Adreno 830" || g.TempC == nil || *g.TempC != 41 {
		t.Fatalf("both: %s", dump([]GPU{g}))
	}
}

// On a phone itself: with the drivers' files out of reach, Android's own
// account has to give the use, the memory and the model.
func TestPhoneGPUWithoutDriverFiles(t *testing.T) {
	if !onAndroid() {
		t.Skip("asks a phone")
	}
	dirs := phoneGPUDirs
	defer func() { phoneGPUDirs = dirs }()
	phoneGPUDirs = nil
	first := phoneGPU(nil)
	if len(first) == 0 {
		t.Skip("this phone's GPU service says nothing")
	}
	for i := 0; i < 5; i++ {
		time.Sleep(time.Second)
		phoneGPUAsked.Lock()
		phoneGPUAsked.next = time.Time{}
		phoneGPUAsked.Unlock()
		t.Logf("%s", dump(phoneGPU(nil)))
	}
	if g := phoneGPU(nil); len(g) != 1 || g[0].Name == "" || g[0].MemUsed == nil || g[0].Percent == nil {
		t.Fatalf("%s", dump(g))
	}
}
