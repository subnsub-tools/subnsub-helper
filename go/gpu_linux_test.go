package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func smiReset(t *testing.T) {
	t.Helper()
	clear := func() {
		smi.Lock()
		smi.rows = nil
		smi.Unlock()
	}
	clear()
	t.Cleanup(clear)
}

func fakeSMI(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "nvidia-smi")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSMIState(t *testing.T) {
	old := pciDevices
	t.Cleanup(func() { pciDevices = old })
	pciDevices = t.TempDir()
	put := func(dev, vendor, class, control, status string) {
		d := filepath.Join(pciDevices, dev)
		_ = os.MkdirAll(filepath.Join(d, "power"), 0o755)
		for f, v := range map[string]string{"vendor": vendor, "class": class, "power/control": control, "power/runtime_status": status} {
			if err := os.WriteFile(filepath.Join(d, f), []byte(v+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	want := func(name string, state int, on ...string) {
		t.Helper()
		if got, ids := smiState(); got != state || strings.Join(ids, " ") != strings.Join(on, " ") {
			t.Errorf("%s: %d %q, want %d %q", name, got, ids, state, on)
		}
	}
	want("no card in sight", smiAwake)
	put("0000:00:02.0", "0x8086", "0x030000", "auto", "suspended")
	want("another vendor's", smiAwake)
	put("0000:01:00.0", "0x10de", "0x030000", "auto", "suspended")
	put("0000:01:00.1", "0x10de", "0x040300", "on", "active") // its sound device
	want("a laptop's, off", smiAsleep)
	put("0000:01:00.0", "0x10de", "0x030000", "auto", "active")
	want("a laptop's, on", smiAsks)
	put("0000:02:00.0", "0x10de", "0x030200", "auto", "suspended")
	want("one on, one off", smiAsks, "0000:01:00.0")
	put("0000:03:00.0", "0x10de", "0x030200", "on", "active")
	want("one off beside one that never is", smiAsks, "0000:01:00.0", "0000:03:00.0")
	put("0000:01:00.0", "0x10de", "0x030000", "on", "active")
	put("0000:02:00.0", "0x10de", "0x030200", "on", "active")
	want("a server's", smiAwake)
}

func TestSMIAskAndRest(t *testing.T) {
	smiReset(t)
	bin := fakeSMI(t, `[ -n "$SUBNSUB_TEST_SECRET" ] && exit 3
for a in "$@"; do case $a in --id=*) id=${a#--id=};; esac; done
[ "$id" = 0000:09:00.0 ] && { echo "No devices were found"; exit 6; }
[ "$id" = 0000:02:00.0 ] || echo "0, 88, 100, 200, 50, 30, 70, NVIDIA L4"
[ "$id" = 0000:01:00.0 ] || echo "1, 7, 100, 200, 40, 20, 70, NVIDIA T4"
`)
	t.Setenv("SUBNSUB_TEST_SECRET", "x")
	if !smiAsk(bin, nil, time.Minute) {
		t.Fatal("not read, or the child was handed this process's environment")
	}
	g := smiRows(time.Now())
	if len(g) != 2 || g[0].Name != "NVIDIA L4" || g[1].Name != "NVIDIA T4" {
		t.Fatal(dump(g))
	}
	if len(smiRows(time.Now().Add(2*time.Minute))) != 0 {
		t.Fatal("an old answer given as the present")
	}
	// The second card is off: the first alone is asked, and the second is at rest.
	if !smiAsk(bin, []string{"0000:01:00.0"}, time.Minute) {
		t.Fatal("not read")
	}
	g = smiRows(time.Now())
	if len(g) != 2 || *g[0].Percent != 88 || *g[1].Percent != 0 || g[1].TempC != nil {
		t.Fatal(dump(g))
	}
	// One that does not answer is not one at rest.
	_ = smiAsk(bin, nil, time.Minute)
	if smiAsk(bin, []string{"0000:01:00.0", "0000:09:00.0"}, time.Minute) {
		t.Fatal("a card that did not answer was counted as read")
	}
	if g = smiRows(time.Now()); *g[1].Percent != 7 {
		t.Fatal(dump(g))
	}
	smiRest(nil, time.Minute)
	g = smiRows(time.Now())
	if len(g) != 2 || *g[0].Percent != 0 || g[0].MemUsed != nil || g[0].TempC != nil || g[0].PowerW != nil || *g[0].MemTotal != 200*1048576 {
		t.Fatal(dump(g))
	}
	if smiAsk(fakeSMI(t, "echo 'NVIDIA-SMI has failed'; exit 9\n"), nil, time.Minute) {
		t.Fatal("a failed run was believed")
	}
}

// An nvidia-smi that is a script leaves what it started holding the pipe.
func TestSMIStreamEndsWhenItsChildIsHeldOpen(t *testing.T) {
	smiReset(t)
	old := smiSilent
	t.Cleanup(func() { smiSilent = old })
	smiSilent = 300 * time.Millisecond
	bin := fakeSMI(t, `echo "0, 10, 1, 2, 40, 20, 70, NVIDIA L4"
sleep 8
echo late
`)
	done, heard := make(chan struct{}), 0
	go func() { smiStream(bin, func() { heard++ }); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("still reading a pipe nobody writes to")
	}
	if heard != 1 || len(smiRows(time.Now())) != 1 {
		t.Fatalf("heard %d", heard)
	}
}

// A process that reads on request has an answer the first time, and a new one
// every time after: the stream is its own.
func TestNvidiaGPUsWithoutASampler(t *testing.T) {
	sampler.Lock()
	sampling := sampler.on
	sampler.Unlock()
	smi.Lock()
	began := smi.first != nil
	smi.Unlock()
	if sampling || began || onAndroid() {
		t.Skip("another test's reading is under way")
	}
	oldDev, oldBin := pciDevices, smiInstalls
	pciDevices = t.TempDir()
	smiInstalls = []string{fakeSMI(t, `n=10
while [ $n -lt 13 ]; do echo "0, $n, 1, 2, 40, 20, 70, NVIDIA L4" || exit; n=$((n+1)); sleep 1; done; exec sleep 20
`)}
	if g := nvidiaGPUs(); len(g) != 1 || *g[0].Percent != 10 {
		t.Fatal(dump(g))
	}
	pciDevices, smiInstalls = oldDev, oldBin
	for end := time.Now().Add(6 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if g := nvidiaGPUs(); len(g) == 1 && *g[0].Percent == 12 {
			return
		}
		if time.Now().After(end) {
			t.Fatal("the first answer was kept")
		}
	}
}

func TestSMIStreamRowsArriveAsTheyArePrinted(t *testing.T) {
	smiReset(t)
	bin := fakeSMI(t, `for a in "$@"; do [ "$a" = --loop=1 ] && loop=1; done
[ -n "$loop" ] || exit 1
echo "0, 10, 1, 2, 40, 20, 70, NVIDIA L4"; sleep 1
echo "0, 90, 1, 2, 40, 20, 70, NVIDIA L4"; sleep 1
`)
	done := make(chan struct{})
	go func() { smiStream(bin, func() {}); close(done) }()
	seen := map[float64]bool{}
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		for _, g := range smiRows(time.Now()) {
			seen[*g.Percent] = true
		}
		select {
		case <-done:
			if !seen[10] || !seen[90] {
				t.Fatalf("seen %v", seen)
			}
			return
		default:
		}
	}
	t.Fatal("the stream's end was not noticed")
}
