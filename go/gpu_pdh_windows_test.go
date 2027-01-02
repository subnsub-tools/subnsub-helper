package main

import (
	"testing"
	"time"
)

// What this Windows says, whatever it is: the calls go through, the answers
// have the shape the code takes them to have, and a machine with no GPU (the
// one this usually runs on) ends with no row and no harm.
func TestWinGPUCountersOnThisMachine(t *testing.T) {
	adapters := winAdapters()
	for _, a := range adapters {
		t.Logf("adapter: vendor %04x software %v dedicated %.0f MB, named %q", a.Vendor, a.Software, a.Dedicated/1048576, gpuName(a.Name))
		if len(a.LUID) != 17 || a.Vendor == 0 || a.Name == "" || a.Dedicated < 0 || a.Dedicated > 1e13 {
			t.Errorf("not an adapter: %+v", a)
		}
	}
	q := winGPUOpen()
	if q == nil {
		t.Log("no GPU counters on this Windows")
		return
	}
	defer q.close()
	q.collect()
	time.Sleep(1100 * time.Millisecond)
	if !q.collect() {
		t.Fatal("the second collection failed")
	}
	engines, dedicated, shared := q.read()
	t.Logf("%d engine instances, %d and %d memory instances", len(engines), len(dedicated), len(shared))
	for name, v := range engines {
		if _, _, ok := winGPUKey(name); !ok {
			t.Errorf("an engine instance this cannot read")
		}
		if v < 0 || v > 10000 {
			t.Errorf("an engine at %v", v)
		}
	}
	for name, v := range dedicated {
		if _, _, ok := winGPUKey(name); !ok || v < 0 || v > 1e13 {
			t.Errorf("a memory instance this cannot read, or at %v", v)
		}
		t.Logf("  memory: %.0f MB, shared %.0f MB", v/1048576, shared[name]/1048576)
	}
	list := winGPUFold(engines, dedicated, shared, adapters)
	t.Logf("rows: %s", dump(list))
	for _, g := range winCounterGPUs() {
		if g.Percent != nil && (*g.Percent < 0 || *g.Percent > 100) {
			t.Errorf("%s", dump(g))
		}
	}
}
