//go:build windows

package main

import (
	"strings"
	"testing"
	"time"
)

// The readings a Windows machine gives: two samples a moment apart carry
// the network's totals and rate, the process count and nothing named as
// missing that this build reads.
func TestWindowsSystemReadings(t *testing.T) {
	systemSnapshot()
	time.Sleep(1200 * time.Millisecond)
	systemSnapshot()
	time.Sleep(1200 * time.Millisecond)
	s := systemSnapshot()
	missing := "," + strings.Join(s.Missing, ",") + ","
	if s.Procs == nil || *s.Procs < 5 {
		t.Errorf("process count: %v", s.Procs)
	}
	if s.NetRxTotal == nil || s.NetTxTotal == nil {
		t.Errorf("network totals: %v %v (missing %v)", s.NetRxTotal, s.NetTxTotal, s.Missing)
	} else if s.NetRxBps == nil || s.NetTxBps == nil {
		t.Errorf("network rate after two samples (missing %v)", s.Missing)
	}
	if strings.Contains(missing, ","+mProcs+",") {
		t.Errorf("missing: %v", s.Missing)
	}
	// A runner's disk may keep no counters; where it does, the second sample has a rate.
	if !strings.Contains(missing, ","+mDiskIO+",") && (s.DiskReadBps == nil || s.DiskWriteBps == nil) {
		t.Errorf("disk throughput neither read nor named missing")
	}
	// Asked directly: the snapshot's list is a cache other tests write to.
	vols, ok := scanWinMounts()
	if !ok {
		t.Errorf("the drive letters could not be read")
	}
	for _, m := range vols {
		if !isVolumeRoot(m.Path) || m.Total == nil || *m.Total <= 0 || m.Used == nil || *m.Used < 0 {
			t.Errorf("a volume: %+v", m)
		}
		if strings.EqualFold(m.Path+`\`, winSystemRoot()) {
			t.Errorf("the system volume is listed again: %+v", m)
		}
	}
	t.Logf("procs %v, net %v/%v, disk io %v/%v, volumes %d, missing %v", deref(s.Procs), deref(s.NetRxBps), deref(s.NetTxBps), deref(s.DiskReadBps), deref(s.DiskWriteBps), len(vols), s.Missing)
}

func deref(p *float64) any {
	if p == nil {
		return nil
	}
	return *p
}

// A probe that does not come back is given up after the wait, and no other
// is started while it is out.
func TestSlowProbeGivesUp(t *testing.T) {
	var p slowProbe[int]
	hold := make(chan struct{})
	began := time.Now()
	if _, ok := p.run(func() (int, bool) { <-hold; return 1, true }); ok {
		t.Fatal("an answer from a probe that is still out")
	}
	if d := time.Since(began); d < winProbeWait || d > winProbeWait+2*time.Second {
		t.Fatalf("waited %v", d)
	}
	began = time.Now()
	if _, ok := p.run(func() (int, bool) { return 2, true }); ok || time.Since(began) > time.Second {
		t.Fatal("a second probe ran beside the first")
	}
	close(hold)
	time.Sleep(200 * time.Millisecond)
	if v, ok := p.run(func() (int, bool) { return 3, true }); !ok || v != 3 {
		t.Fatalf("after the first came back: %v %v", v, ok)
	}
}

func TestStampLines(t *testing.T) {
	at := time.Date(2026, 12, 8, 9, 5, 7, 0, time.UTC)
	mid := false
	got := string(stampLines([]byte("one\ntwo\nthr"), at, &mid))
	if got != "2026-12-08T09:05:07Z one\n2026-12-08T09:05:07Z two\n2026-12-08T09:05:07Z thr" || !mid {
		t.Fatalf("%q %v", got, mid)
	}
	got = string(stampLines([]byte("ee\n"), at, &mid))
	if got != "ee\n" || mid {
		t.Fatalf("%q %v", got, mid)
	}
}
