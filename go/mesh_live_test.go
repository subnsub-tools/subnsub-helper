package main

import (
	"testing"
	"time"
)

func liveReset() {
	liveRoads.Lock()
	liveRoads.m = nil
	liveRoads.Unlock()
}

func TestLiveRoads(t *testing.T) {
	liveReset()
	defer liveReset()
	if got := liveNow(); len(got) != 0 {
		t.Fatalf("nothing open, got %v", got)
	}
	endA := liveNote("peerA", "tailnet", true)
	endA2 := liveNote("peerA", "tailnet", true)
	endB := liveNote("peerA", "", false)
	endC := liveNote("peerB", "derp", false)
	liveNote("", "direct", true)()
	got := liveNow()
	if got["peerA"].Out["tailnet"] != 2 || got["peerA"].In["tunnel"] != 1 || got["peerB"].In["derp"] != 1 || len(got) != 2 {
		t.Fatalf("open streams: %v", got)
	}
	endA()
	endA() // twice is once
	got = liveNow()
	if got["peerA"].Out["tailnet"] != 1 {
		t.Fatalf("after one ended: %v", got)
	}
	endA2()
	endB()
	endC()
	// Just ended: still there, as one.
	got = liveNow()
	if got["peerA"].Out["tailnet"] != 1 || got["peerA"].In["tunnel"] != 1 || got["peerB"].In["derp"] != 1 {
		t.Fatalf("just ended: %v", got)
	}
	// Ended long ago: gone.
	liveRoads.Lock()
	for _, c := range liveRoads.m {
		c.last = time.Now().Add(-2 * liveLinger)
	}
	liveRoads.Unlock()
	if got := liveNow(); len(got) != 0 {
		t.Fatalf("ended long ago: %v", got)
	}
}

func TestLiveWith(t *testing.T) {
	liveReset()
	defer liveReset()
	ended := 0
	end := liveWith(func() { ended++ }, "peerA", "direct", true)
	if liveNow()["peerA"].Out["direct"] != 1 {
		t.Fatal("not counted")
	}
	end()
	if ended != 1 {
		t.Fatalf("the stream's own end ran %d times", ended)
	}
	liveRoads.Lock()
	n := liveRoads.m[liveKey{agent: "peerA", road: "direct", out: true}].n
	liveRoads.Unlock()
	if n != 0 {
		t.Fatalf("still counted: %d", n)
	}
}
