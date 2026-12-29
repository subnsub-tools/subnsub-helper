package main

import (
	"bytes"
	"encoding/json"
	"testing"
)

// histServeRef is the answer worked out the plain way: every row of the span
// folded, then the newest that fit chosen. historyServe walks from the newest
// row back and stops when the page is full; the two must say the same.
func histServeRef(step int, from, to int64, budget int) histServed {
	rows, oldest := historyPointsRange(from, to, step)
	all := histFold(rows, step)
	out := histServed{Step: step, Oldest: oldest}
	lo, hi := 0, len(all)
	for lo < hi && (from > 0 && int64(all[lo][0].(float64)) < from) {
		lo++
	}
	for hi > lo && (to > 0 && int64(all[hi-1][0].(float64)) >= to) {
		hi--
	}
	if lo >= hi {
		return out
	}
	start := lo
	if budget > 0 {
		used := 2
		start = hi
		for start > lo {
			b, _ := json.Marshal(all[start-1])
			if used+len(b)+1 > budget && start < hi {
				break
			}
			used += len(b) + 1
			start--
		}
	}
	out.Points = all[start:hi]
	out.From = int64(out.Points[0][0].(float64))
	out.Newest = int64(out.Points[len(out.Points)-1][0].(float64))
	out.More = start > lo
	return out
}

func TestHistServeWalkMatchesTheWholeFold(t *testing.T) {
	scratchHome(t)
	resetHist(t)
	now, _ := histThreeDays(t)
	hist.Lock()
	histPack()
	// A bucket in progress, and lines with a null and with no names.
	hist.cur = &histBucket{start: now, quota: map[string]float64{"q": 3}, services: map[string]int{}, system: map[string]float64{"load": 1}}
	hist.packed[10].raw = []byte(`[` + string(mustBytes(hist.packed[10].start)) + `,null,2.5,null,1,0,0,{"q":1},{"svc":200},{"load":0.5,"rx_bytes":10}]`)
	hist.packed[10].names = false
	hist.Unlock()
	n := 0
	// Three rounds: the second is answered from the five-minute buckets the
	// first folded, the third after the oldest lines left, one in the middle
	// of a bucket was taken out and another lost its names.
	for round := 0; round < 3; round++ {
		if round == 1 {
			hist.Lock()
			kept := len(hist.folded)
			hist.Unlock()
			if kept < 400 {
				t.Fatalf("%d folded buckets kept after the first round", kept)
			}
		}
		if round == 2 {
			hist.Lock()
			hist.packed = append([]histLine(nil), hist.packed[13:]...)
			hist.packed = append(hist.packed[:500:500], hist.packed[501:]...)
			if !histLineStrip(&hist.packed[900]) {
				t.Fatal("no names to strip")
			}
			hist.Unlock()
		}
		for _, step := range []int{histBucketSec, histMinuteSec, histCoarseSec} {
			for _, span := range [][2]int64{{0, 0}, {now - 60*3600, now - 30*3600}, {0, now - 50*3600}, {now - 2*3600, 0}, {now - 71*3600 - 17, now - 70*3600 + 31}, {now + 3600, 0}, {0, 1}, {now - 72*3600 - 600, now - 72*3600 + 900}} {
				for _, budget := range []int{0, 1, 3 << 10, 40 << 10, 400 << 10} {
					got, want := mustBytes(historyServe(step, span[0], span[1], budget)), mustBytes(histServeRef(step, span[0], span[1], budget))
					if !bytes.Equal(got, want) {
						t.Errorf("round %d step %d span %v budget %d: %d bytes, the whole fold says %d", round, step, span, budget, len(got), len(want))
					}
					n++
				}
			}
		}
	}
	if n != 360 {
		t.Fatalf("asked %d", n)
	}
}

// A line read for the fold gives the fold what the line read whole gives it.
func TestHistLineTypedFoldsTheSame(t *testing.T) {
	lines := []string{
		`[300,1.5,2,3,4,5,6,{"q":1},{"a":200,"b":503},{"load":1,"cmin:x":0.5,"rx_bytes":7},{"prog":[3,9],"":[1]}]`,
		`[330,null,2,null,4,5,6,{},{"a":500},{"load":2,"rx_bytes":8},{"prog":[5,11],"other":[2,2]}]`,
		`[360,1,2,3,4,5,6,{"q":null,"r":2},{},{"load":null}]`,
		`[390,1,2,3,4,5,6]`,
		`[420,1,2,3,4,5,6,null,null,null,{"prog":[],"z":[1,2]}]`,
	}
	var typed, whole []histRow
	for _, l := range lines {
		hl := histLine{raw: []byte(l)}
		a, b := hl.typed(), hl.row()
		if !histRowOK(a) || !histRowOK(b) {
			t.Fatalf("not read: %s", l)
		}
		typed, whole = append(typed, a), append(whole, b)
	}
	for _, step := range []int{histMinuteSec, histCoarseSec} {
		if a, b := mustBytes(histFold(typed, step)), mustBytes(histFold(whole, step)); !bytes.Equal(a, b) {
			t.Errorf("step %d:\n%s\n%s", step, a, b)
		}
	}
	if (histLine{raw: []byte(`["x",1,2,3,4,5,6]`)}).typed() != nil || (histLine{raw: []byte(`[1,2]`)}).typed() != nil {
		t.Error("a broken line was read")
	}
}
