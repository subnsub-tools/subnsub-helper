package main

import (
	"bytes"
	"os"
	"testing"
	"time"
)

func mustBytes(v any) []byte { return []byte(mustJSON(v)) }

// Three days of rows with names, the newest at now, as hist.rows.
func histThreeDays(t *testing.T) (now int64, n int) {
	t.Helper()
	now = time.Now().Unix()
	now -= now % histCoarseSec
	n = 3 * histPackKeep
	hist.Lock()
	for i := n; i > 0; i-- {
		hist.rows = append(hist.rows, minuteRow(now-int64(i)*histBucketSec, float64(i%100), map[string][]float64{"prog": {float64(i % 7), 9}, "": {1}}))
	}
	hist.loaded = true
	hist.Unlock()
	return now, n
}

// Every page of the archive at a step, asked the way the page does: newest
// first, to = the last page's first bucket.
func histAllPages(t *testing.T, step, budget int) []byte {
	t.Helper()
	var pages [][]histRow
	to := int64(0)
	for i := 0; i < 10000; i++ {
		s := historyServe(step, 0, to, budget)
		if len(s.Points) == 0 {
			break
		}
		pages = append(pages, s.Points)
		if !s.More {
			break
		}
		to = s.From
	}
	var all []histRow
	for i := len(pages) - 1; i >= 0; i-- {
		all = append(all, pages[i]...)
	}
	return mustBytes(all)
}

// The rows older than a day are kept as lines, and every answer is the one
// the read rows gave: whole, by span, and page by page at each step.
func TestHistPackedServesTheSame(t *testing.T) {
	scratchHome(t)
	resetHist(t)
	now, n := histThreeDays(t)
	type ask struct {
		step     int
		from, to int64
		budget   int
	}
	asks := []ask{
		{histBucketSec, 0, 0, 0}, {histMinuteSec, 0, 0, 0}, {histCoarseSec, 0, 0, 0},
		{histCoarseSec, 0, 0, 40 << 10}, {histBucketSec, 0, 0, 40 << 10},
		{histCoarseSec, now - 60*3600, now - 30*3600, 0}, {histMinuteSec, now - 60*3600, now - 30*3600, 20 << 10},
		{histBucketSec, 0, now - 50*3600, 30 << 10}, {histCoarseSec, now - 2*3600, 0, 0},
	}
	var before [][]byte
	for _, a := range asks {
		before = append(before, mustBytes(historyServe(a.step, a.from, a.to, a.budget)))
	}
	pagesBefore := [][]byte{histAllPages(t, histCoarseSec, 30<<10), histAllPages(t, histBucketSec, 200<<10)}
	_, ptsBefore := historyPoints()
	closedBefore := mustBytes(historyCoarseClosed(2))

	hist.Lock()
	histPack()
	packed, read := len(hist.packed), len(hist.rows)
	hist.Unlock()
	if packed != n-histPackKeep || read != histPackKeep {
		t.Fatalf("packed %d, read %d of %d", packed, read, n)
	}
	for i, a := range asks {
		if got := mustBytes(historyServe(a.step, a.from, a.to, a.budget)); !bytes.Equal(got, before[i]) {
			t.Errorf("ask %+v differs once packed: %d bytes, before %d", a, len(got), len(before[i]))
		}
	}
	if got := histAllPages(t, histCoarseSec, 30<<10); !bytes.Equal(got, pagesBefore[0]) {
		t.Errorf("five-minute pages differ once packed: %d bytes, before %d", len(got), len(pagesBefore[0]))
	}
	if got := histAllPages(t, histBucketSec, 200<<10); !bytes.Equal(got, pagesBefore[1]) {
		t.Errorf("thirty-second pages differ once packed: %d bytes, before %d", len(got), len(pagesBefore[1]))
	}
	if _, pts := historyPoints(); !bytes.Equal(mustBytes(pts), mustBytes(ptsBefore)) {
		t.Error("historyPoints differs once packed")
	}
	if got := mustBytes(historyCoarseClosed(2)); !bytes.Equal(got, closedBefore) {
		t.Error("the beacon's buckets differ once packed")
	}
}

// The file is the same lines whether the rows were packed or not, and read
// back it gives the same archive: a day read, the rest as lines.
func TestHistPackedFileAndLoad(t *testing.T) {
	scratchHome(t)
	resetHist(t)
	_, n := histThreeDays(t)
	hist.Lock()
	if !histCompact() {
		t.Fatal("no file written")
	}
	plain, _ := os.ReadFile(histPath())
	histPack()
	histCompact()
	packedFile, _ := os.ReadFile(histPath())
	hist.Unlock()
	if len(plain) == 0 || !bytes.Equal(plain, packedFile) {
		t.Fatalf("the file differs once packed: %d and %d bytes", len(plain), len(packedFile))
	}
	whole := mustBytes(historyServe(histCoarseSec, 0, 0, 0))

	hist.Lock()
	hist.loaded, hist.rows, hist.packed, hist.cur = false, nil, nil, nil
	histLoad()
	packed, read, dirty, fileRows := len(hist.packed), len(hist.rows), hist.dirty, hist.fileRows
	hist.Unlock()
	if packed != n-histPackKeep || read != histPackKeep || dirty || fileRows != n {
		t.Fatalf("loaded: packed %d read %d dirty %v file rows %d", packed, read, dirty, fileRows)
	}
	if got := mustBytes(historyServe(histCoarseSec, 0, 0, 0)); !bytes.Equal(got, whole) {
		t.Error("the loaded archive answers differently")
	}
	// One more row is appended to the file, not the file rewritten.
	hist.Lock()
	rewrites := histRewrites
	last := hist.rows[len(hist.rows)-1][0].(float64)
	hist.rows = append(hist.rows, minuteRow(int64(last)+histBucketSec, 1, nil))
	histSave()
	again, rows := histRewrites, hist.fileRows
	hist.Unlock()
	if again != rewrites || rows != n+1 {
		t.Fatalf("after one more row: %d rewrites (was %d), %d file rows", again, rewrites, rows)
	}
}

// The bounds reach the packed rows: age and size take the oldest, and names
// leave a line as they leave a row.
func TestHistPackedTrimAndStrip(t *testing.T) {
	scratchHome(t)
	resetHist(t)
	now, n := histThreeDays(t)
	hist.Lock()
	defer hist.Unlock()
	histPack()
	// Names go, oldest first, before any row does.
	max := histMaxBytes
	defer func() { histMaxBytes = max }()
	hist.sized = false
	histTrim()
	size := hist.size
	histMaxBytes = size - 1
	histTrim()
	if histCount() != n || hist.size > histLowWater() || hist.packed[0].names || !hist.dirty {
		t.Fatalf("over the size: %d rows of %d, size %d (low water %d), oldest has names %v", histCount(), n, hist.size, histLowWater(), hist.packed[0].names)
	}
	if r := hist.packed[0].row(); len(r) != histProcCol {
		t.Fatalf("the oldest line still has %d columns", len(r))
	}
	if r := hist.rows[len(hist.rows)-1]; len(r) != histProcCol+1 {
		t.Fatalf("the newest row lost its names: %d columns", len(r))
	}
	// Every name, when they may no longer be shown.
	if !histStripProcs() {
		t.Fatal("nothing stripped")
	}
	for _, l := range hist.packed {
		if l.names || bytes.Contains(l.raw, []byte("prog")) {
			t.Fatal("a line kept its names")
		}
	}
	if histStripProcs() {
		t.Fatal("stripped twice")
	}
	// Rows go once no names are left to give up.
	hist.sized = false
	histTrim()
	histMaxBytes = hist.size / 2
	histTrim()
	if c := histCount(); c >= n || c < n/3 || hist.size > histLowWater() || len(hist.rows) != histPackKeep {
		t.Fatalf("half the size: %d rows of %d, size %d, read %d", c, n, hist.size, len(hist.rows))
	}
	if first, _ := histFirstStart(); first <= float64(now-int64(n)*histBucketSec) {
		t.Fatal("the oldest rows are still there")
	}
}
