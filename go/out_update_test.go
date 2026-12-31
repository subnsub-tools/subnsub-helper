package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The package comes whole by the first road; where a road gives up half way,
// the next goes on from that byte, and the file is the package.
func TestOutUpdateFetch(t *testing.T) {
	whole := bytes.Repeat([]byte("0123456789abcdef"), 40000)
	ranges := []string{}
	cut := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/out-0.2.300.zip" {
			w.WriteHeader(404)
			return
		}
		from := 0
		if h := r.Header.Get("Range"); h != "" {
			ranges = append(ranges, h)
			from, _ = strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(h, "bytes="), "-"))
			w.Header().Set("Content-Range", "bytes "+strconv.Itoa(from)+"-"+strconv.Itoa(len(whole)-1)+"/"+strconv.Itoa(len(whole)))
			w.Header().Set("Content-Length", strconv.Itoa(len(whole)-from))
			w.WriteHeader(206)
		} else {
			w.Header().Set("Content-Length", strconv.Itoa(len(whole)))
		}
		if cut {
			// The first road: a third of it, then the connection goes.
			cut = false
			w.Write(whole[from : len(whole)/3])
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
			return
		}
		w.Write(whole[from:])
	}))
	defer srv.Close()
	old := outUpdateBase
	outUpdateBase = srv.URL
	defer func() { outUpdateBase = old }()
	path := filepath.Join(t.TempDir(), "out.zip")
	say := func(string, ...any) {}
	var seen int64
	road, err := outUpdateFetch(context.Background(), "0.2.300", int64(len(whole)), path, []string{"", ""}, say,
		func(n int64, _ string) { seen = n })
	if err != nil || road != "" {
		t.Fatalf("fetch: %v by %q", err, road)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, whole) || seen != int64(len(whole)) {
		t.Fatalf("the file is not the package: %d of %d bytes, progress %d", len(got), len(whole), seen)
	}
	if len(ranges) != 1 || ranges[0] != "bytes="+strconv.Itoa(len(whole)/3)+"-" {
		t.Fatalf("the second road did not go on from where the first stopped: %v", ranges)
	}
	// A length other than the one announced is not taken, by any road.
	if _, err := outUpdateFetch(context.Background(), "0.2.300", int64(len(whole))+5, path, []string{""}, say, func(int64, string) {}); err == nil {
		t.Fatal("a package of another length was taken")
	}
	// A version that is not published is no file.
	if _, err := outUpdateFetch(context.Background(), "0.2.301", 10, path, []string{""}, say, func(int64, string) {}); err == nil {
		t.Fatal("a version that is not there was taken")
	}
	for _, v := range []string{"", "0.2", "0.2.300/../x", "0.2.300.zip", "v0.2.3", "0.2.1234567"} {
		if outVersionShape.MatchString(v) {
			t.Fatalf("%q passed as a version", v)
		}
	}
}

// A road that turns out slow once the download runs is left for the next,
// which goes on from the byte the file has.
func TestOutUpdateLeavesASlowRoad(t *testing.T) {
	wasSettle, wasWindow, wasWorth := roadSettle, roadWindow, roadLeaveWorth
	roadSettle, roadWindow, roadLeaveWorth = 50*time.Millisecond, 100*time.Millisecond, 0
	defer func() { roadSettle, roadWindow, roadLeaveWorth = wasSettle, wasWindow, wasWorth }()
	whole := bytes.Repeat([]byte("0123456789abcdef"), 40000)
	var mu sync.Mutex
	ranges := []string{}
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked++
		first := asked == 1
		from := 0
		if h := r.Header.Get("Range"); h != "" {
			ranges = append(ranges, h)
			from, _ = strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(h, "bytes="), "-"))
			w.Header().Set("Content-Range", "bytes "+strconv.Itoa(from)+"-"+strconv.Itoa(len(whole)-1)+"/"+strconv.Itoa(len(whole)))
			w.Header().Set("Content-Length", strconv.Itoa(len(whole)-from))
			w.WriteHeader(206)
		} else {
			w.Header().Set("Content-Length", strconv.Itoa(len(whole)))
		}
		mu.Unlock()
		if !first {
			w.Write(whole[from:])
			return
		}
		// The first road: a burst, then a kilobyte every ten milliseconds.
		w.Write(whole[:32<<10])
		for at := 32 << 10; at < len(whole); at += 1 << 10 {
			if _, err := w.Write(whole[at : at+1<<10]); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}))
	defer srv.Close()
	old := outUpdateBase
	outUpdateBase = srv.URL
	defer func() { outUpdateBase = old }()
	path := filepath.Join(t.TempDir(), "out.zip")
	var said []string
	say := func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
	began := time.Now()
	if _, err := outUpdateFetch(context.Background(), "0.2.300", int64(len(whole)), path, []string{"", ""}, say, func(int64, string) {}); err != nil {
		t.Fatalf("fetch: %v (%v)", err, said)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, whole) {
		t.Fatalf("the file is not the package: %d of %d bytes", len(got), len(whole))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ranges) != 1 || ranges[0] == "bytes=0-" || len(said) != 1 || !strings.Contains(said[0], "by another road from here") {
		t.Fatalf("the slow road was not left for the next: ranges %v, said %v", ranges, said)
	}
	if took := time.Since(began); took > 3*time.Second {
		t.Fatalf("stayed on the slow road: %s", took)
	}
}

// What a download's pace says of its roads.
func TestRoadPace(t *testing.T) {
	wasWorth := roadLeaveWorth
	roadLeaveWorth = 20 * time.Second
	defer func() { roadLeaveWorth = wasWorth }()
	rest := func(n int64) func(int64) int64 { return func(int64) int64 { return n } }
	far := rest(64 << 20)
	p := &roadPace{}
	if _, _, ok := p.best(); ok {
		t.Fatal("a best road with none tried")
	}
	// Fast enough: kept, however many roads are left.
	if p.judge("own", 3, far)(updatePeerSlow, 0) {
		t.Fatal("a road at the limit was left")
	}
	// Slow, with roads left: left. Nearly done: kept.
	if !p.judge("own", 3, far)(150, 0) {
		t.Fatal("a slow road was kept with others to try")
	}
	if p.judge("own", 3, rest(1<<20))(150, 0) {
		t.Fatal("a road was left with seconds of it to go")
	}
	if p.judge("own", 3, nil)(0, 0) != true {
		t.Fatal("a road that brings nothing was kept")
	}
	p.judge("own", 3, far)(150, 0)
	// The next is slower still, and one is left after it: left.
	if !p.judge("peer:a", 1, far)(90, 0) {
		t.Fatal("a slower road was kept")
	}
	// The last to try: kept where no other was clearly faster, left where one was.
	if p.judge("peer:b", 0, far)(130, 0) {
		t.Fatal("the last road was left for one hardly faster")
	}
	if !p.judge("peer:b", 0, far)(100, 0) {
		t.Fatal("the last road was kept though another was clearly faster")
	}
	if name, rate, ok := p.best(); !ok || name != "own" || rate != 150 {
		t.Fatalf("best: %q %v %v", name, rate, ok)
	}
	// A road that failed for another reason is not gone back to.
	p.forget("own")
	if name, _, _ := p.best(); name != "peer:b" {
		t.Fatalf("best after own failed: %q", name)
	}
	// A single road is never left.
	if (&roadPace{}).judge("own", 0, far)(1, 0) {
		t.Fatal("the only road was left")
	}
}
