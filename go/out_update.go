package main

// out_update.go: out's own update, fetched by this helper for the app on
// this Mac (user 2026-12-30: an update of out took 24 minutes on a Mac whose
// own road to the site crawled, while the helper beside it already took the
// fastest road for its own).
//
// out asks on put.sock: {"op":"out-update","name":"<version>","size":N}.
// The helper answers {"ok":true}, fetches the published package by the
// roads its own update takes (roads.go, mesh_release.go: this machine's own
// ways out and the owner's other computers, in the order of what each
// measured, the next one when a road stalls, going on from the byte the
// last one reached), says how far it is in a line every two seconds
// ({"got":n,"road":"…"}), and ends with {"done":true,"path":"…","road":"…"}
// or {"ok":false,"error":"…"}. out closing the connection ends the fetch.
//
// WHAT DECIDES. As for the helper's own update, the host is a constant here
// and no field of the request moves it: the request names a version, and the
// file fetched is that version's package on the release host, which the
// computers in between already pass bytes to and no other. The helper checks
// the length. Whether the bytes are the package is out's to prove, as it
// does for one it fetched itself: by the checksum the site published and
// the signature of what is inside.
//
// The file is kept in out-update/ of the config folder, one at a time: the
// one before is removed when the next is asked for.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

const (
	outUpdateDir = "out-update"
	// The largest package taken, and the time one fetch may last.
	outUpdateMax    = 400 << 20
	outUpdateBudget = 30 * time.Minute
	outUpdateEvery  = 2 * time.Second
	// How often a road is gone back to after every one was tried, while each
	// try brings the file further.
	outUpdateAgain = 8
)

// outUpdateBase is where out's packages are published: the release host,
// beside the helper's own. A variable for the tests alone.
var outUpdateBase = "https://tools.subnsub.com/api/input"

var outVersionShape = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,5}$`)

var outUpdateBusy sync.Mutex

// outUpdateRoads are the roads tried, in order; a test puts its own in its place.
var outUpdateRoads = updateRoads

func outUpdateLocal(c net.Conn, r *bufio.Reader, ask putAsk) {
	defer c.Close()
	fail := func(code string) { putAnswer(c, map[string]any{"ok": false, "error": code}) }
	dir := meshPath(outUpdateDir)
	if !outVersionShape.MatchString(ask.Name) || ask.Size <= 0 || ask.Size > outUpdateMax || r.Buffered() > 0 {
		fail("bad-args")
		return
	}
	if dir == "" {
		fail("failed")
		return
	}
	if !outUpdateBusy.TryLock() {
		fail("busy")
		return
	}
	defer outUpdateBusy.Unlock()
	os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fail("failed")
		return
	}
	path := filepath.Join(dir, "out-"+ask.Name+".zip")
	if putAnswer(c, map[string]any{"ok": true}) != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), outUpdateBudget)
	defer cancel()
	// out went away: nothing is fetched for nobody.
	go func() {
		io.Copy(io.Discard, r)
		cancel()
	}()
	say := func(format string, a ...any) { warnf("out update: %s", fmt.Sprintf(format, a...)) }
	started := time.Now()
	var last time.Time
	road, err := outUpdateFetch(ctx, ask.Name, ask.Size, path, outUpdateRoads(ctx, say), say, func(n int64, road string) {
		if time.Since(last) >= outUpdateEvery {
			last = time.Now()
			putAnswer(c, map[string]any{"got": n, "road": roadLabel(road)})
		}
	})
	if err != nil {
		os.Remove(path)
		say("%s was not fetched: %v", ask.Name, err)
		// Why, for out's own log: this helper's lines are often kept nowhere.
		why := err.Error()
		if len(why) > 160 {
			why = why[:160]
		}
		putAnswer(c, map[string]any{"ok": false, "error": "failed", "why": why})
		return
	}
	say("%s fetched by %s in %s", ask.Name, roadLabel(road), time.Since(started).Round(time.Second))
	putAnswer(c, map[string]any{"done": true, "path": path, "road": roadLabel(road)})
}

// outUpdateFetch writes the package of a version to path, by the roads in
// their order: the road that brought its last byte, or why none brought it.
func outUpdateFetch(ctx context.Context, version string, size int64, path string, roads []string,
	say func(string, ...any), progress func(int64, string)) (string, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if len(roads) == 0 {
		roads = []string{""}
	}
	src := outUpdateBase + "/out-" + version + ".zip"
	var got int64
	last := errors.New("no road")
	// Judged while it runs (roads.go, a download's pace): a slow road is
	// left for the next, which goes on from the byte the file has; with
	// every road tried, the fastest of the slow ones goes to the end.
	// A try that stops short is no reason to throw away what the file has
	// (2027-01-02: a package given up at 18.6 of 20.4 MB on a slow line, and
	// fetched again from its first byte): as long as a try brought more, the
	// best road, or the roads in turn where none has a pace, goes on from there.
	pace := &roadPace{}
	tries := len(roads)
	reached := int64(-1)
	for i := 0; ; i++ {
		if i == len(roads) {
			if got == reached || i >= tries+outUpdateAgain {
				break
			}
			reached = got
			best, _, ok := pace.best()
			if !ok {
				best = roads[i%tries]
			}
			roads = append(roads, best)
		}
		name := roads[i]
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		var judge func(float64, int64) bool
		if i < tries {
			from := got
			judge = pace.judge(name, tries-i-1, func(by int64) int64 { return size - from - by })
		}
		n, err := outUpdateRoad(ctx, src, name, size, got, f, func(n int64) { progress(n, name) }, judge)
		got = n
		if err == nil {
			if err := f.Sync(); err != nil {
				return "", err
			}
			return name, nil
		}
		last = err
		if errors.Is(err, errRoadSlow) {
			rate, _ := pace.rate(name)
			say("%s via %s came at %.0f KiB/s; at %d of %d bytes, by another road from here", version, roadLabel(name), rate, got, size)
			continue
		}
		pace.forget(name)
		say("%s via %s stopped at %d of %d bytes: %v", version, roadLabel(name), got, size, err)
	}
	return "", last
}

// outUpdateRoad fetches by one road from the byte `from` on: how far the file
// is then, and nil once it is whole.
func outUpdateRoad(ctx context.Context, src, road string, size, from int64, f *os.File, progress func(int64), judge func(float64, int64) bool) (int64, error) {
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, "GET", src, nil)
	if err != nil {
		return from, err
	}
	req.Header.Set("User-Agent", "subnsub")
	if from > 0 {
		req.Header.Set("Range", "bytes="+itoa(int(from))+"-")
	}
	// Headers that do not come are a road that does not work.
	headers := time.AfterFunc(roadStall, cancel)
	resp, err := roadClient(road, 0).Do(req)
	headers.Stop()
	if err != nil {
		return from, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
		// The whole of it, asked for or not: from the start.
		from = 0
	case resp.StatusCode == http.StatusPartialContent && from > 0:
	default:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return from, errStatus(resp.StatusCode)
	}
	if resp.ContentLength >= 0 && from+resp.ContentLength != size {
		return from, errors.New("not the length the site announced")
	}
	if err := f.Truncate(from); err != nil {
		return from, err
	}
	if _, err := f.Seek(from, io.SeekStart); err != nil {
		return from, err
	}
	pr := &progressReader{r: io.LimitReader(resp.Body, size-from+1)}
	stop, stalled := watchStall(rctx, cancel, pr)
	defer stop()
	stopSlow, slow := watchSlow(rctx, cancel, pr, judge)
	defer stopSlow()
	buf := make([]byte, 64<<10)
	n := from
	for {
		k, err := pr.Read(buf)
		if k > 0 {
			if _, werr := f.Write(buf[:k]); werr != nil {
				return n, werr
			}
			n += int64(k)
			progress(n)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			if stalled.Load() {
				return n, errors.New("stalled")
			}
			if slow.Load() {
				return n, errRoadSlow
			}
			return n, err
		}
	}
	if n != size {
		return min(n, size), errors.New("not the length the site announced")
	}
	return n, nil
}
