package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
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
