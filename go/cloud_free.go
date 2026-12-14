package main

/* ── nothing a card reads is charged for ──

   What the cloud cards ask of the providers costs their owner nothing: an
   API that is charged for by the request is not used at all (AWS's Cost
   Explorer, CloudWatch's GetMetricData, S3's own lists), and what is free
   only so many times a month is counted here and stopped at a tenth of that.

     aws   CloudWatch's other requests     1,000,000 a month free
     aly   CloudMonitor's metric requests  1,000,000
     az    platform metric queries         1,000,000
     gcp   time series returned            1,000,000
     oci   data points retrieved           1,000,000,000: counted by the
           request, each a day of one instance (some thousands at most)

   A tenth, as the owner's other tools draw on the same allowance, and what
   they have used of it cannot be read; and as a provider's month may begin
   at another hour than UTC's. All of a provider's keys are counted together.
   The cards ask for some thousands a month.

   The count is kept in cloud-free.json (0600), a month each, ahead of what
   has been used: a start finds it no lower than it was, and so does a clock
   that was put forward and back. Where it cannot be read or written, what it
   counts is not asked for. */

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

const (
	cloudFreeFile = "cloud-free.json"
	// cloudFreeStep: how far ahead the file is written.
	cloudFreeStep = 500
	// cloudFreeMonths: the months kept, the latest.
	cloudFreeMonths = 4
)

// cloudFreeMost: what is asked of each in a month, at most.
var cloudFreeMost = map[string]int64{"aws": 100_000, "aly": 100_000, "az": 100_000, "gcp": 100_000, "oci": 100_000}

// cloudFreeCount: by month, what was used of each provider's.
type cloudFreeCount map[string]map[string]int64

type cloudFreeKept struct {
	V      int            `json:"v"`
	Months cloudFreeCount `json:"months"`
}

// cloudFree: used is what has been asked, kept what the file says (path:
// which, as the tests have one each; empty until it has been read).
var cloudFree = struct {
	sync.Mutex
	path       string
	used, kept cloudFreeCount
}{}

// cloudFreeNow is the time the month is told by, which the tests fix;
// cloudFreeFiled is false in those that are not about the file, so that none
// writes to the home of whoever runs them.
var (
	cloudFreeNow   = time.Now
	cloudFreeFiled = true
)

// cloudFreeOpen reads the file, once; false where it is there and cannot be
// read. Called with cloudFree held, as are the two below.
func cloudFreeOpen() bool {
	f := &cloudFree
	path := filepath.Join(configDir(), cloudFreeFile)
	if f.path == path {
		return true
	}
	k := cloudFreeKept{}
	if cloudFreeFiled {
		b, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false
		}
		if err == nil && (json.Unmarshal(b, &k) != nil || k.V != 1) {
			return false
		}
	}
	f.path, f.used, f.kept = path, cloudFreeCount{}, cloudFreeCount{}
	for m, u := range k.Months {
		f.used[m], f.kept[m] = maps.Clone(u), maps.Clone(u)
	}
	return true
}

// cloudFreeAhead writes down that p's are used up to n and a step further,
// where the file does not say as much yet; false where it cannot.
func cloudFreeAhead(month, p string, n int64) bool {
	f := &cloudFree
	if n <= f.kept[month][p] {
		return true
	}
	next := cloudFreeCount{}
	for _, m := range slices.Sorted(maps.Keys(f.kept)) {
		next[m] = maps.Clone(f.kept[m])
	}
	if next[month] == nil {
		next[month] = map[string]int64{}
	}
	next[month][p] = n + cloudFreeStep
	for _, m := range slices.Sorted(maps.Keys(next)) {
		if len(next) > cloudFreeMonths && m != month {
			delete(next, m)
		}
	}
	if cloudFreeFiled {
		b, err := json.Marshal(cloudFreeKept{V: 1, Months: next})
		if err != nil || os.MkdirAll(configDir(), 0o700) != nil || writeFileAtomic(f.path, b) != nil {
			return false
		}
		os.Chmod(f.path, 0o600)
	}
	f.kept = next
	return true
}

func cloudFreeUse(month, p string, n int64) {
	if cloudFree.used[month] == nil {
		cloudFree.used[month] = map[string]int64{}
	}
	cloudFree.used[month][p] += n
}

func cloudFreeMonth() string { return cloudFreeNow().UTC().Format("2006-01") }

// cloudFreeTake counts n more of p's free requests, before they are sent;
// false, and nothing counted, where the month has no more of them to give or
// they cannot be counted.
func cloudFreeTake(p string, n int64) bool {
	most, metered := cloudFreeMost[p]
	if !metered {
		return true
	}
	cloudFree.Lock()
	defer cloudFree.Unlock()
	month := cloudFreeMonth()
	if !cloudFreeOpen() {
		return false
	}
	now := cloudFree.used[month][p] + n
	if now > most || !cloudFreeAhead(month, p, now) {
		return false
	}
	cloudFreeUse(month, p, n)
	return true
}

// cloudFreeAdd counts n more that an answer turned out to have had, whether
// or not there was room for them.
func cloudFreeAdd(p string, n int64) {
	cloudFree.Lock()
	defer cloudFree.Unlock()
	if month := cloudFreeMonth(); n > 0 && cloudFreeOpen() {
		cloudFreeUse(month, p, n)
		cloudFreeAhead(month, p, cloudFree.used[month][p])
	}
}

// cloudFreeOut: the answer where the month's are used up.
func cloudFreeOut() map[string]any { return cloudFail("free-used") }
