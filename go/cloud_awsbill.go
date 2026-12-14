package main

/* ── AWS's bill, read once for every browser ──

   Cost Explorer charges USD 0.01 for each request, and a reading of the bill
   is one request, or up to five for an account with many services
   (cloud_aws.go awsCosts). A browser keeps what it has read, but cannot know
   what another has. So the helper keeps each account's bill as well, and
   answers with it until it is 12 hours old or the month (UTC, as AWS bills)
   has turned: however many browsers ask, and whichever of the account's keys
   they ask with, the account is read at most once in that time.

   Two that ask at once are one reading: the second waits for the first. A
   reading once begun is carried to its end though the page that asked has
   gone, as it is charged for all the same. One that failed after AWS had
   answered a request of it, and so charged for it, is told again for as long
   as a bill is: what the card says it may cost a month holds whatever goes
   wrong. One that failed before that cost nothing, and may be tried again at
   once.

   Kept under the account's mark and the mark of the key it was read with,
   here and in cloud-bills.json (0600) beside the keys, where the next start
   finds it, and dropped when that key is replaced or removed. A file that
   cannot be written costs no more: what is kept here is answered with. */

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	awsBillsFile = "cloud-bills.json"
	// awsBillFor: how long a bill is answered with before it is read again.
	awsBillFor = 12 * time.Hour
	// awsBillRead: how long one reading may take.
	awsBillRead = 80 * time.Second
)

// awsHeld is one account's bill as it is kept: Out is the answer, whole.
type awsHeld struct {
	Owner string         `json:"owner"`
	Key   string         `json:"key"`
	At    int64          `json:"at"`
	Out   map[string]any `json:"out"`
}

type awsHeldFile struct {
	V     int       `json:"v"`
	Bills []awsHeld `json:"bills"`
}

// awsBills is what is kept, read from its file once (path: which, as the
// tests have one each); awsBillGates holds one place for each account, taken
// while its bill is looked up and read.
var (
	awsBills = struct {
		sync.Mutex
		path string
		list []awsHeld
	}{}
	awsBillGates = struct {
		sync.Mutex
		by map[string]chan struct{}
	}{by: map[string]chan struct{}{}}
)

func awsBillsPath() string { return filepath.Join(configDir(), awsBillsFile) }

// awsBillsKeep leaves, of the bills kept and those added, the ones read with
// a key that is among keys, and writes them down if that changed anything or
// something was added. Called with awsBills held.
func awsBillsKeep(keys []cloudKey, add ...awsHeld) []awsHeld {
	if p := awsBillsPath(); awsBills.path != p {
		awsBills.path, awsBills.list = p, nil
		var f awsHeldFile
		if b, err := os.ReadFile(p); err == nil && json.Unmarshal(b, &f) == nil && f.V == 1 {
			awsBills.list = f.Bills
		}
	}
	have := map[string]bool{}
	for _, k := range keys {
		if k.P != "aws" {
			continue
		}
		if clean, _, why := awsCheck(k.F); why == "" {
			have[cloudKeyMark(cloudKey{P: k.P, F: clean})] = true
		}
	}
	// an account's newest takes the place of what it had
	next, seen := []awsHeld{}, map[string]bool{}
	for _, l := range [][]awsHeld{add, awsBills.list} {
		for _, e := range l {
			if have[e.Key] && e.Owner != "" && e.Out != nil && !seen[e.Owner] {
				seen[e.Owner] = true
				next = append(next, e)
			}
		}
	}
	changed := len(add) > 0 || len(next) != len(awsBills.list)
	awsBills.list = next
	if changed {
		awsBillsSave(next)
	}
	return next
}

// awsBillsSave writes them down, as far as it can.
func awsBillsSave(list []awsHeld) {
	if len(list) == 0 {
		os.Remove(awsBillsPath())
		return
	}
	b, err := json.Marshal(awsHeldFile{V: 1, Bills: list})
	if err != nil || os.MkdirAll(configDir(), 0o700) != nil {
		return
	}
	// The temporary file is made 0600 (os.CreateTemp), and the rename keeps it so.
	if writeFileAtomic(awsBillsPath(), b) == nil {
		os.Chmod(awsBillsPath(), 0o600)
	}
}

// awsBillsPrune drops the bills read with a key that is not among keys.
func awsBillsPrune(keys []cloudKey) {
	awsBills.Lock()
	defer awsBills.Unlock()
	awsBillsKeep(keys)
}

// awsBillCopy: an answer is changed on its way out (cloudPlainZero), so what
// is kept is never the one that is answered with.
func awsBillCopy(m map[string]any) map[string]any {
	b, err := json.Marshal(m)
	var c map[string]any
	if err != nil || json.Unmarshal(b, &c) != nil {
		return nil
	}
	return c
}

// awsBillHeld is the answer kept for an account, if it is still good.
func awsBillHeld(owner string, now time.Time) map[string]any {
	awsBills.Lock()
	defer awsBills.Unlock()
	for _, e := range awsBillsKeep(loadCloudKeys()) {
		if e.Owner != owner {
			continue
		}
		at, d := time.Unix(e.At, 0).UTC(), now.UTC()
		if now.Sub(at).Abs() < awsBillFor && at.Year() == d.Year() && at.Month() == d.Month() {
			return awsBillCopy(e.Out)
		}
	}
	return nil
}

// awsBillHold keeps an answer read with key, unless that key has been
// replaced or removed while AWS was being asked.
func awsBillHold(owner, key string, now time.Time, out map[string]any) {
	awsBills.Lock()
	defer awsBills.Unlock()
	awsBillsKeep(loadCloudKeys(), awsHeld{Owner: owner, Key: key, At: now.Unix(), Out: awsBillCopy(out)})
}

// awsBillGate takes an account's place; false when the request ended first.
func awsBillGate(ctx context.Context, owner string) (func(), bool) {
	awsBillGates.Lock()
	g := awsBillGates.by[owner]
	if g == nil {
		g = make(chan struct{}, 1)
		awsBillGates.by[owner] = g
	}
	awsBillGates.Unlock()
	select {
	case g <- struct{}{}:
		return func() { <-g }, true
	case <-ctx.Done():
		return nil, false
	}
}

// { ok, captured_at, year, month, owner, bill } or, where the key may not
// read it or the account has no cost data yet, { ok, …, bill_error }. A key
// AWS does not take, or no answer, is a refusal. Whose the key is is asked
// first, which costs nothing: not names the accounts whose bill the card has,
// and a key of one of them reads nothing, as it would be counted twice
// ({ ok, …, same: true }). captured_at is when it was read from AWS, which
// for a bill kept here is not now.
func awsBill(ctx context.Context, k cloudKey, not []string, now time.Time) map[string]any {
	x := awsAt(ctx, awsKeyOf(k), "us-east-1", now, awsCallMS)
	owner, f := awsWhose(x)
	if f != nil && f["error"] == "rate-limited" {
		cloudPause(ctx, x.wait)
		owner, f = awsWhose(x)
	}
	if f != nil {
		return f
	}
	d := now.UTC()
	out := map[string]any{"ok": true, "captured_at": now.Unix(), "year": d.Year(), "month": int(d.Month()), "owner": owner}
	for _, n := range not {
		if n == owner {
			out["same"] = true
			return out
		}
	}
	leave, ok := awsBillGate(ctx, owner)
	if !ok {
		return cloudFail("busy")
	}
	defer leave()
	if held := awsBillHeld(owner, now); held != nil {
		return held
	}
	cx, cancel := context.WithTimeout(context.WithoutCancel(ctx), awsBillRead)
	defer cancel()
	x.ctx = cx
	bill, fail, paid := awsCosts(x)
	switch {
	case fail == nil:
		out["bill"] = bill
	case fail["error"] == "no-access" || fail["error"] == "not-open" || fail["error"] == "refused":
		out["bill_error"] = fail["error"]
	default:
		out = fail
	}
	if paid > 0 {
		awsBillHold(owner, cloudKeyMark(k), now, out)
	}
	return out
}
