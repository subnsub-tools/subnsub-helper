//go:build linux || windows

package main

// The NVIDIA half of gpu.go: nvidia-smi, looked for, run and read on a goroutine
// of its own. A driver that hangs, or a PATH on a file server that is away,
// costs the GPU row and nothing else.
//
// Three ways of running it, by what the card is in:
//
//	a server's or a desktop's, which never sleeps   one nvidia-smi that prints a
//	    row a second for as long as this process lives: starting one costs 30 ms
//	    of processor time, its next row next to nothing (measured on an L4).
//	a laptop's, which the kernel powers off when idle (runtime PM)   asked twice
//	    a minute and only while it is on: a question wakes it, and a row a second
//	    would keep it on and drain the battery. Off, it is 0% and no more. Where
//	    one card is off and another on, only the one that is on is asked.
//	Windows   asked every ten seconds, and not on battery, for the same reason:
//	    Windows does not say whether the card sleeps.
//
// One child at a time whatever happens. One that is stuck in the driver cannot
// be killed; it is waited for, the row goes stale, and no second one is started.

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"sort"
	"sync"
	"time"
)

const (
	smiStale     = 15 * time.Second // a streamed row not renewed for this long is not the present
	smiRunMax    = 15 * time.Second // one question
	smiLook      = 10 * time.Minute // how often to look for a driver that was not there
	smiRetryMin  = 30 * time.Second
	smiRetryMax  = 10 * time.Minute
	smiFirst     = 3 * time.Second  // how long a reading taken once waits for the first answer
	smiEveryIdle = 30 * time.Second // runtime PM
	smiEveryWin  = 10 * time.Second
)

// A stream that says nothing for this long is ended. A test shortens it.
var smiSilent = 30 * time.Second

type smiRow struct {
	gpu   GPU
	until time.Time
}

var smi struct {
	sync.Mutex
	rows  map[int]smiRow
	first chan struct{} // closed when the first answer, or the lack of one, is in
}

// nvidiaGPUs is what the last answer said, or nothing. The sampler never waits
// for it; a process that reads once, or on request, waits for the first answer.
func nvidiaGPUs() []GPU {
	if onAndroid() {
		return nil
	}
	smi.Lock()
	first := smi.first
	if first == nil {
		first = make(chan struct{})
		smi.first = first
		go smiLoop(first)
	}
	smi.Unlock()
	sampler.Lock()
	sampling := sampler.on
	sampler.Unlock()
	if !sampling {
		select {
		case <-first:
		case <-time.After(smiFirst):
		}
	}
	return smiRows(time.Now())
}

func smiRows(at time.Time) []GPU {
	smi.Lock()
	defer smi.Unlock()
	var idx []int
	for i, r := range smi.rows {
		if at.Before(r.until) {
			idx = append(idx, i)
		}
	}
	sort.Ints(idx)
	if len(idx) > maxGPUs {
		idx = idx[:maxGPUs]
	}
	var out []GPU
	for _, i := range idx {
		out = append(out, smi.rows[i].gpu)
	}
	return out
}

func smiTake(line string, keep time.Duration) (int, bool) {
	i, g, ok := parseSMILine(line)
	if !ok {
		return 0, false
	}
	smi.Lock()
	defer smi.Unlock()
	if smi.rows == nil {
		smi.rows = map[int]smiRow{}
	}
	smi.rows[i] = smiRow{g, time.Now().Add(keep)}
	return i, true
}

// smiRest says 0% of every GPU seen before and not among those just heard: they
// are powered off.
func smiRest(heard map[int]bool, keep time.Duration) {
	smi.Lock()
	defer smi.Unlock()
	for i, r := range smi.rows {
		if !heard[i] {
			smi.rows[i] = smiRow{GPU{Name: r.gpu.Name, MemTotal: r.gpu.MemTotal, Percent: fp(0)}, time.Now().Add(keep)}
		}
	}
}

func smiLoop(first chan struct{}) {
	var once sync.Once
	tell := func() { once.Do(func() { close(first) }) }
	defer func() { _ = recover() }()
	defer tell()
	retry := smiRetryMin
	for {
		next := smiLook
		if bin := nvidiaSMI(); bin != "" {
			ok := true
			switch state, ids := smiState(); state {
			case smiAwake:
				began := time.Now()
				smiStream(bin, tell)
				ok, next = time.Since(began) > time.Minute, time.Second
			case smiAsks:
				next = smiEvery
				ok = smiAsk(bin, ids, next*2+smiRunMax)
			case smiAsleep:
				next = smiEvery
				smiRest(nil, next*2)
			case smiLeave:
				next = smiEvery
			}
			if ok {
				retry = smiRetryMin
			} else {
				next = retry
				retry = min(retry*2, smiRetryMax)
			}
		}
		tell()
		time.Sleep(next)
	}
}

// smiEnv: what nvidia-smi needs to find its library and no more. The relay's
// token is in this process's environment on some machines.
func smiEnv() []string {
	env := []string{"LC_ALL=C"}
	for _, k := range []string{"PATH", "LD_LIBRARY_PATH", "SystemRoot", "SystemDrive", "ProgramFiles", "TEMP"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// smiAsk asks once: about every card, or about the ones in ids (by PCI address,
// which goes to nvidia-smi and nowhere else) while the others are powered off.
func smiAsk(bin string, ids []string, keep time.Duration) bool {
	if ids == nil {
		_, ok := smiOnce(bin, "", keep)
		return ok
	}
	heard, all := map[int]bool{}, true
	for _, id := range ids {
		got, ok := smiOnce(bin, id, keep)
		all = all && ok
		for i := range got {
			heard[i] = true
		}
	}
	if all {
		smiRest(heard, keep)
	}
	return all
}

func smiOnce(bin, id string, keep time.Duration) (map[int]bool, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), smiRunMax)
	defer cancel()
	args := []string{"--query-gpu=" + smiFields, "--format=csv,noheader,nounits"}
	if id != "" {
		args = append(args, "--id="+id)
	}
	cmd := toolCommand(ctx, bin, args...)
	cmd.Env = smiEnv()
	cmd.WaitDelay = 2 * time.Second
	smiHide(cmd)
	var out bytes.Buffer
	lim := &limitedWriter{w: &out, n: 64 << 10}
	cmd.Stdout = lim
	if err := cmd.Run(); err != nil || lim.over {
		return nil, false
	}
	heard := map[int]bool{}
	smiRead(&out, keep, func(i int) { heard[i] = true })
	return heard, len(heard) > 0
}

func smiRead(r io.Reader, keep time.Duration, heard func(int)) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1024), 4096)
	for sc.Scan() {
		if i, ok := smiTake(sc.Text(), keep); ok {
			heard(i)
		}
	}
}

// smiStream returns when its child has ended: by itself, or because it had said
// nothing for half a minute. This process gone, the child's next row meets a
// closed pipe, which ends it.
func smiStream(bin string, first func()) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := toolCommand(ctx, bin, "--query-gpu="+smiFields, "--format=csv,noheader,nounits", "--loop=1")
	cmd.Env = smiEnv()
	smiHide(cmd)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	if err := cmd.Start(); err != nil {
		return
	}
	// The pipe is closed as well: nvidia-smi may be a script of somebody's, and
	// what it started holds the other end open after it is killed.
	quiet := time.AfterFunc(smiSilent, func() {
		cancel()
		_ = out.Close()
	})
	defer quiet.Stop()
	smiRead(out, smiStale, func(int) {
		quiet.Reset(smiSilent)
		first()
	})
	cancel()
	_ = cmd.Wait()
}

const (
	smiAwake  = iota // stream it
	smiAsks          // ask now and then
	smiAsleep        // powered off: do not wake it
	smiLeave         // not now
)

// The driver's own tool, by full path first. PATH is looked along last, for a
// machine that keeps it elsewhere (Colab's is in /opt/bin, NixOS's in its own
// tree), and usableBinary refuses one that anybody may write.
func nvidiaSMI() string {
	for _, p := range smiFixed() {
		if usableBinary(p) {
			return p
		}
	}
	if p := smiOnPath(); p != "" && usableBinary(p) {
		return p
	}
	return ""
}
