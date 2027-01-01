//go:build linux

package main

// Running Android's dumpsys for androidsys.go's two readings. One process
// each, a few times a minute at most, and only on Android: on anything else
// neither function starts anything.

import (
	"context"
	"os/exec"
	"sync"
	"time"
)

const (
	androidDumpTimeout  = 4 * time.Second
	androidDumpMax      = 256 << 10
	androidBatteryEvery = 30 * time.Second // between readings of the battery
	// The platform's own program, by its full path: a helper started as root
	// does not run whatever is called dumpsys earlier on its PATH.
	androidDumpsys = "/system/bin/dumpsys"
)

// androidDump runs `dumpsys SERVICE [ARGS]` and returns what it printed. An app's
// sandbox (Termux) may not ask these services, and then there is nothing to
// read and nothing is said.
func androidDump(service string, args ...string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), androidDumpTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, androidDumpsys, append([]string{service}, args...)...)
	cmd.WaitDelay = time.Second
	// Kept as it arrives and no further (capWriter, console.go): a printout
	// of any length costs no more than the cap.
	out := &capWriter{max: androidDumpMax}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil || out.buf.Len() == 0 {
		return "", false
	}
	return out.buf.String(), true
}

var androidThermal struct {
	sync.Mutex
	seq    uint64 // readings started
	from   uint64 // the reading status came from
	status int
	known  bool
}

// androidTemps is the thermal service's sensors, and remembers the status
// that came with them. Nothing where the service did not answer, and the
// caller reads the kernel's zones instead; the status is then unknown, not
// the last one heard. Of two readings under way at once, the one that
// started later is the one remembered.
func androidTemps() []Temp {
	androidThermal.Lock()
	androidThermal.seq++
	mine := androidThermal.seq
	androidThermal.Unlock()
	var temps []Temp
	status, known := 0, false
	if out, ok := androidDump("thermalservice"); ok {
		var parsed bool
		temps, status, parsed = parseThermalService(out)
		known = parsed && status >= 0
	}
	androidThermal.Lock()
	if mine > androidThermal.from {
		androidThermal.from, androidThermal.status, androidThermal.known = mine, status, known
	}
	androidThermal.Unlock()
	return temps
}

// The device's throttling status as of the last reading of its sensors.
func androidThermalStatus() (int, bool) {
	androidThermal.Lock()
	defer androidThermal.Unlock()
	return androidThermal.status, androidThermal.known
}

var androidBatt struct {
	sync.Mutex
	at   time.Time
	done bool
	b    *Battery
}

// androidBattery is the battery, read at most every androidBatteryEvery.
// One reading at a time: a second caller waits for the first one's answer
// and takes it.
func androidBattery() *Battery {
	androidBatt.Lock()
	defer androidBatt.Unlock()
	if androidBatt.done && time.Since(androidBatt.at) < paceBatteryEvery() {
		return androidBatt.b
	}
	var b *Battery
	if out, ok := androidDump("battery"); ok {
		b = parseBattery(out)
	}
	androidBatt.at, androidBatt.done, androidBatt.b = time.Now(), true, b
	// What the pace of the heavier readings is chosen from (phonepace.go).
	paceBattery(b)
	return b
}

// linuxAndroid fills what only Android has, after the temperatures are read.
func linuxAndroid(s *System) {
	if !onAndroid() {
		return
	}
	if st, ok := androidThermalStatus(); ok {
		s.ThermalStatus = &st
	}
	if b := androidBattery(); b != nil {
		c := *b
		s.Battery = &c
	}
	// Replaced whole each minute and never changed after, so it is shared.
	s.Phone = phoneCurrent()
	s.PhonePace, s.PhonePaceUntil = paceWord()
}
