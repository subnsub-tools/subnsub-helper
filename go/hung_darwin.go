//go:build darwin

package main

// hung_darwin.go — which of this account's apps the window server finds not
// answering: Activity Monitor's "Not Responding" (user 2026-12-01: how do I
// see what is not responding on each machine).
//
// The window server keeps that judgment itself: an app that leaves the
// events sent to it waiting is marked, and CGSEventIsAppUnresponsive reads
// the mark for an app's process serial number (GetProcessForPID turns a pid
// into one; a program with no place in the window server has none and is
// passed over). Both are calls into Apple's private or deprecated surface,
// through purego, with a connection to the window server opened for them,
// so the helper never makes them itself: it runs itself as `hung <pid>…`
// (procs_darwin.go procsHung), as it does for the sensors (mactemps.go says
// why), and a child that crashes, hangs or finds no window server costs
// this one mark and nothing else.

const appServicesLib = "/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices"

// ProcessSerialNumber (MacTypes.h): two UInt32, high then low.
type macPSN struct{ hi, lo uint32 }

func localHung(pids []int) []int {
	out := []int{}
	lib, ok := openLib(appServicesLib)
	if !ok {
		return out
	}
	var (
		conn   func() int32
		forPID func(int32, *macPSN) int32
		unresp func(int32, *macPSN) uint8
	)
	if !bindSym(lib, "CGSMainConnectionID", &conn) || !bindSym(lib, "GetProcessForPID", &forPID) || !bindSym(lib, "CGSEventIsAppUnresponsive", &unresp) {
		return out
	}
	// No window server to connect to (a login with no desktop): nothing to ask.
	cid := conn()
	if cid == 0 {
		return out
	}
	for _, pid := range pids {
		var p macPSN
		if forPID(int32(pid), &p) != 0 {
			continue
		}
		if unresp(cid, &p) != 0 {
			out = append(out, pid)
		}
	}
	return out
}
