//go:build windows

package main

// The Ports view and the Task Manager (ports.go, procs.go) on Windows.
//
// WHAT IS READ. Every program from one question to the system
// (NtQuerySystemInformation, which asks for no right over any of them):
// its id, its parent's, its name, when it started, the processor time it
// has used, its threads, its memory, and the bytes it has read and written.
// Whose it is from its token, and for a program of this helper's own
// account its path and command line. Another account's is named and
// weighed and no more, as everywhere (ports_linux.go). The listening TCP
// ports and the program holding each from GetExtendedTcpTable.
//
// WHAT IS NOT. A program's folder (it is in the program's own memory and
// nowhere else), whether it is answering, and what started it (a service,
// an app from the Start menu): every program of this account is a plain
// one. Ending a program is TerminateProcess, with or without force: there
// is no signal to ask it first.

import (
	"context"
	"errors"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapiPorts           = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapiPorts.NewProc("GetExtendedTcpTable")
)

const (
	winTCPTableOwnerPidListener = 3
	// A FILETIME counts from 1601; this many of its 100 ns steps to 1970.
	winEpochDelta = 116444736000000000
	// How long one reading of every program answers the small questions
	// asked many at a time (a parent's id, a parent's name).
	winProcsFresh = time.Second
)

func portsSupported() bool { return true }

type winProc struct {
	pid, ppid int
	name      string
	create    int64 // FILETIME
	cpu       int64 // 100 ns of processor time, user and kernel
	threads   int
	rss       int64
	io        uint64
}

func (r winProc) since() int64 {
	if r.create <= winEpochDelta {
		return 0
	}
	return (r.create - winEpochDelta) / 1e7
}

// winAllProcs is every program now, by id. The idle process (id 0) is not one.
func winAllProcs() map[int]winProc {
	size := uint32(1 << 20)
	for try := 0; try < 6; try++ {
		buf := make([]byte, size)
		var need uint32
		err := windows.NtQuerySystemInformation(windows.SystemProcessInformation, unsafe.Pointer(&buf[0]), size, &need)
		if err == windows.STATUS_INFO_LENGTH_MISMATCH || err == windows.STATUS_BUFFER_TOO_SMALL {
			if need > size {
				size = need
			}
			size += size / 4
			continue
		}
		if err != nil {
			return nil
		}
		out := map[int]winProc{}
		for off := uintptr(0); off+unsafe.Sizeof(windows.SYSTEM_PROCESS_INFORMATION{}) <= uintptr(len(buf)); {
			p := (*windows.SYSTEM_PROCESS_INFORMATION)(unsafe.Pointer(&buf[off]))
			if pid := int(p.UniqueProcessID); pid > 0 {
				out[pid] = winProc{
					pid: pid, ppid: int(p.InheritedFromUniqueProcessID), name: p.ImageName.String(),
					create: p.CreateTime, cpu: p.UserTime + p.KernelTime, threads: int(p.NumberOfThreads),
					rss: int64(p.WorkingSetSize), io: uint64(p.ReadTransferCount) + uint64(p.WriteTransferCount),
				}
			}
			if p.NextEntryOffset == 0 {
				break
			}
			off += uintptr(p.NextEntryOffset)
		}
		runtime.KeepAlive(buf)
		return out
	}
	return nil
}

var winProcsCache struct {
	sync.Mutex
	at  time.Time
	all map[int]winProc
}

// winProcsRecent answers from a reading no older than winProcsFresh, and
// from a new one where that reading does not know pid (a program started
// since).
func winProcsRecent(pid int) map[int]winProc {
	winProcsCache.Lock()
	defer winProcsCache.Unlock()
	_, known := winProcsCache.all[pid]
	if winProcsCache.all == nil || !known || time.Since(winProcsCache.at) > winProcsFresh {
		winProcsCache.all, winProcsCache.at = winAllProcs(), time.Now()
	}
	return winProcsCache.all
}

// winProgName is a program's name as the list shows it: without its .exe.
func winProgName(image string) string {
	if len(image) > 4 && strings.EqualFold(image[len(image)-4:], ".exe") {
		return image[:len(image)-4]
	}
	return image
}

var winSelf struct {
	once sync.Once
	sid  string
}

func winSelfSID() string {
	winSelf.once.Do(func() {
		if tu, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && tu.User.Sid != nil {
			winSelf.sid = tu.User.Sid.String()
		}
	})
	return winSelf.sid
}

var winAccounts sync.Map // SID → the account's name

type winOwner struct {
	sid, user string
	own       bool
	exe, cmd  string
}

// winLook is whose a program is, and for this account's own its path and,
// asked for more, its command line. ok is false where it may not be asked
// (a protected program, another account's seen without the right to).
//
// create is when the program the caller means started: an id is handed out
// again once its program has ended, and a program found at the id with
// another start is not the one meant, and is not looked at.
func winLook(pid int, create int64, more bool) (o winOwner, ok bool) {
	if pid <= 0 || int64(pid) > math.MaxUint32 {
		return o, false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return o, false
	}
	defer windows.CloseHandle(h)
	if at, ok := winCreated(h); !ok || at != create {
		return o, false
	}
	return winLookHandle(h, more)
}

// winCreated is when the program behind a handle started, as a FILETIME.
func winCreated(h windows.Handle) (int64, bool) {
	var c, e, k, u windows.Filetime
	if windows.GetProcessTimes(h, &c, &e, &k, &u) != nil {
		return 0, false
	}
	return int64(c.HighDateTime)<<32 | int64(c.LowDateTime), true
}

func winLookHandle(h windows.Handle, more bool) (o winOwner, ok bool) {
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return o, false
	}
	tu, err := tok.GetTokenUser()
	if err != nil || tu.User.Sid == nil {
		tok.Close()
		return o, false
	}
	o.sid = tu.User.Sid.String()
	if v, hit := winAccounts.Load(o.sid); hit {
		o.user = v.(string)
	} else {
		o.user = o.sid
		if acct, _, _, err := tu.User.Sid.LookupAccount(""); err == nil && acct != "" {
			o.user = acct
		}
		winAccounts.Store(o.sid, o.user)
	}
	tok.Close()
	o.own = o.sid != "" && o.sid == winSelfSID()
	if !o.own {
		return o, true
	}
	// A path may be longer than the old 260: as long as Windows lets one be.
	for _, size := range []int{1024, 32768} {
		buf := make([]uint16, size)
		n := uint32(len(buf))
		err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n)
		if err == nil {
			o.exe = windows.UTF16ToString(buf[:n])
			break
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			break
		}
	}
	if more {
		o.cmd = winCommandLine(h)
	}
	return o, true
}

// winCommandLine is a program's command line as it was started with
// (Windows 8.1 and later), or "".
func winCommandLine(h windows.Handle) string {
	size := uint32(4096)
	for try := 0; try < 3; try++ {
		buf := make([]byte, size)
		var need uint32
		err := windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), size, &need)
		if err == windows.STATUS_INFO_LENGTH_MISMATCH || err == windows.STATUS_BUFFER_TOO_SMALL || err == windows.STATUS_BUFFER_OVERFLOW {
			if need <= size {
				need = size * 2
			}
			size = need
			continue
		}
		if err != nil {
			return ""
		}
		us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
		// The words follow the header in this same buffer, and are read
		// from it by their place and length: anything else is not an
		// answer to read.
		start := uintptr(unsafe.Pointer(us.Buffer))
		base := uintptr(unsafe.Pointer(&buf[0]))
		if us.Buffer == nil || start < base || us.Length%2 != 0 || start+uintptr(us.Length) > base+uintptr(len(buf)) {
			return ""
		}
		off := int(start - base)
		words := make([]uint16, int(us.Length)/2)
		for i := range words {
			words[i] = uint16(buf[off+2*i]) | uint16(buf[off+2*i+1])<<8
		}
		return windows.UTF16ToString(words)
	}
	return ""
}

// winInto fills a row from the reading r of its program. False where the
// program is another account's or may not be asked: the caller decides
// what such a one is shown as.
func winInto(p *portProc, r winProc, all map[int]winProc, more bool) bool {
	p.PPID = r.ppid
	p.Start = strconv.FormatInt(r.create, 10)
	p.Since = r.since()
	p.RSS = r.rss
	p.Name = winProgName(r.name)
	p.past = cleanProcessName(p.Name)
	o, ok := winLook(r.pid, r.create, more)
	p.Own, p.User = ok && o.own, o.user
	if !p.Own {
		return false
	}
	p.Exe, p.Cmd = o.exe, o.cmd
	// A parent that started before its child is the parent; an id handed
	// out again to a later program is not.
	if par, hit := all[r.ppid]; hit && par.create <= r.create {
		p.Parent = winProgName(par.name)
	}
	p.Kind = "proc"
	return true
}

// winListeners is the listening TCP ports, by the id of the program
// holding each. False where neither table could be read.
func winListeners() (map[int][]portAddr, bool) {
	if procGetExtendedTcpTable.Find() != nil {
		return nil, false
	}
	out := map[int][]portAddr{}
	read := false
	for _, af := range []uintptr{windows.AF_INET, windows.AF_INET6} {
		size := uint32(16 << 10)
		for try := 0; try < 5; try++ {
			buf := make([]byte, size)
			r, _, _ := syscall.SyscallN(procGetExtendedTcpTable.Addr(),
				uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, af, winTCPTableOwnerPidListener, 0)
			if r == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
				size += size / 2
				continue
			}
			if r != 0 || len(buf) < 4 {
				break
			}
			read = true
			n := int(*(*uint32)(unsafe.Pointer(&buf[0])))
			row, addrAt, addrLen, portAt, pidAt := 24, 4, 4, 8, 20
			if af == windows.AF_INET6 {
				row, addrAt, addrLen, portAt, pidAt = 56, 0, 16, 20, 52
			}
			for i := 0; i < n && 4+(i+1)*row <= len(buf); i++ {
				b := buf[4+i*row : 4+(i+1)*row]
				// The port is in network order in the low half of its field.
				port := int(b[portAt])<<8 | int(b[portAt+1])
				pid := int(*(*uint32)(unsafe.Pointer(&b[pidAt])))
				if port < 1 {
					continue
				}
				out[pid] = append(out[pid], portAddr{P: port, A: net.IP(b[addrAt : addrAt+addrLen]).String()})
			}
			break
		}
	}
	return out, read
}

func portsScan(ctx context.Context) ([]portProc, string) {
	held, ok := winListeners()
	if !ok {
		return nil, "unreadable"
	}
	all := winAllProcs()
	if all == nil {
		return nil, "unreadable"
	}
	others := map[string]*portProc{}
	var order []*portProc
	for pid, ports := range held {
		r, hit := all[pid]
		p := &portProc{PID: pid, Ports: ports}
		if hit && winInto(p, r, all, true) {
			order = append(order, p)
			continue
		}
		// Another account's programs are not looked into: their ports join
		// that account's row. One that may not be asked whose it is is the
		// system's.
		who := p.User
		if who == "" {
			who = "SYSTEM"
		}
		row := others[who]
		if row == nil {
			row = &portProc{Key: "u:" + who, Kind: "other", Name: who, User: who}
			others[who] = row
			order = append(order, row)
		}
		row.Ports = append(row.Ports, ports...)
	}
	out := make([]portProc, 0, len(order))
	for _, p := range order {
		out = append(out, *p)
	}
	return out, ""
}

// portsProcNow is the program at pid as it is now, for ports-end's check.
func portsProcNow(pid int) (portProc, bool) {
	p := portProc{PID: pid}
	if pid <= 0 || int64(pid) > math.MaxUint32 {
		return p, false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return p, false
	}
	defer windows.CloseHandle(h)
	// A program that has ended stays to be asked while anybody holds it
	// open, as this does: ended is not there.
	if ev, _ := windows.WaitForSingleObject(h, 0); ev == windows.WAIT_OBJECT_0 {
		return p, false
	}
	at, ok := winCreated(h)
	if !ok {
		return p, false
	}
	p.Start = strconv.FormatInt(at, 10)
	o, ok := winLookHandle(h, false)
	p.Own, p.User, p.Exe = ok && o.own, o.user, o.exe
	// Its path is what the guards go by (ports.go portsGuard): one whose
	// path could not be read is not this helper's to end.
	if p.Own && p.Exe == "" {
		p.Own = false
	}
	p.Name = winProgName(filepath.Base(o.exe))
	p.Kind = "sys"
	if p.Own {
		p.Kind = "proc"
	}
	return p, true
}

func portsPPID(pid int) int {
	all := winProcsRecent(pid)
	r, ok := all[pid]
	if !ok {
		return 0
	}
	// An id handed out again to a later program is not the parent.
	if par, hit := all[r.ppid]; !hit || par.create > r.create {
		return 0
	}
	return r.ppid
}

func portsIconData(path string) (string, []byte, bool) { return portsIconFile(path) }

// portsPin holds the program open from before it is checked until it is
// ended: an id is not handed out again while a handle to its program is
// held, so what is ended is what was checked.
type portsPin struct{ h windows.Handle }

func portsPinOpen(pid int) (*portsPin, error) {
	if pid <= 0 || int64(pid) > math.MaxUint32 {
		return nil, errPortsGone
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			// There, and not this account's to end: said at the signal.
			return &portsPin{}, nil
		}
		return nil, err
	}
	return &portsPin{h: h}, nil
}

func (k *portsPin) exact() bool { return k.h != 0 }

func (k *portsPin) signal(bool) error {
	if k.h == 0 {
		return os.ErrPermission
	}
	err := windows.TerminateProcess(k.h, 1)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		// Refused to a program that has ended already, too.
		if ev, _ := windows.WaitForSingleObject(k.h, 0); ev == windows.WAIT_OBJECT_0 {
			return errPortsGone
		}
		return os.ErrPermission
	}
	return err
}

func (k *portsPin) close() {
	if k.h != 0 {
		windows.CloseHandle(k.h)
		k.h = 0
	}
}

func portsOpenRegular(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errNotRegular
	}
	return f, nil
}

/* ── the Task Manager's readings (procs.go) ──────────────────────────── */

// procsTicks: every program's processor time so far, in 100 ns, with its
// threads. Windows tells no state worth a word here: a program is there
// or it is not.
func procsTicks(context.Context) map[int]taskRead {
	out := map[int]taskRead{}
	for pid, r := range winAllProcs() {
		out[pid] = taskRead{ticks: uint64(r.cpu), cpuSec: float64(r.cpu) / 1e7, state: 'R', threads: r.threads}
	}
	return out
}

// procsIO: each program's bytes read and written so far: files, and what
// else it reads and writes through the system (pipes, sockets), which
// Windows counts together.
func procsIO() map[int]uint64 {
	out := map[int]uint64{}
	for pid, r := range winAllProcs() {
		out[pid] = r.io
	}
	return out
}

func procsCPU(ctx context.Context, before map[int]taskRead, over time.Duration) (map[int]float64, map[int]taskRead) {
	out := map[int]float64{}
	now := procsTicks(ctx)
	sec := over.Seconds()
	if sec <= 0 {
		return out, now
	}
	for pid, t := range now {
		was, ok := before[pid]
		if !ok || t.ticks < was.ticks {
			continue
		}
		out[pid] = float64(t.ticks-was.ticks) / 1e7 / sec * 100
	}
	return out, now
}

// procsHung: not asked here.
func procsHung(context.Context, []portProc) (map[int]bool, bool) { return nil, false }

// procsRest: the programs that hold no port (those in have are listed).
func procsRest(ctx context.Context, have map[int]bool) []portProc {
	all := winAllProcs()
	out := make([]portProc, 0, len(all))
	for pid, r := range all {
		if ctx.Err() != nil {
			break
		}
		if have[pid] {
			continue
		}
		p := portProc{PID: pid, Ports: []portAddr{}}
		if !winInto(&p, r, all, true) {
			// Another account's: named and weighed, not looked into.
			p.Kind, p.Cwd, p.Exe, p.Cmd = "sys", "", "", ""
		}
		out = append(out, p)
	}
	return out
}

/* ── the programs' past (prochist.go) ────────────────────────────────── */

func procHistAvailable() bool { return winReady(procGetSystemTimes) }

// procsCores: how many processors the shares here are shares of.
func procsCores() int { return runtime.NumCPU() }

// procOwnIs: the program a list read at p's pid is the one the sweep counted.
func procOwnIs(start float64, p *portProc) bool {
	return p.Since == int64(start/procUserHZ)
}

// readProcTicks: every program's processor time so far and the processors'
// own, in hundredths of a second as the history counts. uptime is the wall
// clock, as on macOS: a program's start is told by the same clock.
func readProcTicks() (procs map[int]procRead, total, busy, uptime float64, ok bool) {
	if !winReady(procGetSystemTimes) {
		return nil, 0, 0, 0, false
	}
	var idle, kernel, user syscall.Filetime
	r, _, _ := syscall.SyscallN(procGetSystemTimes.Addr(),
		uintptr(unsafe.Pointer(&idle)),
		uintptr(unsafe.Pointer(&kernel)),
		uintptr(unsafe.Pointer(&user)))
	if r == 0 {
		return nil, 0, 0, 0, false
	}
	// The kernel's figure includes the idle time (system_windows.go).
	total = (filetimeF(kernel) + filetimeF(user)) / 1e5
	busy = total - filetimeF(idle)/1e5
	all := winAllProcs()
	if len(all) == 0 || total <= 0 {
		return nil, 0, 0, 0, false
	}
	procs = make(map[int]procRead, len(all))
	for pid, p := range all {
		procs[pid] = procRead{start: float64(p.since()) * procUserHZ, ticks: float64(p.cpu) / 1e5, name: cleanProcessName(winProgName(p.name))}
	}
	return procs, total, busy, float64(time.Now().Unix()), true
}
