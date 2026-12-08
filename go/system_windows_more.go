//go:build windows

package main

// The readings system_windows.go left out while no Windows build was
// published: the interfaces' counters, the volumes besides the system one,
// the disks' throughput and the process count.
//
// These go through golang.org/x/sys/windows, whose DLLs are loaded from
// System32 and nowhere else (NewLazySystemDLL), so the reason
// system_windows.go gives for staying with kernel32 and ntdll does not
// stand in their way.

import (
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The same interfaces nics.go lists (net.Interfaces), each asked for its
// counters by index. Asking by index and not walking GetIfTable2 keeps out
// the filter and scheduler layers Windows stacks on every adapter: each of
// those repeats its adapter's counters, and a sum over the table counts
// every byte several times.
func winNet(s *System) {
	ifs, err := net.Interfaces()
	if err != nil {
		s.miss(mNetwork)
		return
	}
	var rx, tx, rxPk, txPk, rxErr, txErr, rxDrop, txDrop float64
	perRx := make(map[string]float64, 8)
	perTx := make(map[string]float64, 8)
	saw := false
	// Which interfaces the sum is over, so that one that did not answer this
	// time does not land its lifetime in a second when it answers again.
	var seen []string
	for _, it := range ifs {
		if it.Flags&net.FlagLoopback != 0 || it.Index <= 0 {
			continue
		}
		var row windows.MibIfRow2
		row.InterfaceIndex = uint32(it.Index)
		if windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row) != nil {
			continue
		}
		r, t := float64(row.InOctets), float64(row.OutOctets)
		rx += r
		tx += t
		perRx[it.Name], perTx[it.Name] = r, t
		seen = append(seen, strconv.Itoa(it.Index))
		rxPk += float64(row.InUcastPkts) + float64(row.InNUcastPkts)
		txPk += float64(row.OutUcastPkts) + float64(row.OutNUcastPkts)
		rxErr += float64(row.InErrors)
		txErr += float64(row.OutErrors)
		rxDrop += float64(row.InDiscards)
		txDrop += float64(row.OutDiscards)
		saw = true
	}
	if !saw {
		s.miss(mNetwork)
		return
	}
	s.NetRxPackets, s.NetTxPackets = fp(rxPk), fp(txPk)
	s.NetRxErrs, s.NetTxErrs = fp(rxErr), fp(txErr)
	s.NetRxDrops, s.NetTxDrops = fp(rxDrop), fp(txDrop)
	s.NetRxTotal, s.NetTxTotal = fp(rx), fp(tx)
	nicCounters(s, perRx, perTx)
	sort.Strings(seen)
	rxBps, txBps := netPrev.deltaOver(strings.Join(seen, ","), rx, tx, now())
	if rxBps == nil {
		// The first sample, or the set of interfaces changed.
		s.miss(mNetwork)
		return
	}
	s.NetRxBps, s.NetTxBps = rxBps, txBps
}

// How many process ids there are. The buffer grows until the answer does
// not fill it: a full buffer is how this call says there were more.
func winProcs(s *System) {
	for n := 1024; n <= 1<<16; n *= 4 {
		ids := make([]uint32, n)
		var got uint32
		if err := windows.EnumProcesses(ids, &got); err != nil {
			break
		}
		if c := int(got) / 4; c > 0 && c < n {
			s.Procs = fp(float64(c))
			return
		}
	}
	s.miss(mProcs)
}

// A disk that has stopped answering (a failing USB disk, an iSCSI target
// that went away) holds the call that asks it, and the readings must not
// wait with it. A probe runs aside, one at a time; past the wait its answer
// is given up, and no other is started until it comes back.
type slowProbe[T any] struct {
	mu   sync.Mutex
	busy bool
}

const winProbeWait = 2 * time.Second

func (p *slowProbe[T]) run(f func() (T, bool)) (T, bool) {
	var zero T
	p.mu.Lock()
	if p.busy {
		p.mu.Unlock()
		return zero, false
	}
	p.busy = true
	p.mu.Unlock()
	type answer struct {
		v  T
		ok bool
	}
	ch := make(chan answer, 1)
	go func() {
		v, ok := f()
		p.mu.Lock()
		p.busy = false
		p.mu.Unlock()
		ch <- answer{v, ok}
	}()
	t := time.NewTimer(winProbeWait)
	defer t.Stop()
	select {
	case a := <-ch:
		return a.v, a.ok
	case <-t.C:
		return zero, false
	}
}

// DISK_PERFORMANCE, what IOCTL_DISK_PERFORMANCE fills for one physical disk:
// bytes read and written since the counters began.
type winDiskPerformance struct {
	BytesRead           int64
	BytesWritten        int64
	ReadTime            int64
	WriteTime           int64
	IdleTime            int64
	ReadCount           uint32
	WriteCount          uint32
	QueueDepth          uint32
	SplitCount          uint32
	QueryTime           int64
	StorageDeviceNumber uint32
	StorageManagerName  [8]uint16
}

const (
	winIoctlDiskPerformance = 0x00070020
	// Physical disks are numbered from 0 with no promise of no gaps (a card
	// reader's empty slots hold numbers); this many are tried.
	winMaxDisks = 32
)

type winDiskSum struct {
	read, written float64
	key           string
}

var (
	winDiskProbe  slowProbe[winDiskSum]
	winMountProbe slowProbe[[]Mount]
)

// The physical disks' counters, summed, as linuxDiskIO sums the whole
// devices of /proc/diskstats. A disk is opened with no access asked for,
// which is all this request needs and what an account that is not an
// administrator is given. The set of disks goes into the differencer with
// the sum, so a disk that arrives does not land its lifetime in one second.
//
// Each request also asks the driver to keep counting. That ask is never
// given back (IOCTL_DISK_PERFORMANCE_OFF): giving it back between readings
// stops the counters, and on Windows Server 2022 every reading after the
// first then came back with none (tried 2026-12-08).
func winDiskIO(s *System) {
	sum, ok := winDiskProbe.run(scanWinDisks)
	if !ok {
		s.miss(mDiskIO)
		return
	}
	rBps, wBps := diskIOPrev.deltaOver(sum.key, sum.read, sum.written, now())
	if rBps == nil {
		s.miss(mDiskIO)
		return
	}
	s.DiskReadBps, s.DiskWriteBps = rBps, wBps
}

func scanWinDisks() (winDiskSum, bool) {
	var sum winDiskSum
	var seen []string
	for i := 0; i < winMaxDisks; i++ {
		p, err := windows.UTF16PtrFromString(`\\.\PhysicalDrive` + strconv.Itoa(i))
		if err != nil {
			continue
		}
		h, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			continue
		}
		var perf winDiskPerformance
		var got uint32
		err = windows.DeviceIoControl(h, winIoctlDiskPerformance, nil, 0,
			(*byte)(unsafe.Pointer(&perf)), uint32(unsafe.Sizeof(perf)), &got, nil)
		windows.CloseHandle(h)
		if err != nil || got < 16 || perf.BytesRead < 0 || perf.BytesWritten < 0 {
			continue
		}
		sum.read += float64(perf.BytesRead)
		sum.written += float64(perf.BytesWritten)
		seen = append(seen, strconv.Itoa(i))
	}
	if len(seen) == 0 {
		return sum, false
	}
	sum.key = strings.Join(seen, ",")
	return sum, true
}

func winMounts(s *System) {
	fillMounts(s, func() ([]Mount, bool) { return winMountProbe.run(scanWinMounts) })
}

// The volume behind a drive letter, as Windows names it. A letter made with
// SUBST has none, and two letters on one volume have the same.
func winVolumeName(root string) string {
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return ""
	}
	var buf [64]uint16
	if windows.GetVolumeNameForVolumeMountPoint(p, &buf[0], uint32(len(buf))) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:])
}

// The volumes with a drive letter besides the system one: fixed disks and
// removable ones. A network drive is left out (asking one that is not
// answering waits), as are optical drives, A: and B:, a letter that is not
// a volume of its own (SUBST) and a second letter on a volume already
// listed or on the system one. The bool is whether the letters could be
// read at all (see fillMounts).
func scanWinMounts() ([]Mount, bool) {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil, false
	}
	system := strings.ToUpper(winSystemRoot())
	listed := map[string]bool{}
	if v := winVolumeName(system); v != "" {
		listed[v] = true
	}
	var out []Mount
	for i := 2; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		if root == system {
			continue
		}
		p, err := windows.UTF16PtrFromString(root)
		if err != nil {
			continue
		}
		if t := windows.GetDriveType(p); t != windows.DRIVE_FIXED && t != windows.DRIVE_REMOVABLE {
			continue
		}
		vol := winVolumeName(root)
		if vol == "" || listed[vol] {
			continue
		}
		var avail, total, free uint64
		if windows.GetDiskFreeSpaceEx(p, &avail, &total, &free) != nil || total == 0 || avail > total {
			// No medium in it, or not ready.
			continue
		}
		listed[vol] = true
		// Under a quota the total is this account's share while the free
		// space is the whole volume's; then the account's own figures stand.
		if free > total {
			free = avail
		}
		used := float64(total) - float64(free)
		m := Mount{Path: root[:2], Total: fp(float64(total)), Used: fp(used)}
		if used+float64(avail) > 0 {
			m.UsedPercent = pct(used, used+float64(avail))
		}
		out = append(out, m)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Path < out[b].Path })
	return out, true
}
