package main

// Every GPU of a Windows machine, whoever made it: the system's own counters,
// the ones Task Manager draws its GPU pages from (gpu.go winGPUFold says how
// they are read). They come with the display driver model of Windows 10 1709
// and later; an older system has none and shows NVIDIA cards alone, by
// nvidia-smi.
//
// The models and the cards' own memory come from DXGI, asked once and again
// when an adapter not yet known shows up in the counters.
//
// Read on a goroutine of its own, every two seconds: the counters are one
// instance a program and engine, some hundreds on a busy desktop, and a
// reading that stalls must cost the GPU row and nothing else. Reading them
// does not wake a card that sleeps.

import (
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modPdh                       = windows.NewLazySystemDLL("pdh.dll")
	procPdhOpenQuery             = modPdh.NewProc("PdhOpenQueryW")
	procPdhAddEnglishCounter     = modPdh.NewProc("PdhAddEnglishCounterW")
	procPdhCollectQueryData      = modPdh.NewProc("PdhCollectQueryData")
	procPdhGetFormattedCounterAr = modPdh.NewProc("PdhGetFormattedCounterArrayW")
	procPdhCloseQuery            = modPdh.NewProc("PdhCloseQuery")
	modDxgi                      = windows.NewLazySystemDLL("dxgi.dll")
	procCreateDXGIFactory1       = modDxgi.NewProc("CreateDXGIFactory1")
)

const (
	pdhFmtDouble   = 0x00000200
	pdhFmtNoCap100 = 0x00008000
	pdhMoreData    = 0x800007D2

	winGPUEvery = 2 * time.Second
	winGPUStale = 15 * time.Second
	winGPUFirst = 3 * time.Second

	winGPUReopen   = 10 * time.Minute
	winGPUAdapters = 10 * time.Minute
)

var winGPUs struct {
	sync.Mutex
	list  []GPU
	at    time.Time
	first chan struct{} // closed when the first reading, or the lack of one, is in
}

// winCounterGPUs is the last reading, or nothing. The sampler never waits for
// it; a process that reads once waits for the first.
func winCounterGPUs() []GPU {
	winGPUs.Lock()
	first := winGPUs.first
	if first == nil {
		first = make(chan struct{})
		winGPUs.first = first
		go winGPULoop(first)
	}
	winGPUs.Unlock()
	sampler.Lock()
	sampling := sampler.on
	sampler.Unlock()
	if !sampling {
		select {
		case <-first:
		case <-time.After(winGPUFirst):
		}
	}
	winGPUs.Lock()
	defer winGPUs.Unlock()
	if time.Since(winGPUs.at) > winGPUStale {
		return nil
	}
	return append([]GPU(nil), winGPUs.list...)
}

func winGPULoop(first chan struct{}) {
	var once sync.Once
	tell := func() { once.Do(func() { close(first) }) }
	defer func() { _ = recover() }()
	defer tell()
	for {
		// No counters: an older Windows, or a driver still starting. Looked
		// for again, seldom.
		if q := winGPUOpen(); q != nil {
			winGPURead(q, tell)
			q.close()
		}
		tell()
		time.Sleep(winGPUReopen)
	}
}

// winGPURead reads until the query stops answering.
func winGPURead(q *winGPUQuery, tell func()) {
	var adapters []winAdapter
	var asked time.Time
	q.collect()
	time.Sleep(time.Second)
	for failed := 0; failed < 30; {
		if q.collect() {
			failed = 0
			engines, dedicated, shared := q.read()
			// The adapters are asked for again when the counters speak of one
			// not known, and now and then anyway: one taken away is not news
			// to the counters.
			since := time.Since(asked)
			if since > winGPUAdapters || (since > time.Minute && (adapters == nil || winGPUUnknown(adapters, engines, dedicated, shared))) {
				adapters, asked = winAdapters(), time.Now()
			}
			list := winGPUFold(engines, dedicated, shared, adapters)
			winGPUs.Lock()
			winGPUs.list, winGPUs.at = list, time.Now()
			winGPUs.Unlock()
		} else {
			failed++
		}
		tell()
		time.Sleep(winGPUEvery)
	}
}

type winGPUQuery struct {
	query                     uintptr
	engine, dedicated, shared uintptr
}

func winGPUOpen() *winGPUQuery {
	if procPdhOpenQuery.Find() != nil || procPdhAddEnglishCounter.Find() != nil ||
		procPdhCollectQueryData.Find() != nil || procPdhGetFormattedCounterAr.Find() != nil {
		return nil
	}
	q := &winGPUQuery{}
	if r, _, _ := procPdhOpenQuery.Call(0, 0, uintptr(unsafe.Pointer(&q.query))); r != 0 {
		return nil
	}
	add := func(path string) uintptr {
		p, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return 0
		}
		var c uintptr
		if r, _, _ := procPdhAddEnglishCounter.Call(q.query, uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&c))); r != 0 {
			return 0
		}
		return c
	}
	q.engine = add(`\GPU Engine(*)\Utilization Percentage`)
	q.dedicated = add(`\GPU Adapter Memory(*)\Dedicated Usage`)
	q.shared = add(`\GPU Adapter Memory(*)\Shared Usage`)
	if q.engine == 0 && q.dedicated == 0 {
		q.close()
		return nil
	}
	return q
}

func (q *winGPUQuery) close() { _, _, _ = procPdhCloseQuery.Call(q.query) }

func (q *winGPUQuery) collect() bool {
	r, _, _ := procPdhCollectQueryData.Call(q.query)
	return r == 0
}

func (q *winGPUQuery) read() (engines, dedicated, shared map[string]float64) {
	return pdhArray(q.engine), pdhArray(q.dedicated), pdhArray(q.shared)
}

// PDH_FMT_COUNTERVALUE_ITEM_W on a 64-bit Windows, the only kind this is built for.
type pdhItem struct {
	name   *uint16
	status uint32
	_      uint32
	value  float64
}

// pdhArray is every instance of a wildcard counter, by its name; nil where the
// counter is not there or has no valid value to give. Instances of one name (two
// engines' worth of one program is one) are added up.
func pdhArray(counter uintptr) map[string]float64 {
	if counter == 0 {
		return nil
	}
	for try := 0; try < 2; try++ {
		var size, count uint32
		r, _, _ := procPdhGetFormattedCounterAr.Call(counter, pdhFmtDouble|pdhFmtNoCap100,
			uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&count)), 0)
		if uint32(r) != pdhMoreData || size == 0 || size > 16<<20 {
			return nil
		}
		// Words, so that the items in it are aligned as items are.
		buf := make([]uint64, (size+7)/8)
		r, _, _ = procPdhGetFormattedCounterAr.Call(counter, pdhFmtDouble|pdhFmtNoCap100,
			uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&buf[0])))
		if uint32(r) == pdhMoreData {
			continue // a program started between the two calls
		}
		if r != 0 || uintptr(count)*unsafe.Sizeof(pdhItem{}) > uintptr(len(buf))*8 {
			return nil
		}
		out := make(map[string]float64, count)
		for _, it := range unsafe.Slice((*pdhItem)(unsafe.Pointer(&buf[0])), count) {
			// 0 is valid data, 1 new data.
			if it.status > 1 || it.name == nil {
				continue
			}
			out[windows.UTF16PtrToString(it.name)] += it.value
		}
		if len(out) == 0 {
			return nil // instances, and not one of them with a value: not "idle"
		}
		return out
	}
	return nil
}

// DXGI_ADAPTER_DESC1.
type dxgiDesc1 struct {
	Description           [128]uint16
	VendorID              uint32
	DeviceID              uint32
	SubSysID              uint32
	Revision              uint32
	DedicatedVideoMemory  uintptr
	DedicatedSystemMemory uintptr
	SharedSystemMemory    uintptr
	LuidLow               uint32
	LuidHigh              int32
	Flags                 uint32
}

// winAdapters asks DXGI which display adapters there are: IDXGIFactory1's
// EnumAdapters1 (the factory's method 12) and each adapter's GetDesc1 (its
// method 10), called as the screen host calls its objects (wshCom).
func winAdapters() []winAdapter {
	if procCreateDXGIFactory1.Find() != nil {
		return nil
	}
	iid := windows.GUID{Data1: 0x770aae78, Data2: 0xf26f, Data3: 0x4dba, Data4: [8]byte{0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87}}
	var factory *wshCom
	if hr, _, _ := procCreateDXGIFactory1.Call(uintptr(unsafe.Pointer(&iid)), uintptr(unsafe.Pointer(&factory))); int32(hr) < 0 || factory == nil {
		return nil
	}
	defer factory.release()
	var list []winAdapter
	for i := 0; i < 2*maxGPUs; i++ {
		var ad *wshCom
		if hr := factory.call(12, uintptr(i), uintptr(unsafe.Pointer(&ad))); wshFailed(hr) || ad == nil {
			break
		}
		var d dxgiDesc1
		hr := ad.call(10, uintptr(unsafe.Pointer(&d)))
		ad.release()
		if wshFailed(hr) {
			continue
		}
		list = append(list, winAdapter{
			LUID:      winLUID(uint32(d.LuidHigh), d.LuidLow),
			Name:      windows.UTF16ToString(d.Description[:]),
			Vendor:    d.VendorID,
			Dedicated: float64(d.DedicatedVideoMemory),
			Software:  d.Flags&2 != 0,
		})
	}
	return list
}
