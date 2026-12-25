//go:build windows && (amd64 || arm64)

package main

// The system's own H.264 encoder (Media Foundation's, in software), for the
// screen host (screenhost_windows.go). Reached through COM by hand: the
// helper is built without cgo.
//
// It is part of every Windows 10 and 11. Windows Server has it only where
// the Media Foundation feature is installed, and the N editions only with
// the Media Feature Pack; without it the host is not offered
// (screen_windows.go) and the screen is a VNC server's, as before.
//
// Everything here is called on one thread, locked by its caller.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wshMfplat = windows.NewLazySystemDLL("mfplat.dll")
	wshOle32  = windows.NewLazySystemDLL("ole32.dll")

	wshMFStartup            = wshMfplat.NewProc("MFStartup")
	wshMFShutdown           = wshMfplat.NewProc("MFShutdown")
	wshMFCreateMediaType    = wshMfplat.NewProc("MFCreateMediaType")
	wshMFCreateSample       = wshMfplat.NewProc("MFCreateSample")
	wshMFCreateMemoryBuffer = wshMfplat.NewProc("MFCreateMemoryBuffer")
	wshCoInitializeEx       = wshOle32.NewProc("CoInitializeEx")
	wshCoUninitialize       = wshOle32.NewProc("CoUninitialize")
	wshCoCreateInstance     = wshOle32.NewProc("CoCreateInstance")
)

func wshGUID(a uint32, b, c uint16, d [8]byte) windows.GUID {
	return windows.GUID{Data1: a, Data2: b, Data3: c, Data4: d}
}

var (
	wshClsidH264Encoder = wshGUID(0x6ca50344, 0x051a, 0x4ded, [8]byte{0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35})
	wshIidTransform     = wshGUID(0xbf94c121, 0x5b05, 0x4e6f, [8]byte{0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d})
	wshIidCodecAPI      = wshGUID(0x901db4c7, 0x31ce, 0x41a2, [8]byte{0x85, 0xdc, 0x8f, 0xa0, 0xbf, 0x41, 0xb8, 0xda})

	wshMtMajorType   = wshGUID(0x48eba18e, 0xf8c9, 0x4687, [8]byte{0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f})
	wshMtSubtype     = wshGUID(0xf7e34c9a, 0x42e8, 0x4714, [8]byte{0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5})
	wshMtAvgBitrate  = wshGUID(0x20332624, 0xfb0d, 0x4d9e, [8]byte{0xbd, 0x0d, 0xcb, 0xf6, 0x78, 0x6c, 0x10, 0x2e})
	wshMtFrameSize   = wshGUID(0x1652c33d, 0xd6b2, 0x4012, [8]byte{0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d})
	wshMtFrameRate   = wshGUID(0xc459a2e8, 0x3d2c, 0x4e44, [8]byte{0xb1, 0x32, 0xfe, 0xe5, 0x15, 0x6c, 0x7b, 0xb0})
	wshMtPixelAspect = wshGUID(0xc6376a1e, 0x8d0a, 0x4027, [8]byte{0xbe, 0x45, 0x6d, 0x9a, 0x0a, 0xd3, 0x9b, 0xb6})
	wshMtInterlace   = wshGUID(0xe2724bb8, 0xe676, 0x4806, [8]byte{0xb4, 0xb2, 0xa8, 0xd6, 0xef, 0xb4, 0x4c, 0xcd})
	wshMtProfile     = wshGUID(0xad76a80b, 0x2d5c, 0x4e0b, [8]byte{0xb3, 0x75, 0x64, 0xe5, 0x20, 0x13, 0x70, 0x36})
	wshMtSeqHeader   = wshGUID(0x3c036de7, 0x3ad0, 0x4c9e, [8]byte{0x92, 0x16, 0xee, 0x6d, 0x6a, 0xc2, 0x1c, 0xb3})

	wshTypeVideo = wshGUID(0x73646976, 0x0000, 0x0010, [8]byte{0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71})
	wshFormatAVC = wshGUID(0x34363248, 0x0000, 0x0010, [8]byte{0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71})
	wshFormatNV  = wshGUID(0x3231564e, 0x0000, 0x0010, [8]byte{0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71})

	wshApiRateControl = wshGUID(0x1c0608e9, 0x370c, 0x4710, [8]byte{0x8a, 0x58, 0xcb, 0x61, 0x81, 0xc4, 0x24, 0x23})
	wshApiMeanBitRate = wshGUID(0xf7222374, 0x2144, 0x4815, [8]byte{0xb5, 0x50, 0xa3, 0x7f, 0x8e, 0x12, 0xee, 0x52})
	wshApiLowLatency  = wshGUID(0x9c27891a, 0xed7a, 0x40e1, [8]byte{0x88, 0xe8, 0xb2, 0x27, 0x27, 0xa0, 0x24, 0xee})
	wshApiForceKey    = wshGUID(0x398c1b98, 0x8353, 0x475a, [8]byte{0x9e, 0xf2, 0x8f, 0x26, 0x5d, 0x26, 0x03, 0x45})
	wshApiGOPSize     = wshGUID(0x95f31b26, 0x95a4, 0x41aa, [8]byte{0x93, 0x03, 0x24, 0x6a, 0x7f, 0xc6, 0xee, 0xf1})
	wshApiBPictures   = wshGUID(0x8d390aac, 0xdc5c, 0x4200, [8]byte{0xb5, 0x7f, 0x81, 0x4d, 0x04, 0xba, 0xba, 0xb2})
)

const (
	wshMfNeedMoreInput = 0xc00d6d72
	wshMfStreamChange  = 0xc00d6d61
	wshMfNotAccepting  = 0xc00d36b5
)

// wshCom is a COM object: a pointer to its table of methods.
type wshCom struct{ vtbl *[64]uintptr }

// call is one of its methods. What is passed as a pointer stays where it is
// until the method returns, as it does for a system call (uintptrescapes).
//
//go:uintptrescapes
func (o *wshCom) call(method int, args ...uintptr) uint32 {
	all := make([]uintptr, 0, 1+len(args))
	all = append(all, uintptr(unsafe.Pointer(o)))
	all = append(all, args...)
	r, _, _ := syscall.SyscallN(o.vtbl[method], all...)
	return uint32(r)
}

func (o *wshCom) release() {
	if o != nil {
		o.call(2)
	}
}

func wshFailed(hr uint32) bool { return int32(hr) < 0 }

func wshHr(what string, hr uint32) error {
	if !wshFailed(hr) {
		return nil
	}
	return fmt.Errorf("%s: 0x%08x", what, hr)
}

// The methods used, by their place in each interface's table.
const (
	wshAttrGetBlobSize = 14
	wshAttrGetBlob     = 15
	wshAttrSetUINT32   = 21
	wshAttrSetUINT64   = 22
	wshAttrSetGUID     = 24

	wshSampleGetTime     = 35
	wshSampleSetTime     = 36
	wshSampleSetDuration = 38
	wshSampleAddBuffer   = 42

	wshBufferLock      = 3
	wshBufferUnlock    = 4
	wshBufferSetLength = 6

	wshMftGetOutputStreamInfo  = 7
	wshMftGetOutputAvailable   = 14
	wshMftSetInputType         = 15
	wshMftSetOutputType        = 16
	wshMftGetOutputCurrentType = 18
	wshMftProcessMessage       = 23
	wshMftProcessInput         = 24
	wshMftProcessOutput        = 25

	wshCodecSetValue = 9
)

// wshEncoderFiles are the system's files the encoder is: without them there
// is none.
func wshEncoderFiles() bool {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return false
	}
	for _, name := range []string{"mfplat.dll", "mfh264enc.dll"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			return false
		}
	}
	return true
}

// wshMediaStart readies this thread for the encoder; wshMediaStop undoes it.
func wshMediaStart() error {
	if !wshEncoderFiles() {
		return errors.New("Media Foundation is not installed")
	}
	if err := wshMfplat.Load(); err != nil {
		return err
	}
	// Many threads to an apartment; already so is as good (1).
	if hr, _, _ := wshCoInitializeEx.Call(0, 0); wshFailed(uint32(hr)) {
		return wshHr("CoInitializeEx", uint32(hr))
	}
	// Version 2.112, without the sockets it does not need.
	if hr, _, _ := wshMFStartup.Call(0x00020070, 1); wshFailed(uint32(hr)) {
		wshCoUninitialize.Call()
		return wshHr("MFStartup", uint32(hr))
	}
	return nil
}

func wshMediaStop() {
	wshMFShutdown.Call()
	wshCoUninitialize.Call()
}

type wshEncoder struct {
	mft, api    *wshCom
	out         *wshCom // the sample the encoder writes into
	outBuffer   *wshCom
	outSize     int
	w, h, fps   int
	header      []byte // the parameter sets, until the stream has carried them
	started     bool
	outProvided bool
}

// wshEncoded is one picture out of the encoder, in Annex B, and the time of
// the picture it was made from.
type wshEncoded struct {
	data []byte
	at   time.Duration
}

// wshVariant is a VARIANT holding a number.
type wshVariant struct {
	vt    uint16
	_     [3]uint16
	value uint64
	_     uint64
}

func (e *wshEncoder) set(prop *windows.GUID, vt uint16, value uint64) uint32 {
	if e.api == nil {
		return 0x80004002
	}
	v := wshVariant{vt: vt, value: value}
	return e.api.call(wshCodecSetValue, uintptr(unsafe.Pointer(prop)), uintptr(unsafe.Pointer(&v)))
}

func wshMediaType(format *windows.GUID, w, h, fps int) (*wshCom, error) {
	var t *wshCom
	if hr, _, _ := wshMFCreateMediaType.Call(uintptr(unsafe.Pointer(&t))); wshFailed(uint32(hr)) || t == nil {
		return nil, wshHr("MFCreateMediaType", uint32(hr)|0x80000000)
	}
	hr := t.call(wshAttrSetGUID, uintptr(unsafe.Pointer(&wshMtMajorType)), uintptr(unsafe.Pointer(&wshTypeVideo)))
	hr |= t.call(wshAttrSetGUID, uintptr(unsafe.Pointer(&wshMtSubtype)), uintptr(unsafe.Pointer(format)))
	hr |= t.call(wshAttrSetUINT64, uintptr(unsafe.Pointer(&wshMtFrameSize)), uintptr(uint64(w)<<32|uint64(h)))
	hr |= t.call(wshAttrSetUINT64, uintptr(unsafe.Pointer(&wshMtFrameRate)), uintptr(uint64(fps)<<32|1))
	hr |= t.call(wshAttrSetUINT64, uintptr(unsafe.Pointer(&wshMtPixelAspect)), uintptr(uint64(1)<<32|1))
	hr |= t.call(wshAttrSetUINT32, uintptr(unsafe.Pointer(&wshMtInterlace)), 2) // progressive
	if wshFailed(hr) {
		t.release()
		return nil, wshHr("media type", hr)
	}
	return t, nil
}

// newWshEncoder is an encoder for pictures w by h (both even), fps a second,
// at rate bits a second to begin with: no pictures held back, none that
// lean on later ones, a key frame only when asked for.
func newWshEncoder(w, h, rate, fps int) (*wshEncoder, error) {
	e := &wshEncoder{w: w, h: h, fps: fps}
	hr, _, _ := wshCoCreateInstance.Call(uintptr(unsafe.Pointer(&wshClsidH264Encoder)), 0, 1,
		uintptr(unsafe.Pointer(&wshIidTransform)), uintptr(unsafe.Pointer(&e.mft)))
	if wshFailed(uint32(hr)) || e.mft == nil {
		e.mft = nil
		return nil, wshHr("no H.264 encoder", uint32(hr)|0x80000000)
	}
	if hr := e.mft.call(0, uintptr(unsafe.Pointer(&wshIidCodecAPI)), uintptr(unsafe.Pointer(&e.api))); wshFailed(hr) {
		e.api = nil
	}
	// Before the types: how it is to encode. A setting an older encoder
	// does not have is one it goes without.
	const vtBool, vtUI4 = 11, 19
	if wshFailed(e.set(&wshApiRateControl, vtUI4, 4)) { // low delay, variable
		e.set(&wshApiRateControl, vtUI4, 0) // constant
	}
	e.set(&wshApiMeanBitRate, vtUI4, uint64(rate))
	e.set(&wshApiLowLatency, vtBool, 0xffff)
	e.set(&wshApiBPictures, vtUI4, 0)
	e.set(&wshApiGOPSize, vtUI4, uint64(fps*3600))

	out, err := wshMediaType(&wshFormatAVC, w, h, fps)
	if err != nil {
		e.close()
		return nil, err
	}
	out.call(wshAttrSetUINT32, uintptr(unsafe.Pointer(&wshMtAvgBitrate)), uintptr(rate))
	out.call(wshAttrSetUINT32, uintptr(unsafe.Pointer(&wshMtProfile)), 77) // Main
	hr2 := e.mft.call(wshMftSetOutputType, 0, uintptr(unsafe.Pointer(out)), 0)
	out.release()
	if wshFailed(hr2) {
		e.close()
		return nil, wshHr("the encoder's output", hr2)
	}
	in, err := wshMediaType(&wshFormatNV, w, h, fps)
	if err != nil {
		e.close()
		return nil, err
	}
	hr2 = e.mft.call(wshMftSetInputType, 0, uintptr(unsafe.Pointer(in)), 0)
	in.release()
	if wshFailed(hr2) {
		e.close()
		return nil, wshHr("the encoder's input", hr2)
	}
	if err := e.outputReady(); err != nil {
		e.close()
		return nil, err
	}
	if hr := e.mft.call(wshMftProcessMessage, 0x10000000, 0); wshFailed(hr) { // streaming begins
		e.close()
		return nil, wshHr("the encoder's start", hr)
	}
	e.mft.call(wshMftProcessMessage, 0x10000003, 0) // the stream starts
	e.started = true
	return e, nil
}

// outputReady takes what the output type now says: the parameter sets, and
// whose samples the pictures come in, with one of this encoder's own large
// enough where they are the caller's. After the type is set, and again
// when the encoder changes it.
func (e *wshEncoder) outputReady() error {
	e.header = e.sequenceHeader()
	var info struct{ flags, size, alignment uint32 }
	if hr := e.mft.call(wshMftGetOutputStreamInfo, 0, uintptr(unsafe.Pointer(&info))); wshFailed(hr) {
		return wshHr("the encoder's output", hr)
	}
	// 0x100: the encoder brings its own samples.
	e.outProvided = info.flags&0x100 != 0
	size := max(int(info.size), e.w*e.h*2, 1<<16)
	if e.outProvided || (e.out != nil && e.outSize >= size) {
		return nil
	}
	e.out.release()
	e.outBuffer.release()
	e.out, e.outBuffer, e.outSize = nil, nil, 0
	var err error
	if e.out, e.outBuffer, err = wshNewSample(size); err != nil {
		return err
	}
	e.outSize = size
	return nil
}

// sequenceHeader is the stream's parameter sets as the output type has
// them, in Annex B, or nil.
func (e *wshEncoder) sequenceHeader() []byte {
	var t *wshCom
	if hr := e.mft.call(wshMftGetOutputCurrentType, 0, uintptr(unsafe.Pointer(&t))); wshFailed(hr) || t == nil {
		return nil
	}
	defer t.release()
	var n uint32
	if hr := t.call(wshAttrGetBlobSize, uintptr(unsafe.Pointer(&wshMtSeqHeader)), uintptr(unsafe.Pointer(&n))); wshFailed(hr) || n == 0 || n > 4096 {
		return nil
	}
	b := make([]byte, n)
	if hr := t.call(wshAttrGetBlob, uintptr(unsafe.Pointer(&wshMtSeqHeader)), uintptr(unsafe.Pointer(&b[0])), uintptr(n), 0); wshFailed(hr) {
		return nil
	}
	return b
}

// wshNewSample is a sample over one buffer of size bytes.
func wshNewSample(size int) (sample, buffer *wshCom, err error) {
	if hr, _, _ := wshMFCreateMemoryBuffer.Call(uintptr(size), uintptr(unsafe.Pointer(&buffer))); wshFailed(uint32(hr)) || buffer == nil {
		return nil, nil, wshHr("MFCreateMemoryBuffer", uint32(hr)|0x80000000)
	}
	if hr, _, _ := wshMFCreateSample.Call(uintptr(unsafe.Pointer(&sample))); wshFailed(uint32(hr)) || sample == nil {
		buffer.release()
		return nil, nil, wshHr("MFCreateSample", uint32(hr)|0x80000000)
	}
	if hr := sample.call(wshSampleAddBuffer, uintptr(unsafe.Pointer(buffer))); wshFailed(hr) {
		sample.release()
		buffer.release()
		return nil, nil, wshHr("AddBuffer", hr)
	}
	return sample, buffer, nil
}

func (e *wshEncoder) setBitrate(rate int) {
	e.set(&wshApiMeanBitRate, 19, uint64(rate))
}

// encode gives the encoder one NV12 picture taken at the time at, as a key
// frame where key is set, and returns what it has finished: this picture,
// as it holds none back.
func (e *wshEncoder) encode(nv12 []byte, at time.Duration, key bool) ([]wshEncoded, error) {
	if key {
		e.set(&wshApiForceKey, 19, 1)
	}
	sample, buffer, err := wshNewSample(len(nv12))
	if err != nil {
		return nil, err
	}
	defer sample.release()
	defer buffer.release()
	var p *byte
	if hr := buffer.call(wshBufferLock, uintptr(unsafe.Pointer(&p)), 0, 0); wshFailed(hr) || p == nil {
		return nil, wshHr("Lock", hr|0x80000000)
	}
	copy(unsafe.Slice(p, len(nv12)), nv12)
	buffer.call(wshBufferUnlock)
	buffer.call(wshBufferSetLength, uintptr(len(nv12)))
	sample.call(wshSampleSetTime, uintptr(at.Nanoseconds()/100))
	sample.call(wshSampleSetDuration, uintptr(10_000_000/e.fps))

	var out []wshEncoded
	hr := e.mft.call(wshMftProcessInput, 0, uintptr(unsafe.Pointer(sample)), 0)
	if hr == wshMfNotAccepting {
		// It has pictures to hand over first.
		if out, err = e.drain(out); err != nil {
			return nil, err
		}
		hr = e.mft.call(wshMftProcessInput, 0, uintptr(unsafe.Pointer(sample)), 0)
	}
	if wshFailed(hr) {
		return nil, wshHr("ProcessInput", hr)
	}
	return e.drain(out)
}

// drain takes every picture the encoder has finished.
func (e *wshEncoder) drain(out []wshEncoded) ([]wshEncoded, error) {
	for range 64 {
		var data struct {
			stream uint32
			sample *wshCom
			status uint32
			events *wshCom
		}
		if !e.outProvided {
			e.outBuffer.call(wshBufferSetLength, 0)
			data.sample = e.out
		}
		var status uint32
		hr := e.mft.call(wshMftProcessOutput, 0, 1, uintptr(unsafe.Pointer(&data)), uintptr(unsafe.Pointer(&status)))
		data.events.release()
		if hr == wshMfNeedMoreInput {
			return out, nil
		}
		if hr == wshMfStreamChange {
			// It wants its output type set again, as it now offers it.
			var t *wshCom
			if hr := e.mft.call(wshMftGetOutputAvailable, 0, 0, uintptr(unsafe.Pointer(&t))); wshFailed(hr) || t == nil {
				return out, wshHr("the encoder's new output", hr|0x80000000)
			}
			hr := e.mft.call(wshMftSetOutputType, 0, uintptr(unsafe.Pointer(t)), 0)
			t.release()
			if wshFailed(hr) {
				return out, wshHr("the encoder's new output", hr)
			}
			if err := e.outputReady(); err != nil {
				return out, err
			}
			continue
		}
		if wshFailed(hr) {
			return out, wshHr("ProcessOutput", hr)
		}
		if data.sample == nil {
			continue
		}
		got, err := wshSampleBytes(data.sample)
		if e.outProvided {
			data.sample.release()
		}
		if err != nil {
			return out, err
		}
		if len(got.data) == 0 {
			continue
		}
		if e.header != nil {
			// With the first picture, after its own: the first of each
			// kind is the one taken (wshPack), so these count only where
			// the stream does not carry them itself.
			got.data = append(append([]byte{}, got.data...), e.header...)
			e.header = nil
		}
		out = append(out, got)
	}
	return out, nil
}

// wshSampleBytes copies a sample's bytes and its time.
func wshSampleBytes(sample *wshCom) (wshEncoded, error) {
	var got wshEncoded
	var buffer *wshCom
	// ConvertToContiguousBuffer: one buffer, whatever it had.
	if hr := sample.call(41, uintptr(unsafe.Pointer(&buffer))); wshFailed(hr) || buffer == nil {
		return got, wshHr("the encoder's picture", hr|0x80000000)
	}
	defer buffer.release()
	var p *byte
	var most, n uint32
	if hr := buffer.call(wshBufferLock, uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(&most)), uintptr(unsafe.Pointer(&n))); wshFailed(hr) {
		return got, wshHr("Lock", hr)
	}
	if p != nil && n > 0 {
		got.data = append([]byte(nil), unsafe.Slice(p, n)...)
	}
	buffer.call(wshBufferUnlock)
	var at int64
	if hr := sample.call(wshSampleGetTime, uintptr(unsafe.Pointer(&at))); !wshFailed(hr) {
		got.at = time.Duration(at * 100)
	}
	return got, nil
}

func (e *wshEncoder) close() {
	if e.mft != nil && e.started {
		e.mft.call(wshMftProcessMessage, 0x10000002, 0) // the stream ends
		e.mft.call(wshMftProcessMessage, 0x10000001, 0) // streaming ends
	}
	e.out.release()
	e.outBuffer.release()
	e.api.release()
	e.mft.release()
	e.out, e.outBuffer, e.api, e.mft = nil, nil, nil, nil
}
