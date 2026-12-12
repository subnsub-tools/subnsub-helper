package main

// A linked Shelf file can arrive before or after its copy in History, also
// when the primary moves. Both stores keep immutable files. Give one file
// both names so either store can still drop its name, charge its own quota
// and serve its readers independently. On a disk without hard links both
// copies stay. No member's claim about an ID or a digest can publish bytes.

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

var hostShareCh = make(chan struct{}, 1)
var hostSharePending struct {
	sync.Mutex
	sizes map[int64]bool
}

func hostShareKick(size int64) {
	hostSharePending.Lock()
	defer hostSharePending.Unlock()
	if hostSharePending.sizes == nil {
		hostSharePending.sizes = make(map[int64]bool)
	}
	if len(hostSharePending.sizes) < hostMaxItems {
		hostSharePending.sizes[size] = true
	}
	select {
	case hostShareCh <- struct{}{}:
	default:
	}
}

// Once for files from earlier versions, then in batches off the upload path.
func runHostShare(ctx context.Context) {
	hostShareRound(ctx, nil)
	for {
		select {
		case <-ctx.Done():
			return
		case <-hostShareCh:
			if !sleepCtx(ctx, time.Second) {
				return
			}
		}
		hostSharePending.Lock()
		sizes := hostSharePending.sizes
		hostSharePending.sizes = nil
		hostSharePending.Unlock()
		if len(sizes) != 0 {
			hostShareRound(ctx, sizes)
		}
	}
}

func hostShareRound(ctx context.Context, sizes map[int64]bool) {
	if hostOff() || !primaryIsPrimary() {
		return
	}
	hostState.Lock()
	hostSweepLocked()
	list := hostLoadLocked()
	hostState.Unlock()
	parts := make(map[int64][]string)
	for _, it := range list {
		// At the pending limit some sizes may have gone unrecorded.
		if sizes == nil || len(sizes) == hostMaxItems || sizes[it.Size] {
			parts[it.Size] = nil
		}
	}
	if len(parts) == 0 {
		return
	}
	harchState.Lock()
	if harchLoadLocked() {
		for id, m := range harchState.items {
			for n, p := range m.Parts {
				if _, ok := parts[p.Size]; ok && p.Have && p.Kind == "file" {
					parts[p.Size] = append(parts[p.Size], harchPartFile(harchState.dir, id, n))
				}
			}
		}
	}
	harchState.Unlock()
	// Prefer the same part every time when several copies are identical.
	for _, paths := range parts {
		sort.Strings(paths)
	}
	var a, b [64 << 10]byte
	for _, it := range list {
		if len(parts[it.Size]) == 0 {
			continue
		}
		path := filepath.Join(hostDir(), it.Token)
		fi, err := os.Lstat(path)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() != it.Size {
			continue
		}
		for _, part := range parts[it.Size] {
			if ctx.Err() != nil {
				return
			}
			pi, err := os.Lstat(part)
			if err != nil || !pi.Mode().IsRegular() || pi.Size() != it.Size {
				continue
			}
			if os.SameFile(fi, pi) || hostShareEqual(ctx, path, part, it.Size, a[:], b[:]) {
				break
			}
		}
	}
}

// Compare all bytes with neither store locked. Hold the handles until the
// names are checked again: a replacement cannot reuse either file's identity.
func hostShareEqual(ctx context.Context, path, part string, size int64, a, b []byte) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	p, err := os.Open(part)
	if err != nil {
		return false
	}
	defer p.Close()
	for left := size; left > 0; {
		n := min(left, int64(len(a)))
		if ctx.Err() != nil {
			return false
		}
		if _, err := io.ReadFull(f, a[:n]); err != nil {
			return false
		}
		if _, err := io.ReadFull(p, b[:n]); err != nil || !bytes.Equal(a[:n], b[:n]) {
			return false
		}
		left -= n
	}
	hostState.Lock()
	defer hostState.Unlock()
	harchState.Lock()
	defer harchState.Unlock()
	for _, file := range []*os.File{f, p} {
		current, err := os.Lstat(file.Name())
		opened, statErr := file.Stat()
		if err != nil || statErr != nil || !current.Mode().IsRegular() || !os.SameFile(current, opened) || current.Size() != size {
			return false
		}
	}
	// Windows cannot rename open files. Never unlink the destination first.
	f.Close()
	p.Close()
	tmp := filepath.Join(filepath.Dir(path), ".part-share-"+filepath.Base(path))
	if os.Link(part, tmp) == nil {
		// A rename onto the very same file can succeed and leave both names.
		renameOver(tmp, path)
		os.Remove(tmp)
	}
	return true
}
