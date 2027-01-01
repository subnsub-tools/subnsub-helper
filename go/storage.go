package main

// storage.go — the Storage Manager (the Manager's Storage side in index.html,
// storage-app.js): what fills each volume of this machine, and what of it
// can be cleared (the user, 2026-12-02: there is a task manager, so there
// should be a storage manager too, and clearing needs the helper's part).
//
// WHAT IS READ. storage-volumes lists the filesystems that are disks, each
// with its size and what may still be written. storage-scan walks one of
// them (or any folder) once, on request, and keeps what it found in memory:
// the folders largest first, a few levels of them (a folder too small to
// matter keeps no list of its own), the largest files, how much each kind
// of content takes (stCat), and the size of each thing that can be cleared
// (storageItems). Sizes are what the files take on the disk (their blocks),
// a file with several names counted once; other filesystems mounted inside
// are left out. Nothing is written to disk and nothing is read on a timer.
// storage-status answers from that: the scan's progress, and one folder's
// list. storage-stop ends a walk.
//
// WHAT IS CLEARED. storage-clean takes the id of one of storageItems and
// nothing else (it answers at once and works beside the command channel;
// storage-cleaned says how it went): the page never names a path or a command to run. Each id
// is a fixed place of this account (its Trash, a package manager's
// downloads, a compiler's cache) whose contents are removed, or a fixed
// request to Docker (images no container uses, the build cache). A place
// that is a link, or that resolves outside where it is expected, is left
// alone, and so is anything in it that is another filesystem. What this account may not remove is listed with can false and the
// command an administrator would run. A file or folder from the lists goes
// to the Trash as Files puts one there (storage-trash, fileswrite.go), if it
// is still what the scan saw.
//
// WHO MAY: the console's grant, as Files is (runFilesCommand).

import (
	"context"
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	storageKids     = 60               // children kept of a folder, largest first
	storageTop      = 100              // largest files kept
	storageThinMin  = int64(8 << 20)   // a folder under this keeps no list
	storageThinDiv  = 20000            // …or under this share of what the volume holds
	storageScanTime = 30 * time.Minute // a walk gives up here, with what it has
	storageKept     = 6                // finished scans remembered
	storageKeptFor  = 12 * time.Hour
	storageOpenWait = 3 * time.Second // a folder that does not open by then is left: the system may be waiting for a person
	storageWaitsMax = 12              // …and after this many the walk ends with what it has
	storageQuietGap = 2 * time.Millisecond
	storageStale    = 24 * time.Hour // a kept scan this old is made again in the background
	storageTick     = 30 * time.Minute
	storageLinksMax = 1 << 21
	storageDepthMax = 512 // folders inside folders: each holds a file open while its own are read
	storageDockerDf = 30 * time.Second
	storageDockerRm = 5 * time.Minute
	storageCleanMax = 10 * time.Minute
	storageBatch    = 1024     // entries read of a folder at a time
	storageTopBytes = 64 << 10 // the largest files' paths in one answer
)

// The kinds of content, in the order the page draws them.
const (
	stOther = iota
	stSys
	stApps
	stDev
	stCtr
	stDocs
	stMovies
	stPhotos
	stMusic
	stCache
	stLogs
	stTrash
	stCats
)

var stCatNames = [stCats]string{"other", "sys", "apps", "dev", "ctr", "docs", "movies", "photos", "music", "cache", "logs", "trash"}

type stNode struct {
	Name     string
	Size     int64
	Items    int64
	Mod      int64
	Dir      bool
	Denied   bool
	Guard    bool // not opened: the system would ask a person for permission
	Private  bool // not opened: a Photos or Music library (private.go)
	Thin     bool
	Kids     []*stNode
	RestN    int
	RestSize int64
}

type stFile struct {
	Path string `json:"p"`
	Size int64  `json:"s"`
	Mod  int64  `json:"m"`
}

// storageItem is one thing that can be cleared.
type storageItem struct {
	ID string `json:"id"`
	// Size: bytes it takes now (-1: not measured, it lies outside the scan).
	Size int64 `json:"size"`
	// Path: where it is, for the places; none for Docker's.
	Path string `json:"path,omitempty"`
	// Can: this helper may clear it; Why: "root" where it may not.
	Can bool   `json:"can"`
	Why string `json:"why,omitempty"`
	// Cmd: the command that does the same by hand.
	Cmd string `json:"cmd"`

	dirs  []string // folders whose contents go
	globs []string // …or only the files matching these, in dirs[0]
	root  bool
	dock  string // "images" or "build"
	trash string // the Trash as freedesktop.org lays it out: files/ and info/ go together
}

type stScan struct {
	root   string
	start  time.Time
	end    time.Time
	state  string // running, done, stopped, failed
	cancel context.CancelFunc

	bytes  atomic.Int64
	files  atomic.Int64
	denied atomic.Int64
	curMu  sync.Mutex
	cur    string
	// What the walk has so far, for whoever asks while it runs (curMu).
	liveRows []storageRow
	liveCats [stCats]int64

	quiet   bool // made in the background: slowly, and shown only once it is whole
	gaveUp  bool // too many folders did not open: the walk ended early
	dev     uint64
	devOK   bool
	guard   map[string]bool
	guarded []string
	waits   int

	// Written by the walk alone until state leaves running.
	tree  *stNode
	cats  [stCats]int64
	top   []stFile
	topLo int64
	items []storageItem
	watch map[string]int
	links map[[2]uint64]struct{}
	devs  map[uint64]bool
	skip  map[string]bool
	exact map[string]uint8
	thin  int64
	total uint64
	free  uint64
}

var storageScans = struct {
	sync.Mutex
	m map[string]*stScan
	// quiet: the background's scan, which takes the place of what is kept only once it is whole.
	quiet *stScan
	tried map[string]time.Time
}{m: map[string]*stScan{}, tried: map[string]time.Time{}}

type storageVolume struct {
	Path  string `json:"path"`
	Total uint64 `json:"total"`
	Free  uint64 `json:"free"`
	// Scan: running, done, stopped or failed where one was asked for; At: when it ended.
	Scan string `json:"scan,omitempty"`
	At   int64  `json:"at,omitempty"`
}

type storageRow struct {
	Name   string `json:"n"`
	Size   int64  `json:"s"`
	Items  int64  `json:"c,omitempty"`
	Mod    int64  `json:"m,omitempty"`
	Dir    bool   `json:"d,omitempty"`
	Denied bool   `json:"x,omitempty"`
	// Guard: not opened, because the system would ask a person to allow it.
	Guard bool `json:"g,omitempty"`
	// Private: not opened, because it is a Photos or Music library.
	Private bool `json:"pv,omitempty"`
	// Open: it keeps a list of its own.
	Open bool `json:"o,omitempty"`
}

type storageStatus struct {
	// Live: the scan still runs, and rows and cats are what it has so far.
	// Guarded: the folders left unopened for want of a person's permission.
	Live    bool     `json:"live,omitempty"`
	Guarded []string `json:"guarded,omitempty"`
	V       int      `json:"v"`
	OS      string   `json:"os"`
	Home    string   `json:"home,omitempty"`
	Root    string   `json:"root"`
	State   string   `json:"state"`
	Start   int64    `json:"start,omitempty"`
	At      int64    `json:"at,omitempty"`
	Bytes   int64    `json:"bytes"`
	Files   int64    `json:"files"`
	// Denied: folders that could not be read.
	Denied int64  `json:"denied,omitempty"`
	Cur    string `json:"cur,omitempty"`
	Total  uint64 `json:"total,omitempty"`
	Free   uint64 `json:"free,omitempty"`
	// When the walk has ended: the folder asked for, the kinds, the largest files, what can be cleared.
	In       string           `json:"in,omitempty"`
	Size     int64            `json:"size,omitempty"`
	Items    int64            `json:"items,omitempty"`
	Rows     []storageRow     `json:"rows,omitempty"`
	RestN    int              `json:"restN,omitempty"`
	RestSize int64            `json:"restSize,omitempty"`
	Missing  bool             `json:"missing,omitempty"`
	Cats     map[string]int64 `json:"cats,omitempty"`
	Top      []stFile         `json:"top,omitempty"`
	Free2    []storageItem    `json:"clear,omitempty"`
}

func runStorageCommand(op string, arg filesArgs) (any, string) {
	if !storageSupported() {
		return nil, "unsupported"
	}
	storageBackground()
	switch op {
	case "storage-volumes":
		return map[string]any{"v": 1, "os": runtime.GOOS, "volumes": storageVolumeList(), "at": time.Now().Unix()}, ""
	case "storage-scan":
		return storageStart(arg.Path)
	case "storage-status":
		return storageRead(arg.Path, arg.In)
	case "storage-stop":
		root, code := storageRootArg(arg.Path)
		if code != "" {
			return nil, code
		}
		storageScans.Lock()
		if s := storageScans.m[root]; s != nil && s.state == "running" {
			s.cancel()
		}
		storageScans.Unlock()
		return map[string]any{}, ""
	case "storage-clean":
		return storageCleanStart(arg.ID)
	case "storage-cleaned":
		return storageCleanRead(arg.ID)
	case "storage-trash":
		return storageTrash(arg.Path, arg.M, arg.Mode)
	}
	return nil, "unknown-op"
}

func storageVolumeList() []storageVolume {
	out := storageVolumes()
	storageScans.Lock()
	for i := range out {
		if s := storageScans.m[out[i].Path]; s != nil {
			out[i].Scan = s.state
			if !s.end.IsZero() {
				out[i].At = s.end.Unix()
			}
		}
	}
	storageScans.Unlock()
	return out
}

// storageRootArg: an absolute folder, cleaned.
func storageRootArg(p string) (string, string) {
	if p == "" || !filepath.IsAbs(p) || strings.ContainsRune(p, 0) || len(p) > 4096 {
		return "", "bad-path"
	}
	p = filepath.Clean(p)
	if privatePath(p) {
		return "", "private"
	}
	return p, ""
}

func storageStart(raw string) (any, string) { return storageStartAs(raw, false) }

// storageSpaceOf is storageSpace, which a test replaces: how much the
// volume holds decides which folders keep a list of their own.
var storageSpaceOf = storageSpace

func storageStartAs(raw string, quiet bool) (any, string) {
	storageBackground()
	root, code := storageRootArg(raw)
	if code != "" {
		return nil, code
	}
	// Nor one a link leads into (private.go).
	if privateIn(root) {
		return nil, "private"
	}
	fi, err := os.Stat(root)
	if err != nil || !fi.IsDir() {
		return nil, "not-found"
	}
	storageScans.Lock()
	defer storageScans.Unlock()
	for _, s := range storageScans.m {
		if s.state == "running" {
			if s.root == root {
				return map[string]any{"root": root, "state": "running"}, ""
			}
			return nil, "busy"
		}
	}
	if q := storageScans.quiet; q != nil {
		if quiet {
			return nil, "busy"
		}
		// A person's scan does not wait for the background's.
		q.cancel()
	}
	if !quiet {
		storageForget(root)
	}
	limit := storageScanTime
	if quiet {
		limit *= 6
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	s := &stScan{root: root, start: time.Now(), state: "running", cancel: cancel, quiet: quiet}
	if t, f, ok := storageSpaceOf(root); ok {
		s.total, s.free = t, f
	}
	s.dev, s.devOK = storageDevOf(root)
	if quiet {
		storageScans.quiet = s
	} else {
		storageScans.m[root] = s
	}
	go s.run(ctx)
	return map[string]any{"root": root, "state": "running"}, ""
}

// storageForget drops the oldest finished scans, and the one of root. The lock is held.
func storageForget(root string) {
	delete(storageScans.m, root)
	now := time.Now()
	for k, s := range storageScans.m {
		if s.state != "running" && now.Sub(s.end) > storageKeptFor {
			delete(storageScans.m, k)
		}
	}
	for len(storageScans.m) >= storageKept {
		old := ""
		for k, s := range storageScans.m {
			if s.state != "running" && (old == "" || s.end.Before(storageScans.m[old].end)) {
				old = k
			}
		}
		if old == "" {
			return
		}
		delete(storageScans.m, old)
	}
}

func (s *stScan) run(ctx context.Context) {
	defer s.cancel()
	home, _ := os.UserHomeDir()
	if home != "" {
		home = filepath.Clean(home)
	}
	s.links = map[[2]uint64]struct{}{}
	s.devs, s.skip = storageDevs(s.root)
	s.exact = stExact(home)
	s.guard = storageGuard(home)
	s.items = storageItems(home)
	s.watch = map[string]int{}
	for i := range s.items {
		s.items[i].Size = -1
		for _, d := range s.items[i].dirs {
			s.watch[d] = i
		}
	}
	if used := int64(s.total - s.free); s.total > s.free && used/storageThinDiv > storageThinMin {
		s.thin = used / storageThinDiv
	}
	if s.thin < storageThinMin {
		s.thin = storageThinMin
	}
	// Docker's answer comes beside the walk: it can take as long.
	dockDone := make(chan [2]int64, 1)
	devs, root := s.devs, s.root
	go func() {
		if !storageDockerHere(ctx, root, devs, home) {
			dockDone <- [2]int64{-1, -1}
			return
		}
		dockDone <- storageDockerSizes(ctx)
	}()
	fi, err := os.Lstat(s.root)
	var tree *stNode
	if err == nil {
		tree = s.walk(ctx, s.root, filepath.Base(s.root), fi, stStartCat(s.exact, s.root), 0)
	}
	dock := <-dockDone
	for i := range s.items {
		switch s.items[i].dock {
		case "images":
			s.items[i].Size = dock[0]
		case "build":
			s.items[i].Size = dock[1]
		}
	}
	s.links = nil
	sort.Slice(s.top, func(a, b int) bool { return s.top[a].Size > s.top[b].Size })
	if len(s.top) > storageTop {
		s.top = s.top[:storageTop]
	}
	storageScans.Lock()
	s.tree, s.end = tree, time.Now()
	s.liveRows = nil
	switch {
	case tree == nil:
		s.state = "failed"
	case ctx.Err() == context.Canceled:
		s.state = "stopped"
	default:
		// Past the time allowed, what was read stands, said to be whole no more than it is.
		s.state = "done"
		if ctx.Err() != nil || s.gaveUp {
			s.state = "stopped"
		}
	}
	done := s.state == "done"
	if s.quiet {
		if storageScans.quiet == s {
			storageScans.quiet = nil
		}
		if done {
			if cur := storageScans.m[s.root]; cur == nil || cur.state != "running" {
				storageForget(s.root)
				storageScans.m[s.root] = s
			} else {
				done = false
			}
		}
	}
	storageScans.Unlock()
	if done {
		storageSave(s.root)
	}
}

func (s *stScan) walk(ctx context.Context, path, name string, fi os.FileInfo, cat uint8, depth int) *stNode {
	n := &stNode{Name: name, Dir: true, Mod: fi.ModTime().Unix()}
	if _, _, _, blocks, ok := storageStat(fi); ok {
		n.Size = blocks
	}
	if depth <= 3 {
		s.curMu.Lock()
		s.cur = path
		s.curMu.Unlock()
	}
	if depth <= 3 {
		s.curMu.Lock()
		s.liveCats = s.cats
		s.curMu.Unlock()
	}
	if depth > 0 && privateAt(filepath.Dir(path), name) {
		// Photos, Music or iCloud Drive (private.go): never opened, whatever
		// the system would allow. What it holds goes uncounted.
		n.Private = true
		return n
	}
	if s.guard[path] {
		// Opening it would have the system ask a person: it is left, and said.
		n.Denied, n.Guard = true, true
		s.guarded = append(s.guarded, path)
		return n
	}
	var f *os.File
	var err error
	if depth > storageDepthMax || s.gaveUp || ctx.Err() != nil {
		err = errStorageWait
	} else if f, err = storageOpen(ctx, path); err == errStorageWait && ctx.Err() == nil {
		// It did not open in time. Enough of those and the walk ends with what it has.
		if s.waits++; s.waits >= storageWaitsMax {
			s.gaveUp = true
		}
	}
	if err != nil {
		n.Denied = true
		s.denied.Add(1)
		return n
	}
	gi := -1
	if i, ok := s.watch[path]; ok && len(s.items[i].globs) > 0 {
		// Only the files a clearing would take are counted, as they are read.
		gi = i
		s.items[i].Size = 0
	}
	defer f.Close()
	read := false
	for ctx.Err() == nil && !s.gaveUp {
		// A batch at a time: a folder of a million files is never held whole.
		ents, err := f.ReadDir(storageBatch)
		if len(ents) == 0 {
			if err != nil && err != io.EOF && !read {
				n.Denied = true
				s.denied.Add(1)
			}
			break
		}
		read = true
		for _, e := range ents {
			info, err := e.Info()
			if err != nil {
				continue
			}
			en := e.Name()
			// A name that is not text cannot be told to the page and back
			// without changing: it is counted, and not listed.
			named := utf8.ValidString(en)
			p := filepath.Join(path, en)
			dev, ino, nlink, blocks, ok := storageStat(info)
			if info.IsDir() {
				if s.skip[p] || (ok && !s.devs[dev]) {
					continue
				}
				k := s.walk(ctx, p, en, info, stDirCat(s.exact, cat, p, en), depth+1)
				if depth == 0 && named {
					s.curMu.Lock()
					if len(s.liveRows) < 4096 {
						s.liveRows = append(s.liveRows, storageRow{Name: k.Name, Size: k.Size, Items: k.Items, Mod: k.Mod, Dir: true, Denied: k.Denied, Guard: k.Guard, Private: k.Private})
					}
					s.liveCats = s.cats
					s.curMu.Unlock()
				}
				n.Size += k.Size
				n.Items += k.Items + 1
				if !named {
					n.RestN++
					n.RestSize += k.Size
					continue
				}
				if i, ok := s.watch[p]; ok && len(s.items[i].globs) == 0 {
					if s.items[i].Size < 0 {
						s.items[i].Size = 0
					}
					s.items[i].Size += k.Size
				}
				n.Kids = append(n.Kids, k)
			} else {
				// A file a library is kept in (iTunes'): not counted, not
				// listed (private.go).
				if privateName(en) {
					continue
				}
				size := info.Size()
				if ok {
					size = blocks
					if nlink > 1 && info.Mode().IsRegular() {
						key := [2]uint64{dev, ino}
						if _, seen := s.links[key]; seen {
							size = 0
						} else if len(s.links) < storageLinksMax {
							s.links[key] = struct{}{}
						}
					}
				} else if !info.Mode().IsRegular() {
					size = 0
				}
				c := cat
				if c == stOther {
					c = stExtCat(en)
				}
				if gi >= 0 && storageGlobHit(s.items[gi].globs, en) {
					s.items[gi].Size += size
				}
				s.cats[c] += size
				s.bytes.Add(size)
				s.files.Add(1)
				n.Size += size
				n.Items++
				if !named {
					n.RestN++
					n.RestSize += size
					continue
				}
				mod := info.ModTime().Unix()
				n.Kids = append(n.Kids, &stNode{Name: en, Size: size, Mod: mod})
				if size > s.topLo && size >= 1<<20 {
					s.top = append(s.top, stFile{Path: p, Size: size, Mod: mod})
					if len(s.top) >= storageTop*2 {
						sort.Slice(s.top, func(a, b int) bool { return s.top[a].Size > s.top[b].Size })
						s.top = s.top[:storageTop]
						s.topLo = s.top[storageTop-1].Size
					}
				}
			}
			if len(n.Kids) >= storageKids*4 {
				n.keep()
			}
		}
	}
	if s.quiet {
		time.Sleep(storageQuietGap)
	}
	if depth > 0 && n.Size < s.thin {
		// Too small to matter: its own list is not kept.
		if len(n.Kids) > 0 || n.RestN > 0 {
			n.Thin = true
		}
		n.Kids, n.RestN, n.RestSize = nil, 0, 0
		return n
	}
	n.keep()
	n.Kids = append([]*stNode(nil), n.Kids...)
	return n
}

// keep leaves a folder its largest children, largest first, and counts the rest.
func (n *stNode) keep() {
	sort.Slice(n.Kids, func(a, b int) bool { return n.Kids[a].Size > n.Kids[b].Size })
	if len(n.Kids) <= storageKids {
		return
	}
	for i := storageKids; i < len(n.Kids); i++ {
		n.RestN++
		n.RestSize += n.Kids[i].Size
		n.Kids[i] = nil
	}
	n.Kids = n.Kids[:storageKids]
}

func storageRead(rawRoot, rawIn string) (any, string) {
	root, code := storageRootArg(rawRoot)
	if code != "" {
		return nil, code
	}
	out := storageStatus{V: 1, OS: runtime.GOOS, Root: root, State: "none"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		out.Home = filepath.Clean(home)
	}
	storageScans.Lock()
	_, have := storageScans.m[root]
	storageScans.Unlock()
	var kept *stScan
	if !have {
		kept = storageLoad(root) // off the lock: it reads a file
	}
	storageScans.Lock()
	defer storageScans.Unlock()
	s := storageScans.m[root]
	if s == nil {
		if s = kept; s == nil {
			return out, ""
		}
		storageForget(root)
		storageScans.m[root] = s
	}
	out.State, out.Start = s.state, s.start.Unix()
	out.Bytes, out.Files, out.Denied = s.bytes.Load(), s.files.Load(), s.denied.Load()
	out.Total, out.Free = s.total, s.free
	if s.state == "running" {
		s.curMu.Lock()
		out.Cur = s.cur
		cats := s.liveCats
		out.Rows = append([]storageRow(nil), s.liveRows...)
		s.curMu.Unlock()
		// What it has so far: the folders of the top it has finished, and the kinds.
		out.Live, out.In, out.Size = true, root, out.Bytes
		sort.SliceStable(out.Rows, func(a, b int) bool { return out.Rows[a].Size > out.Rows[b].Size })
		if len(out.Rows) > storageKids {
			out.RestN = len(out.Rows) - storageKids
			out.Rows = out.Rows[:storageKids]
		}
		out.Cats = map[string]int64{}
		for i, v := range cats {
			if v > 0 {
				out.Cats[stCatNames[i]] = v
			}
		}
		return out, ""
	}
	out.At = s.end.Unix()
	if s.tree == nil {
		return out, ""
	}
	in := root
	if rawIn != "" {
		if in, code = storageRootArg(rawIn); code != "" {
			return nil, code
		}
	}
	out.In = in
	n := s.tree
	if in != root {
		rel, err := filepath.Rel(root, in)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, "bad-path"
		}
		for _, seg := range strings.Split(rel, string(filepath.Separator)) {
			var next *stNode
			for _, k := range n.Kids {
				if k.Dir && k.Name == seg {
					next = k
					break
				}
			}
			if next == nil {
				out.Missing = true
				return out, ""
			}
			n = next
		}
	}
	out.Size, out.Items, out.RestN, out.RestSize = n.Size, n.Items, n.RestN, n.RestSize
	out.Rows = make([]storageRow, 0, len(n.Kids))
	for _, k := range n.Kids {
		out.Rows = append(out.Rows, storageRow{Name: k.Name, Size: k.Size, Items: k.Items, Mod: k.Mod, Dir: k.Dir, Denied: k.Denied, Guard: k.Guard, Private: k.Private, Open: k.Dir && !k.Thin && (len(k.Kids) > 0 || k.RestN > 0)})
	}
	if in == root {
		out.Guarded = s.guarded
		out.Cats = map[string]int64{}
		for i, v := range s.cats {
			if v > 0 {
				out.Cats[stCatNames[i]] = v
			}
		}
		// As many of the largest files as fit the answer, the largest first.
		budget := storageTopBytes
		for _, f := range s.top {
			b, _ := json.Marshal(f.Path)
			if budget -= len(b) + 48; budget < 0 {
				break
			}
			out.Top = append(out.Top, f)
		}
		for _, it := range s.items {
			if it.Size > 0 {
				out.Free2 = append(out.Free2, it)
			}
		}
		sort.SliceStable(out.Free2, func(a, b int) bool { return out.Free2[a].Size > out.Free2[b].Size })
	}
	return out, ""
}

// ── the kinds ───────────────────────────────────────────────────────────

// stExact: the folders whose kind is known by where they are.
func stExact(home string) map[string]uint8 {
	m := map[string]uint8{
		"/usr": stSys, "/bin": stSys, "/sbin": stSys, "/lib": stSys, "/lib32": stSys, "/lib64": stSys, "/boot": stSys, "/etc": stSys, "/var": stSys,
		"/System": stSys, "/Library": stSys, "/private": stSys, "/cores": stSys,
		"/Applications": stApps, "/opt": stApps, "/usr/local": stApps, "/snap": stApps, "/var/lib/snapd": stApps, "/var/lib/flatpak": stApps, "/nix": stApps,
		"/var/lib/docker": stCtr, "/var/lib/containerd": stCtr, "/var/lib/containers": stCtr, "/var/lib/lxd": stCtr, "/var/lib/kubelet": stCtr,
		"/var/cache": stCache, "/Library/Caches": stCache, "/private/var/folders": stCache,
		"/var/log": stLogs, "/Library/Logs": stLogs, "/private/var/log": stLogs,
		"/Library/Developer": stDev,
		"/home":              stOther, "/Users": stOther, "/root": stOther, "/mnt": stOther, "/media": stOther, "/srv": stOther, "/data": stOther, "/Volumes": stOther, "/tmp": stOther, "/var/tmp": stOther, "/private/tmp": stOther,
	}
	if runtime.GOOS == "windows" {
		// Where Windows and what is installed are, on the system's drive.
		sys := os.Getenv("SystemRoot")
		if drive := filepath.VolumeName(sys); drive != "" {
			m[filepath.Clean(sys)] = stSys
			for p, c := range map[string]uint8{"ProgramData": stSys, "Recovery": stSys, "Program Files": stApps, "Program Files (x86)": stApps, "Users": stOther} {
				m[filepath.Join(drive+`\`, p)] = c
			}
		}
		if home != "" {
			m[filepath.Join(home, "AppData", "Local", "Temp")] = stCache
			m[filepath.Join(home, "AppData", "Local", "Docker")] = stCtr
			m[filepath.Join(home, "AppData", "Local", "Programs")] = stApps
		}
	}
	if home != "" {
		m[home] = stOther
		m[filepath.Join(home, "Library/Developer")] = stDev
		m[filepath.Join(home, "Library/Logs")] = stLogs
		m[filepath.Join(home, "Library/Caches")] = stCache
		m[filepath.Join(home, "Library/Containers/com.docker.docker")] = stCtr
		m[filepath.Join(home, ".docker")] = stCtr
		m[filepath.Join(home, ".colima")] = stCtr
		m[filepath.Join(home, ".orbstack")] = stCtr
		m[filepath.Join(home, ".local/share/Trash")] = stTrash
		m[filepath.Join(home, ".local/share/docker")] = stCtr
		m[filepath.Join(home, ".local/share/containers")] = stCtr
		m[filepath.Join(home, "Applications")] = stApps
		m[filepath.Join(home, "go/pkg")] = stDev
	}
	return m
}

var stNameCat = map[string]uint8{
	"node_modules": stDev, ".cargo": stDev, ".rustup": stDev, ".gradle": stDev, ".m2": stDev, ".nvm": stDev, ".venv": stDev, "venv": stDev, ".git": stDev,
	"DerivedData": stDev, ".pnpm-store": stDev, ".pyenv": stDev, ".rbenv": stDev, ".conda": stDev, "site-packages": stDev, ".android": stDev, ".cocoapods": stDev,
	".cache": stCache, "Caches": stCache, "_cacache": stCache, "__pycache__": stCache, ".npm": stCache,
	".Trash": stTrash, ".Trashes": stTrash, "$RECYCLE.BIN": stTrash, "#recycle": stTrash,
}

// stStartCat: the kind a walk starts in, from the nearest folder above that has one.
func stStartCat(exact map[string]uint8, root string) uint8 {
	for p := root; ; p = filepath.Dir(p) {
		if c, ok := exact[p]; ok {
			return c
		}
		if p == filepath.Dir(p) {
			return stOther
		}
	}
}

// stDirCat: a folder's kind: where it is, then its name, then its parent's.
func stDirCat(exact map[string]uint8, parent uint8, path, name string) uint8 {
	if c, ok := exact[path]; ok {
		return c
	}
	if c, ok := stNameCat[name]; ok {
		return c
	}
	return parent
}

var stExts = func() map[string]uint8 {
	m := map[string]uint8{}
	for c, l := range map[uint8]string{
		stMovies: "mp4 mkv mov avi webm m4v wmv flv ts m2ts mpg mpeg 3gp vob rmvb",
		stMusic:  "mp3 flac m4a aac wav ogg opus aiff aif wma alac ape dsf",
		stPhotos: "jpg jpeg png heic heif gif webp tif tiff bmp raw cr2 cr3 nef arw dng orf rw2 psd avif svg",
		stDocs:   "pdf doc docx xls xlsx ppt pptx pages numbers key txt md rtf odt ods odp epub csv mobi azw3",
		stLogs:   "log",
	} {
		for _, e := range strings.Fields(l) {
			m[e] = c
		}
	}
	return m
}()

func stExtCat(name string) uint8 {
	i := strings.LastIndexByte(name, '.')
	if i <= 0 || len(name)-i > 6 {
		return stOther
	}
	return stExts[strings.ToLower(name[i+1:])]
}

// ── what can be cleared ─────────────────────────────────────────────────

// storageItems: every place and request this helper knows how to clear, for
// this account. The ids are the whole of what storage-clean accepts.
func storageItems(home string) []storageItem {
	root := os.Geteuid() == 0
	var out []storageItem
	add := func(id, cmd string, needRoot bool, dirs ...string) {
		it := storageItem{ID: id, Cmd: cmd, dirs: dirs, root: needRoot, Can: !needRoot || root}
		if len(dirs) > 0 {
			it.Path = dirs[0]
		}
		if !it.Can {
			it.Why = "root"
		}
		out = append(out, it)
	}
	if home != "" {
		h := func(p string) string { return filepath.Join(home, p) }
		if runtime.GOOS == "windows" {
			// Where each tool keeps its cache on Windows. The Recycle Bin and
			// the temporary folder are not offered here yet.
			add("pip", "pip cache purge", false, h("AppData/Local/pip/Cache"))
			add("go-build", "go clean -cache", false, h("AppData/Local/go-build"))
			add("yarn", "yarn cache clean", false, h("AppData/Local/Yarn/Cache"))
			add("npm", "npm cache clean --force", false, h("AppData/Local/npm-cache/_cacache"))
		} else if runtime.GOOS == "darwin" {
			add("trash", "rm -rf ~/.Trash/*", false, h(".Trash"))
			add("pip", "pip cache purge", false, h("Library/Caches/pip"))
			add("go-build", "go clean -cache", false, h("Library/Caches/go-build"))
			add("yarn", "yarn cache clean", false, h("Library/Caches/Yarn"))
			add("brew", "brew cleanup -s --prune=all", false, h("Library/Caches/Homebrew"))
			add("xcode", "rm -rf ~/Library/Developer/Xcode/DerivedData/*", false, h("Library/Developer/Xcode/DerivedData"))
		} else {
			tr := storageXDGTrash(home)
			add("trash", "rm -rf ~/.local/share/Trash/files/* ~/.local/share/Trash/info/*", false, filepath.Join(tr, "files"), filepath.Join(tr, "info"), filepath.Join(tr, "expunged"))
			out[len(out)-1].trash = tr
			add("pip", "pip cache purge", false, h(".cache/pip"))
			add("go-build", "go clean -cache", false, h(".cache/go-build"))
			add("yarn", "yarn cache clean", false, h(".cache/yarn"))
			add("thumbnails", "rm -rf ~/.cache/thumbnails/*", false, h(".cache/thumbnails"))
		}
		if runtime.GOOS != "windows" {
			add("npm", "npm cache clean --force", false, h(".npm/_cacache"))
		}
	}
	if runtime.GOOS == "linux" {
		add("apt", "sudo apt-get clean", true, "/var/cache/apt/archives")
		out[len(out)-1].globs = []string{"*.deb"}
	}
	if dockerSocket() != "" {
		out = append(out, storageItem{ID: "docker-images", Cmd: "docker image prune -a", Can: true, dock: "images"}, storageItem{ID: "docker-build", Cmd: "docker builder prune -a", Can: true, dock: "build"})
	}
	return out
}

// storageDockerSizes: what Docker's unused images and its build cache take, -1 each where it does not say.
func storageDockerSizes(ctx context.Context) [2]int64 {
	out := [2]int64{-1, -1}
	sock := dockerSocket()
	if sock == "" {
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, storageDockerDf)
	defer cancel()
	code, raw, err := dockerDo(ctx, sock, http.MethodGet, "/system/df")
	if err != nil || code != http.StatusOK {
		return out
	}
	var df struct {
		Images []struct {
			Size, SharedSize, Containers int64
		}
		BuildCache []struct {
			Size  int64
			InUse bool
		}
	}
	if json.Unmarshal(raw, &df) != nil {
		return out
	}
	out = [2]int64{0, 0}
	for _, im := range df.Images {
		if im.Containers == 0 {
			sz := im.Size
			if im.SharedSize > 0 && im.SharedSize < sz {
				sz -= im.SharedSize
			}
			out[0] += sz
		}
	}
	for _, b := range df.BuildCache {
		if !b.InUse {
			out[1] += b.Size
		}
	}
	return out
}

type storageCleaned struct {
	ID string `json:"id"`
	// State: running, done, or none (no clearing of this id is known).
	State string `json:"state"`
	// Freed: bytes cleared; Left: entries that could not be removed.
	Freed int64 `json:"freed"`
	Left  int   `json:"left,omitempty"`
}

// One clearing at a time, off the command channel: Docker can take minutes.
var storageJob struct {
	sync.Mutex
	id, state, code string
	res             storageCleaned
}

func storageHome() string {
	home, _ := os.UserHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Clean(home)
}

// storageXDGTrash: the Trash Files' own command fills (files_trash_xdg.go).
func storageXDGTrash(home string) string {
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" || !filepath.IsAbs(base) {
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(filepath.Clean(base), "Trash")
}

func storageCleanStart(id string) (any, string) {
	home := storageHome()
	var it *storageItem
	items := storageItems(home)
	for i := range items {
		if items[i].ID == id {
			it = &items[i]
		}
	}
	if it == nil {
		return nil, "unknown-item"
	}
	if !it.Can {
		return nil, "needs-root"
	}
	storageJob.Lock()
	defer storageJob.Unlock()
	if storageJob.state == "running" {
		return nil, "busy"
	}
	storageJob.id, storageJob.state, storageJob.code, storageJob.res = id, "running", "", storageCleaned{ID: id}
	go func(it storageItem) {
		ctx, cancel := context.WithTimeout(context.Background(), storageCleanMax)
		defer cancel()
		res, code := storageCleanRun(ctx, it, home)
		// The scans kept say what is left of it, not what it was.
		storageScans.Lock()
		for _, s := range storageScans.m {
			if s.state == "running" {
				continue
			}
			for i := range s.items {
				if s.items[i].ID != it.ID || s.items[i].Size <= 0 {
					continue
				}
				if s.items[i].Size -= res.Freed; s.items[i].Size < 0 || (code == "" && res.Left == 0) {
					s.items[i].Size = 0
				}
			}
		}
		var roots []string
		for r, s := range storageScans.m {
			if s.state == "done" {
				roots = append(roots, r)
			}
		}
		storageScans.Unlock()
		for _, r := range roots {
			storageSave(r)
		}
		storageJob.Lock()
		storageJob.state, storageJob.code, storageJob.res = "done", code, res
		storageJob.Unlock()
	}(*it)
	return storageCleaned{ID: id, State: "running"}, ""
}

func storageCleanRead(id string) (any, string) {
	storageJob.Lock()
	defer storageJob.Unlock()
	if storageJob.id != id || storageJob.state == "" {
		return storageCleaned{ID: id, State: "none"}, ""
	}
	if storageJob.state == "running" {
		return storageCleaned{ID: id, State: "running"}, ""
	}
	if storageJob.code != "" {
		return nil, storageJob.code
	}
	return storageJob.res, ""
}

func storageCleanRun(ctx context.Context, it storageItem, home string) (storageCleaned, string) {
	out := storageCleaned{ID: it.ID, State: "done"}
	if it.dock != "" {
		freed, code := storageDockerPrune(ctx, it.dock)
		out.Freed = freed
		return out, code
	}
	if it.trash != "" {
		freed, left, ok := storageEmptyTrash(ctx, it.trash, home)
		if !ok {
			return out, "not-found"
		}
		out.Freed, out.Left = freed, left
		return out, ""
	}
	found := false
	for _, d := range it.dirs {
		freed, left, ok := storageEmpty(ctx, d, home, it.globs)
		found = found || ok
		out.Freed += freed
		out.Left += left
	}
	if !found {
		return out, "not-found"
	}
	return out, ""
}

// storagePlace opens dir for clearing, or not at all: it must be a folder
// and not a link, stand where its name says (under the home, no link below
// the home is followed; elsewhere, no link at all), and the folder opened
// must be the one that was looked at. What is removed after is removed
// through the handle, which lets no name lead out of the folder.
func storagePlace(dir, home string) (*os.Root, string, os.FileInfo, bool) {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return nil, "", nil, false
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, "", nil, false
	}
	want := dir
	if home != "" && strings.HasPrefix(dir, home+string(filepath.Separator)) {
		rh, err := filepath.EvalSymlinks(home)
		if err != nil {
			return nil, "", nil, false
		}
		want = filepath.Join(rh, strings.TrimPrefix(dir, home))
	}
	if real != want {
		return nil, "", nil, false
	}
	root, err := os.OpenRoot(real)
	if err != nil {
		return nil, "", nil, false
	}
	if ri, err := root.Stat("."); err != nil || !os.SameFile(ri, fi) {
		root.Close()
		return nil, "", nil, false
	}
	return root, real, fi, true
}

// storageEmpty removes what is in dir (only the files matching globs, where
// given) and leaves dir.
func storageEmpty(ctx context.Context, dir, home string, globs []string) (freed int64, left int, ok bool) {
	root, real, fi, ok := storagePlace(dir, home)
	if !ok {
		return 0, 0, false
	}
	defer root.Close()
	freed, left = storageEmptyIn(ctx, root, real, ".", fi, globs, nil)
	return freed, left, true
}

// storageEmptyTrash empties a freedesktop.org Trash: each thing under
// files/, and its note under info/ only once the thing itself is gone, so
// what could not be removed can still be put back; then the notes of things
// that are no longer there, and what a past emptying left under expunged/.
func storageEmptyTrash(ctx context.Context, trash, home string) (freed int64, left int, ok bool) {
	root, real, _, ok := storagePlace(trash, home)
	if !ok {
		return 0, 0, false
	}
	defer root.Close()
	for _, sub := range []string{"files", "expunged"} {
		fi, err := root.Lstat(sub)
		if err != nil || !fi.IsDir() {
			continue
		}
		var gone func(string)
		if sub == "files" {
			gone = func(name string) { _ = root.Remove("info/" + name + ".trashinfo") }
		}
		f, l := storageEmptyIn(ctx, root, real, sub, fi, nil, gone)
		freed += f
		left += l
	}
	if d, err := root.Open("info"); err == nil {
		ents, _ := d.ReadDir(-1)
		d.Close()
		for _, e := range ents {
			name := e.Name()
			if !strings.HasSuffix(name, ".trashinfo") || e.IsDir() {
				continue
			}
			if _, err := root.Lstat("files/" + strings.TrimSuffix(name, ".trashinfo")); err != nil && os.IsNotExist(err) {
				_ = root.Remove("info/" + name)
			}
		}
	}
	return freed, left, true
}

// storageEmptyIn removes the entries of sub, a folder inside root (which is
// real). An entry that is, or holds, another filesystem's mount point is
// left: the walk did not count it, and it is not this place's to clear.
func storageEmptyIn(ctx context.Context, root *os.Root, real, sub string, fi os.FileInfo, globs []string, gone func(string)) (freed int64, left int) {
	dev, _, _, _, okDev := storageStat(fi)
	mounts := storageMountPoints()
	d, err := root.Open(sub)
	if err != nil {
		return 0, 0
	}
	defer d.Close()
	for {
		ents, err := d.ReadDir(storageBatch)
		for _, e := range ents {
			name := e.Name()
			if len(globs) > 0 && (e.IsDir() || !storageGlobHit(globs, name)) {
				continue
			}
			if ctx.Err() != nil {
				left++
				continue
			}
			rel := name
			if sub != "." {
				rel = sub + "/" + name
			}
			size, foreign := storageDuIn(root, rel, dev, okDev)
			if foreign || storageHasMount(mounts, filepath.Join(real, filepath.FromSlash(rel))) {
				left++
				continue
			}
			if err := storageRemoveIn(root, rel); err != nil {
				left++
				if after, _ := storageDuIn(root, rel, dev, okDev); after < size {
					freed += size - after
				}
				continue
			}
			freed += size
			if gone != nil {
				gone(name)
			}
		}
		if err != nil || len(ents) == 0 {
			return freed, left
		}
	}
}

// storageRemoveIn removes rel, inside root, one entry at a time, never
// following a link: a Photos or Music library met on the way (private.go) is
// left where it is, with the folders that hold it, and said to be left —
// checked as each entry is reached, not only before.
func storageRemoveIn(root *os.Root, rel string) error {
	if privateAt(filepath.Dir(rel), filepath.Base(rel)) {
		return errStorageKept
	}
	fi, err := root.Lstat(rel)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !fi.IsDir() {
		return root.Remove(rel)
	}
	d, err := root.Open(rel)
	if err != nil {
		return err
	}
	ents, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return err
	}
	var first error
	for _, e := range ents {
		if err := storageRemoveIn(root, rel+"/"+e.Name()); err != nil && first == nil {
			first = err
		}
	}
	if first != nil {
		return first
	}
	return root.Remove(rel)
}

var errStorageKept = errors.New("a Photos or Music library is left in place")

func storageGlobHit(globs []string, name string) bool {
	for _, g := range globs {
		if m, _ := filepath.Match(g, name); m {
			return true
		}
	}
	return false
}

// storageGlobSize: what the files of dir matching globs take.
func storageGlobSize(dir string, globs []string) int64 {
	f, err := os.Open(dir)
	if err != nil {
		return 0
	}
	defer f.Close()
	var n int64
	for {
		ents, err := f.ReadDir(storageBatch)
		for _, e := range ents {
			if e.IsDir() || !storageGlobHit(globs, e.Name()) {
				continue
			}
			if info, err := e.Info(); err == nil {
				if _, _, _, blocks, ok := storageStat(info); ok {
					n += blocks
				}
			}
		}
		if err != nil || len(ents) == 0 {
			return n
		}
	}
}

// storageDuIn: what rel, inside root, takes on the disk and would give back:
// links are not followed, and a file with another name elsewhere gives
// nothing back by losing this one. foreign: it holds a folder of another
// filesystem, or a Photos or Music library, which is not gone into
// (private.go) and so not removed either.
func storageDuIn(root *os.Root, rel string, dev uint64, okDev bool) (n int64, foreign bool) {
	_ = fs.WalkDir(root.FS(), rel, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if privateAt(filepath.Dir(p), d.Name()) {
			foreign = true
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		dv, _, nlink, blocks, ok := storageStat(info)
		if !ok {
			if info.Mode().IsRegular() {
				n += info.Size()
			}
			return nil
		}
		if info.IsDir() && okDev && dv != dev {
			foreign = true
			return fs.SkipDir
		}
		if nlink > 1 && info.Mode().IsRegular() {
			return nil
		}
		n += blocks
		return nil
	})
	return n, foreign
}

func storageHasMount(mounts []string, p string) bool {
	for _, m := range mounts {
		if m == p || strings.HasPrefix(m, p+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// storageUnder: p is root or inside it. A root that ends with the separator
// already (/, or a drive's C:\) is not given a second one.
func storageUnder(root, p string) bool {
	if p == root {
		return true
	}
	if !strings.HasSuffix(root, string(filepath.Separator)) {
		root += string(filepath.Separator)
	}
	return strings.HasPrefix(p, root)
}

// storageDockerHere: Docker keeps its data on what is walked from root.
// Where its folder is not this machine's to see (Docker Desktop keeps it in
// a virtual machine's disk, a file under the home), the home stands for it.
func storageDockerHere(ctx context.Context, root string, devs map[uint64]bool, home string) bool {
	sock := dockerSocket()
	if sock == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, dockerTimeout)
	defer cancel()
	code, raw, err := dockerDo(ctx, sock, http.MethodGet, "/info")
	if err != nil || code != http.StatusOK {
		return false
	}
	var info struct{ DockerRootDir string }
	_ = json.Unmarshal(raw, &info)
	at := info.DockerRootDir
	if at == "" || !filepath.IsAbs(at) {
		at = home
	} else if _, err := os.Stat(at); err != nil {
		at = home
	}
	if at == "" {
		return false
	}
	dev, ok := storageDevOf(at)
	return ok && devs[dev] && storageUnder(root, filepath.Clean(at))
}

func storageDockerPrune(ctx context.Context, what string) (int64, string) {
	sock := dockerSocket()
	if sock == "" {
		return 0, "not-found"
	}
	ctx, cancel := context.WithTimeout(ctx, storageDockerRm)
	defer cancel()
	path := "/build/prune?all=true"
	if what == "images" {
		// dangling=false: every image no container uses, as "docker image prune -a".
		path = "/images/prune?filters=" + url.QueryEscape(`{"dangling":["false"]}`)
	}
	code, raw, err := dockerDo(ctx, sock, http.MethodPost, path)
	if err != nil {
		if dockerDenied(err) {
			return 0, "docker-denied"
		}
		return 0, "unavailable"
	}
	if code != http.StatusOK {
		return 0, "unavailable"
	}
	var r struct{ SpaceReclaimed int64 }
	_ = json.Unmarshal(raw, &r)
	return r.SpaceReclaimed, ""
}

// storageTrash moves a file or a folder from a scan's lists to the Trash, as
// Files does (fileswrite.go), once it is seen to be what the scan saw there:
// the same kind of thing, last changed at the same time. A list can be
// hours old, and the path may by now be something else's.
func storageTrash(raw string, m int64, mode string) (any, string) {
	p, code := storageRootArg(raw)
	if code != "" {
		return nil, code
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, "not-found"
	}
	if fi.IsDir() != (mode == "dir") || fi.ModTime().Unix() != m {
		return nil, "changed"
	}
	if code := filesToTrash(p); code != "" {
		return nil, code
	}
	return map[string]bool{"ok": true}, ""
}

// ── not waiting, keeping, and making again ──────────────────────────────

var errStorageWait = errors.New("storage: the folder did not open")

// Opens that have not returned, in the whole process: each holds a thread.
var storageOpens atomic.Int32

const storageOpensMax = 24

// storageOpen opens a folder, or gives up after storageOpenWait. On macOS
// opening a folder a person has to allow (Documents, the media library, a
// cloud drive) does not return until someone answers the system's question,
// which on a machine nobody sits at is never; a network disk that went away
// does the same anywhere. An open given up on finishes on its own and closes
// what it opened; while storageOpensMax of them are out, nothing more is opened.
func storageOpen(ctx context.Context, path string) (*os.File, error) {
	if ctx.Err() != nil || storageOpens.Load() >= storageOpensMax {
		return nil, errStorageWait
	}
	type res struct {
		f   *os.File
		err error
	}
	ch := make(chan res, 1)
	var left atomic.Bool
	storageOpens.Add(1)
	go func() {
		f, err := os.Open(path)
		storageOpens.Add(-1)
		ch <- res{f, err}
		if left.Load() {
			// Nobody may be waiting: whoever takes it from the channel closes it.
			select {
			case r := <-ch:
				if r.f != nil {
					r.f.Close()
				}
			default:
			}
		}
	}()
	t := time.NewTimer(storageOpenWait)
	defer t.Stop()
	select {
	case r := <-ch:
		return r.f, r.err
	case <-t.C:
	case <-ctx.Done():
	}
	left.Store(true)
	select {
	case r := <-ch: // it came in between
		if r.f != nil {
			r.f.Close()
		}
	default:
	}
	return nil, errStorageWait
}

// stKept is a finished scan as the disk keeps it, so that a helper that
// restarted (an update is one) still has it.
type stKept struct {
	V       int
	Root    string
	Dev     uint64 // the filesystem it was read from: a mount point outlives its disk
	Start   time.Time
	End     time.Time
	Bytes   int64
	Files   int64
	Denied  int64
	Tree    *stNode
	Cats    [stCats]int64
	Top     []stFile
	Sizes   map[string]int64 // what can be cleared, by id
	Guarded []string
	Total   uint64
	Free    uint64
}

const (
	storageKeptMax   = 48 << 20 // a kept scan larger than this is not kept
	storageKeptFiles = 12
)

func storageKeptDir() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "storage")
}

func storageKeptFile(root string) string {
	sum := sha256.Sum256([]byte(root))
	return filepath.Join(storageKeptDir(), hex.EncodeToString(sum[:8])+".gob")
}

var storageSaveMu sync.Mutex

// storageSave writes what is held of root now, one writer at a time, so the
// file is never an older state than the one before it.
func storageSave(root string) {
	dir := storageKeptDir()
	if dir == "" {
		return
	}
	storageSaveMu.Lock()
	defer storageSaveMu.Unlock()
	storageScans.Lock()
	s := storageScans.m[root]
	if s == nil || s.state != "done" || s.tree == nil || !s.devOK {
		storageScans.Unlock()
		return
	}
	k := stKept{V: 2, Root: s.root, Dev: s.dev, Start: s.start, End: s.end, Bytes: s.bytes.Load(), Files: s.files.Load(), Denied: s.denied.Load(),
		Tree: s.tree, Cats: s.cats, Top: s.top, Sizes: map[string]int64{}, Guarded: s.guarded, Total: s.total, Free: s.free}
	for _, it := range s.items {
		k.Sizes[it.ID] = it.Size
	}
	storageScans.Unlock()
	// The tree is not written to after the walk: it is read here without the lock.
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".part-*")
	if err != nil {
		return
	}
	err = gob.NewEncoder(tmp).Encode(&k)
	if fi, serr := tmp.Stat(); err == nil && (serr != nil || fi.Size() > storageKeptMax) {
		err = errStorageWait
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil || renameOver(tmp.Name(), storageKeptFile(root)) != nil {
		os.Remove(tmp.Name())
		return
	}
	// The oldest go once there are too many.
	ents, _ := os.ReadDir(dir)
	type kf struct {
		name string
		at   time.Time
	}
	var all []kf
	for _, e := range ents {
		if fi, err := e.Info(); err == nil && strings.HasSuffix(e.Name(), ".gob") {
			all = append(all, kf{e.Name(), fi.ModTime()})
		}
	}
	sort.Slice(all, func(a, b int) bool { return all[a].at.After(all[b].at) })
	for i := storageKeptFiles; i < len(all); i++ {
		os.Remove(filepath.Join(dir, all[i].name))
	}
}

func storageKeptRead(file string) *stKept {
	if storageKeptDir() == "" {
		return nil
	}
	f, err := os.Open(file)
	if err != nil {
		return nil
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || fi.Size() > storageKeptMax {
		return nil
	}
	var k stKept
	if gob.NewDecoder(io.LimitReader(f, storageKeptMax)).Decode(&k) != nil || k.V != 2 || k.Tree == nil {
		return nil
	}
	return &k
}

// storageLoad: the scan of root the disk keeps, if the same filesystem is still there.
func storageLoad(root string) *stScan {
	k := storageKeptRead(storageKeptFile(root))
	if k == nil || k.Root != root {
		return nil
	}
	dev, ok := storageDevOf(root)
	if !ok || dev != k.Dev {
		return nil
	}
	s := &stScan{root: root, start: k.Start, end: k.End, state: "done", cancel: func() {}, tree: k.Tree, cats: k.Cats, top: k.Top, guarded: k.Guarded, total: k.Total, free: k.Free, dev: dev, devOK: true}
	s.bytes.Store(k.Bytes)
	s.files.Store(k.Files)
	s.denied.Store(k.Denied)
	s.items = storageItems(storageHome())
	for i := range s.items {
		if v, ok := k.Sizes[s.items[i].ID]; ok {
			s.items[i].Size = v
		} else {
			s.items[i].Size = -1
		}
	}
	return s
}

var storageBgOnce sync.Once

// storageBackground: once a volume has been scanned, it is scanned again
// when what is kept is a day old, slowly, with nobody waiting, and what is
// kept gives way only to a scan that finished. A volume nobody ever asked
// about is never read; one whose disk is not there is left; each is tried
// once a day at most.
func storageBackground() {
	storageBgOnce.Do(func() {
		go func() {
			for {
				time.Sleep(storageTick)
				storageRefresh()
			}
		}()
	})
}

func storageRefresh() {
	dir := storageKeptDir()
	if dir == "" {
		return
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		fi, err := e.Info()
		// The file's own time is when it was written: only a stale one is opened.
		if err != nil || !strings.HasSuffix(e.Name(), ".gob") || time.Since(fi.ModTime()) < storageStale {
			continue
		}
		file := filepath.Join(dir, e.Name())
		k := storageKeptRead(file)
		if k == nil {
			os.Remove(file)
			continue
		}
		storageScans.Lock()
		last, tried := storageScans.tried[k.Root]
		storageScans.Unlock()
		if tried && time.Since(last) < storageStale {
			continue
		}
		if dev, ok := storageDevOf(k.Root); !ok || dev != k.Dev {
			if time.Since(fi.ModTime()) > 30*24*time.Hour {
				os.Remove(file)
			}
			continue
		}
		storageScans.Lock()
		storageScans.tried[k.Root] = time.Now()
		storageScans.Unlock()
		if _, code := storageStartAs(k.Root, true); code == "" {
			return // one at a time: the next tick takes the next
		}
	}
}
