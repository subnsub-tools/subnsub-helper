package main

// history_backup_back.go — a day of History put back from its files in
// Telegram, or those files deleted; and all that is known of them taken to
// another machine (history_backup.go).

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// A file's index at most, unpacked.
const hbackIndexMax = 512 << 20

// hbackBegin starts putting a day back, or deleting its files.
func hbackBegin(do, day, password string) string {
	if _, _, code := tgPackPlace(); code != "" && code != "paused" {
		return code
	}
	packs := hbackOf(day)
	if len(packs) == 0 {
		return "missing"
	}
	_, active := tgPackAccounts()
	for _, p := range packs {
		if p.Account != active {
			return "other-account"
		}
	}
	if do == "restore" && !hbackOpens(packs, password) {
		return "password"
	}
	ctx, end, code := hbackStart(context.Background(), do, day)
	if code != "" {
		return code
	}
	go func() {
		count, code := 0, ""
		if do == "restore" {
			count, code = hbackRestore(ctx, day, packs, password)
		} else {
			code = hbackDelete(ctx, day, packs)
		}
		hbackState.Lock()
		n := 1
		if hbackState.said != nil {
			n += hbackState.said.N
		}
		hbackState.said = &hbackSaid{N: n, Do: do, Day: day, Code: code, Count: count, At: time.Now().Unix()}
		hbackState.Unlock()
		end()
	}()
	return ""
}

// hbackOf is the day's files, in the order they were sent.
func hbackOf(day string) []hbackPack {
	hbackState.Lock()
	defer hbackState.Unlock()
	var out []hbackPack
	if !hbackLoadLocked() {
		return nil
	}
	for _, p := range hbackState.packs {
		if p.Day == day && !p.Deleted && !p.Lost {
			out = append(out, *p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At < out[j].At || (out[i].At == out[j].At && out[i].ID < out[j].ID) })
	return out
}

// hbackSecrets are what may open a file: the key it was made with, and the
// password given.
func hbackSecrets(p hbackPack, password string) []string {
	hbackState.Lock()
	defer hbackState.Unlock()
	var out []string
	for _, k := range hbackState.Keys {
		if k.ID == p.Key {
			out = append(out, k.Secret)
		}
	}
	if password != "" {
		out = append(out, password)
	}
	return out
}

func hbackOpens(packs []hbackPack, password string) bool {
	for _, p := range packs {
		if p.Mode != "none" && len(hbackSecrets(p, password)) == 0 {
			return false
		}
	}
	return true
}

// hbackMark changes what is known of a file, and keeps it.
func hbackMark(id string, change func(*hbackPack)) bool {
	hbackState.Lock()
	defer hbackState.Unlock()
	if !hbackLoadLocked() || hbackState.packs[id] == nil {
		return false
	}
	p := *hbackState.packs[id]
	change(&p)
	if err := hbackKeepLocked(&p); err != nil {
		warnf("history backup: could not save what is known of a file: %v", err)
		return false
	}
	return true
}

func hbackDelete(ctx context.Context, day string, packs []hbackPack) string {
	for n, p := range packs {
		hbackStep(day, n+1, len(packs), "")
		req := p.request("unsend")
		req["messages"] = []int{p.Message}
		if _, code := tgPackAsk(ctx, p.Account, p.ID, req, tgSendWait); code != "" && code != "missing" {
			return code
		}
		if !hbackMark(p.ID, func(p *hbackPack) { p.Deleted = true }) {
			return "failed"
		}
	}
	return ""
}

// ── putting back ─────────────────────────────────────────────────────────

// hbackFetch brings what a message holds to a file of the work folder. The
// caller closes and removes it.
func hbackFetch(ctx context.Context, p hbackPack, message int, size int64) (*os.File, string) {
	dir := filepath.Join(hbackDir(), hbackWorkDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "failed"
	}
	f, err := os.CreateTemp(dir, "back-")
	if err != nil {
		return nil, "failed"
	}
	id := hbackRandom(16)
	hbackStepSend(id)
	req := p.request("take")
	req["message"], req["path"] = message, f.Name()
	_, code := tgPackAsk(ctx, p.Account, id, req, tgPackWait(size))
	if code == "" {
		// By the size it had: a message of another number would not have it.
		if fi, err := f.Stat(); err != nil || fi.Size() != size {
			code = "missing"
		}
	}
	if code != "" {
		f.Close()
		os.Remove(f.Name())
		return nil, code
	}
	return f, ""
}

func hbackRestore(ctx context.Context, day string, packs []hbackPack, password string) (int, string) {
	count := 0
	defer func() {
		if count > 0 {
			harchNews()
		}
	}()
	for n, p := range packs {
		hbackStep(day, n+1, len(packs), "")
		f, code := hbackFetch(ctx, p, p.Message, p.Size)
		if code == "missing" {
			hbackMark(p.ID, func(p *hbackPack) { p.Lost = true })
		}
		if code != "" {
			return count, code
		}
		got, code := hbackPutBack(ctx, p, f, password)
		f.Close()
		os.Remove(f.Name())
		count += got
		if code != "" {
			return count, code
		}
	}
	return count, ""
}

// hbackUnzip opens a file with whatever opens it.
func hbackUnzip(p hbackPack, f *os.File, password string) (*zip.Reader, string) {
	if p.Mode == "none" {
		z, err := zip.NewReader(f, p.Size)
		if err != nil {
			return nil, "damaged"
		}
		return z, ""
	}
	code := "password"
	for _, secret := range hbackSecrets(p, password) {
		r, err := openSeal(f, secret)
		if errors.Is(err, errSealPassword) {
			continue
		}
		if err == nil {
			if z, err := zip.NewReader(r, r.size); err == nil {
				return z, ""
			}
		}
		code = "damaged"
	}
	return nil, code
}

func hbackPutBack(ctx context.Context, p hbackPack, f *os.File, password string) (int, string) {
	z, code := hbackUnzip(p, f, password)
	if code != "" {
		return 0, code
	}
	files := map[string]*zip.File{}
	for _, e := range z.File {
		files[e.Name] = e
	}
	var book hbackBook
	b, err := hbackInside(files[hbackIndex], hbackIndexMax)
	if err != nil || json.Unmarshal(b, &book) != nil || book.Out != "history-backup" {
		return 0, "damaged"
	}
	if book.Version != 1 {
		return 0, "newer"
	}
	// What is put back is in this file as it is now: noted, so that it is not
	// sent once more as something new.
	count, back := 0, map[string]hbackItem{}
	defer func() {
		if len(back) > 0 {
			hbackMark(p.ID, func(p *hbackPack) {
				items := map[string]hbackItem{}
				maps.Copy(items, p.Items)
				maps.Copy(items, back)
				p.Items = items
			})
		}
	}()
	for _, k := range book.Records {
		if ctx.Err() != nil {
			return count, "cancelled"
		}
		id, code := hbackPutRecord(ctx, p, files, k)
		if code != "" {
			return count, code
		}
		if id == "" {
			continue
		}
		count++
		if it, ok := hbackRead(id); ok {
			back[id] = hbackItem{Changed: it.Changed, Sum: hbackSum(it), Short: p.Items[k.ID].Short}
		}
	}
	return count, ""
}

func hbackInside(e *zip.File, most int64) ([]byte, error) {
	if e == nil || e.UncompressedSize64 > uint64(most) {
		return nil, errors.New("not in the file")
	}
	r, err := e.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(io.LimitReader(r, most))
}

// hbackNewID is the identifier a record is put back under, the same each time
// until that one is removed too; "" while the record is in History.
func hbackNewID(id string) (string, string) {
	harchState.Lock()
	defer harchState.Unlock()
	if !harchLoadLocked() {
		return "", "failed"
	}
	for {
		if harchState.items[id] != nil {
			return "", ""
		}
		sum := sha256.Sum256([]byte("put back " + id))
		sum[6], sum[8] = sum[6]&0x0f|0x80, sum[8]&0x3f|0x80
		h := hex.EncodeToString(sum[:16])
		id = h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
		if harchState.items[id] != nil {
			return "", ""
		}
		if _, gone := harchState.gone[id]; !gone {
			return id, ""
		}
	}
}

// hbackPutRecord puts one record into the archive as a new one, changed now,
// so that no clear before now covers it.
func hbackPutRecord(ctx context.Context, p hbackPack, files map[string]*zip.File, k hbackKept) (string, string) {
	if !harchIDRE.MatchString(k.ID) {
		return "", "damaged"
	}
	id, code := hbackNewID(k.ID)
	if id == "" {
		return "", code
	}
	var entry map[string]any
	d := json.NewDecoder(bytes.NewReader(k.Entry))
	d.UseNumber()
	if d.Decode(&entry) != nil || entry == nil {
		return "", "damaged"
	}
	now := float64(time.Now().UnixMilli()) / 1000
	entry["id"], entry["updated"], entry["restored"] = strings.ToUpper(id), now-hbackApple, now-hbackApple
	delete(entry, "shelf")
	raw, err := json.Marshal(entry)
	if err != nil {
		return "", "failed"
	}
	// The parts first, each as it was: the archive takes their sizes.
	type part struct {
		harchPart
		open func() (io.ReadCloser, string)
	}
	var parts []part
	for _, c := range k.Parts {
		one := part{harchPart: harchPart{Name: c.Name, Kind: c.Kind, Size: c.Size}}
		switch {
		case c.Kind == "formats" && c.File != "":
			b, err := hbackFormats(c, files)
			if err != nil {
				return "", "damaged"
			}
			one.Size = int64(len(b))
			one.open = func() (io.ReadCloser, string) { return io.NopCloser(bytes.NewReader(b)), "" }
		case c.File != "":
			e := files[c.File]
			head := int64(0)
			if c.Wave {
				head = waveHead
			}
			if e == nil || int64(e.UncompressedSize64) != c.Size+head {
				return "", "damaged"
			}
			one.open = func() (io.ReadCloser, string) {
				r, err := e.Open()
				if err != nil {
					return nil, "damaged"
				}
				if _, err := io.CopyN(io.Discard, r, head); err != nil {
					r.Close()
					return nil, "damaged"
				}
				return r, ""
			}
		case c.Message > 0:
			one.open = func() (io.ReadCloser, string) {
				f, code := hbackFetch(ctx, p, c.Message, c.Size)
				if code != "" {
					return nil, code
				}
				return &hbackBrought{f}, ""
			}
		}
		parts = append(parts, one)
	}
	put := map[string]any{"kind": k.Kind, "changed": now, "date": k.Date, "pinned": k.Pinned, "entry": json.RawMessage(raw)}
	if k.Listed || len(parts) > 0 {
		list := make([]harchPart, len(parts))
		for n := range parts {
			list[n] = parts[n].harchPart
			// Not in the file: asked of no Mac either.
			list[n].Dropped = parts[n].open == nil
		}
		put["parts"] = list
	}
	b, err := json.Marshal(put)
	if err != nil {
		return "", "failed"
	}
	want, code := harchPutEntry(id, b, "", true)
	if code != "" {
		return "", code
	}
	for _, n := range want {
		if parts[n].open == nil {
			continue
		}
		r, code := parts[n].open()
		if code == "missing" {
			// The Shelf's message is gone: the record goes on without the file.
			continue
		}
		if code == "" {
			code = harchPutPart(id, n, parts[n].Size, r, nil)
			r.Close()
		}
		if code != "" && code != "full" {
			// Not half a record: the next try puts it back whole.
			hbackTakeOff(id)
			return "", code
		}
	}
	return id, ""
}

// hbackTakeOff removes a record that did not come whole, not remembered as
// removed: the identifier is to be used again.
func hbackTakeOff(id string) {
	harchState.Lock()
	defer harchState.Unlock()
	if harchLoadLocked() {
		harchDeleteLocked(id)
	}
}

// hbackBrought is a file brought for one part, gone once it is read.
type hbackBrought struct{ *os.File }

func (b *hbackBrought) Close() error {
	err := b.File.Close()
	os.Remove(b.File.Name())
	return err
}

// hbackFormats is a copy's formats as they were, its pictures among them.
func hbackFormats(c hbackPart, files map[string]*zip.File) ([]byte, error) {
	b, err := hbackInside(files[c.File], harchPartMax)
	if err != nil || len(c.Pictures) == 0 {
		return b, err
	}
	things := clipFormats(b)
	for _, p := range c.Pictures {
		data, err := hbackInside(files[p.File], harchPartMax)
		if err != nil || p.N < 0 || p.N >= len(things) {
			return nil, errors.Join(err, errors.New("a picture is missing"))
		}
		things[p.N][p.Type] = data
	}
	return clipFormatsWrite(things), nil
}

// ── to another machine ───────────────────────────────────────────────────

func hbackCopyLocked() hbackCopy {
	out := hbackCopy{Set: hbackState.hbackSet, Keys: slices.Clone(hbackState.Keys), Packs: []*hbackPack{}}
	for _, p := range hbackState.packs {
		out.Packs = append(out.Packs, p)
	}
	return out
}

// hbackTake joins what another machine knew to what is known here: the later
// choice, every key, and every file.
func hbackTake(in hbackCopy) string {
	hbackState.Lock()
	defer hbackState.Unlock()
	if !hbackLoadLocked() {
		return "failed"
	}
	was := hbackState.hbackSaved
	was.Keys = slices.Clone(was.Keys)
	for _, k := range in.Keys {
		if k.ID == "" || k.Secret == "" || (k.Kind != "out" && k.Kind != "password") ||
			slices.ContainsFunc(hbackState.Keys, func(h hbackKey) bool { return h.ID == k.ID }) {
			continue
		}
		hbackState.Keys = append(hbackState.Keys, k)
	}
	if _, err := time.LoadLocation(in.Set.Zone); in.Set.Set > hbackState.Set && err == nil &&
		slices.Contains([]string{"out", "password", "none"}, in.Set.Mode) {
		hbackState.hbackSet = in.Set
	}
	if err := hbackSaveLocked(); err != nil {
		hbackState.hbackSaved = was
		return "failed"
	}
	for _, p := range in.Packs {
		if p == nil || !p.ok() {
			continue
		}
		next := *p
		if had := hbackState.packs[p.ID]; had != nil {
			next.Deleted, next.Lost = p.Deleted || had.Deleted, p.Lost || had.Lost
			items := map[string]hbackItem{}
			maps.Copy(items, p.Items)
			for id, it := range had.Items {
				if other, ok := items[id]; !ok || it.Changed >= other.Changed {
					items[id] = it
				}
			}
			next.Items = items
		}
		if err := hbackKeepLocked(&next); err != nil {
			return "failed"
		}
	}
	hbackKick()
	return ""
}

// hbackMoveRound takes it to the machine that has the role now, and says
// whether it is still here.
func hbackMoveRound(ctx context.Context) bool {
	if hostOff() || primaryIsPrimary() {
		return false
	}
	hbackState.Lock()
	if j := hbackState.job; j != nil {
		j.cancel()
		hbackState.Unlock()
		return true
	}
	if !hbackLoadLocked() || (hbackState.Set == 0 && len(hbackState.Keys) == 0 && len(hbackState.packs) == 0) {
		hbackState.Unlock()
		return false
	}
	b, err := json.Marshal(hbackCopyLocked())
	hbackState.Unlock()
	addr := hostAtRead()
	if err != nil || addr == "" {
		return true
	}
	road, err := hostRoadFor(addr)
	if err != nil {
		return true
	}
	defer road.Close()
	cctx, cancel := context.WithTimeout(ctx, hostMoveWait(int64(len(b))))
	defer cancel()
	resp, err := road.history(cctx, http.MethodPost, hbackPath, url.Values{"do": {"take"}}, bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return true
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		hostMoveSay(harchRefusal(resp))
		return true
	}
	hbackState.Lock()
	defer hbackState.Unlock()
	if primaryIsPrimary() {
		return false
	}
	hbackWipeLocked()
	return false
}

// hbackWipe removes it: the primary role ended with no machine taking it.
func hbackWipe() {
	hbackState.Lock()
	defer hbackState.Unlock()
	if j := hbackState.job; j != nil {
		j.cancel()
	}
	hbackWipeLocked()
}

func hbackWipeLocked() {
	if dir := hbackDir(); dir != "" {
		if err := os.RemoveAll(dir); err != nil {
			warnf("history backup: could not remove %s: %v", dir, err)
		}
	}
	hbackState.loaded = false
	hbackState.hbackSaved, hbackState.packs = hbackSaved{}, nil
	hbackState.problem = ""
}
