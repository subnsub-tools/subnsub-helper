package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

// Receipts belong to the Telegram user, not a replaceable login directory.
// Append one per success rather than evicting early successes in a batch or
// rewriting the whole history for each item. Bind each intentional resend's
// retry key (the client's item UUID) to the Shelf UUID in our ledger.
type tgReceipt struct {
	Item      string `json:"item"`
	MessageID int    `json:"message_id"`
	Chat      string `json:"chat,omitempty"` // None: Saved Messages.
}

// Each chat has receipts of its own: an item kept in Saved Messages has not
// been sent to a group, and one waiting for the first never goes to the other.
func tgKey(chat, item string) string {
	if chat == "" || chat == tgSelf {
		return item
	}
	return chat + "/" + item
}

func tgSentPath(account string) string {
	return filepath.Join(tgDir(), "sent-"+account+".jsonl")
}

func tgImportSent(account string) error {
	b, err := os.ReadFile(filepath.Join(tgDir(), tgSentFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var ids []string
	if err := json.Unmarshal(b, &ids); err != nil {
		return err
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	for _, id := range ids {
		if err := enc.Encode(tgReceipt{Item: strings.ToLower(id)}); err != nil {
			return err
		}
	}
	return tgWrite(tgSentPath(account), out.Bytes())
}

func (r tgReceipt) record(sent map[string]int) {
	id, _, _ := strings.Cut(r.Item, ":")
	if _, exists := sent[tgKey(r.Chat, id)]; !exists {
		sent[tgKey(r.Chat, id)] = r.MessageID
	}
	sent[tgKey(r.Chat, r.Item)] = r.MessageID
}

// A malformed or unreadable ledger is NOT an empty ledger. Keep the cache
// only in the owning process, with all access serialized by tgRun.
func tgSentLocked(account string) (map[string]int, error) {
	p := tgRun.proc
	if p != nil && p.receipts != nil && p.owner == account {
		return p.receipts, nil
	}
	sent := map[string]int{}
	f, err := os.Open(tgSentPath(account))
	if err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var r tgReceipt
			if json.Unmarshal(sc.Bytes(), &r) != nil || r.Item == "" {
				return nil, errors.New("invalid receipt")
			}
			r.record(sent)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if p != nil && p.owner == account {
		p.receipts = sent
	}
	return sent, nil
}

func (r tgReceipt) append(account string) error {
	f, err := os.OpenFile(tgSentPath(account), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if err = json.NewEncoder(f).Encode(r); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// tgLookup is which of these items were sent, by the receipts here; with
// Check, which of them Telegram still has.
func tgLookup(ctx context.Context, a tgAsk) (map[string]int, string) {
	sent, at, code := tgReceipts(a)
	if code != "" || !a.Check || len(sent) == 0 {
		return sent, code
	}
	var messages []int
	for _, mid := range sent {
		if mid > 0 {
			messages = append(messages, mid)
		}
	}
	found := map[int]int64{}
	if len(messages) > 0 {
		if found, code = tgPackLook(ctx, at, messages); code != "" {
			return nil, code
		}
	}
	// One whose message has no number here cannot be looked for: it is not
	// said to be there.
	maps.DeleteFunc(sent, func(_ string, mid int) bool {
		_, there := found[mid]
		return !there
	})
	return sent, ""
}

func tgReceipts(a tgAsk) (map[string]int, tgPlace, string) {
	var at tgPlace
	if a.Items == nil || len(a.Items) > 100 {
		return nil, at, "bad-args"
	}
	tgRun.Lock()
	defer tgRun.Unlock()
	app := tgReadApp()
	if tgRun.stopping || app == nil || a.Account == "" || a.Account != app.Active {
		return nil, at, "stale"
	}
	profile := app.profile(a.Account)
	chat := profile.chat().ID
	if a.Chat != "" && a.Chat != chat {
		return nil, at, "stale"
	}
	at.Account = a.Account
	if chat != tgSelf {
		at.Chat, at.Hash = chat, profile.Chat.Hash
	}
	sent, err := tgSentLocked(a.Account)
	if err != nil {
		return nil, at, "failed"
	}
	result := map[string]int{}
	for _, id := range a.Items {
		if !sessLooksUUID(id) {
			return nil, at, "bad-args"
		}
		if mid, ok := sent[tgKey(chat, strings.ToLower(id))]; ok {
			result[id] = mid
		}
	}
	return result, at, ""
}

type tgFlight struct {
	proc            *tgProc
	account, item   string
	manual, stopped bool
	progress        int
	done            chan struct{}
}

// The original ask owns its slot until the answer, including when racing a
// stop. Do not let a stuck client keep uploading after acknowledging a stop.
func (f *tgFlight) stop() {
	if f.stopped {
		return
	}
	f.stopped = true
	wait := f.proc.submit(map[string]any{"op": "stop", "item": f.item})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), tgAskWait)
		defer cancel()
		if wait != nil {
			wait(ctx)
		}
		select {
		case <-f.done:
		case <-ctx.Done():
			tgRun.Lock()
			// The upload may have completed without an answer to stop.
			select {
			case <-f.done:
			default:
				f.proc.cmd.Process.Kill()
			}
			tgRun.Unlock()
		}
	}()
}

func tgConfigure(a tgAsk) string {
	tgRun.Lock()
	defer tgRun.Unlock()
	app := tgReadApp()
	if tgRun.stopping || app == nil || a.Account == "" || app.Active != a.Account || app.Pending != "" {
		return "stale"
	}
	if a.Do == "stop" {
		if !sessLooksUUID(a.Item) {
			return "bad-args"
		}
		if f := tgRun.sending[strings.ToLower(a.Item)]; f != nil && f.account == a.Account {
			f.stop()
		}
		return ""
	}
	if a.Do == "chat" {
		return tgChoose(app, a)
	}
	s := a.Settings
	if s == nil || s.Limit < 0 || s.Limit > 2048 || len(s.Excluded) > putMaxPeers {
		return "bad-args"
	}
	for _, mac := range s.Excluded {
		if !putAgentRE.MatchString(mac) {
			return "bad-args"
		}
	}
	if s.Excluded == nil {
		s.Excluded = []string{}
	}
	p := app.profile(a.Account)
	// A broader filter must not silently collect previously excluded items.
	old := p.Settings
	if old.Paused && !s.Paused || !old.Auto && s.Auto || old.Text != s.Text || old.Files != s.Files ||
		old.Images != s.Images || old.Screenshots != s.Screenshots || old.Limit != s.Limit || !slices.Equal(old.Excluded, s.Excluded) {
		app.resetSince()
	}
	p.Settings = *s
	if app.save() != nil {
		return "failed"
	}
	for _, f := range tgRun.sending {
		if s.Paused || !s.Auto && !f.manual {
			f.stop()
		}
	}
	return ""
}

func tgSend(ctx context.Context, ask putAsk, text []byte) (int, string) {
	if !primaryIsPrimary() {
		return 0, "not-primary"
	}
	if !sessLooksUUID(ask.ID) || ask.ResendID != "" && (!sessLooksUUID(ask.ResendID) || strings.EqualFold(ask.ResendID, ask.ID)) {
		return 0, "bad-args"
	}
	id := strings.ToLower(ask.ID)
	item, key := id, id
	if ask.ResendID != "" {
		item = strings.ToLower(ask.ResendID)
		key = id + ":" + item
	}
	tgEnsure()
	tgRun.Lock()
	defer tgRun.Unlock()
	app := tgReadApp()
	if app == nil {
		return 0, "off"
	}
	if tgRun.stopping || app.Pending != "" || ask.Account == "" || ask.Account != app.Active || ask.Since <= 0 || ask.Since != app.Since {
		return 0, "stale"
	}
	profile := app.profile(ask.Account)
	settings := profile.Settings
	if settings.Paused || !ask.Manual && !settings.Auto {
		return 0, "stale"
	}
	chat := profile.chat().ID
	if ask.Chat == "" && chat != tgSelf {
		// An Out! or a helper on the way from before the choice: it would
		// say Saved Messages. Nothing goes to a chat it does not name.
		return 0, "unknown-op"
	}
	if ask.Chat != "" && ask.Chat != chat {
		return 0, "stale"
	}
	p := tgRun.proc
	if p == nil || tgRun.st.State == "starting" {
		return 0, "not-ready"
	}
	if !profile.Valid || tgRun.st.State == "signed-out" {
		return 0, "signed-out"
	}
	if tgRun.st.State != "on" || p.owner != ask.Account || filepath.Base(p.dir) != profile.Dir {
		return 0, "stale"
	}
	if tgRun.sending[id] != nil || len(tgRun.sending) >= 8 {
		return 0, "busy"
	}
	for _, f := range tgRun.sending {
		if f.item == item {
			return 0, "busy"
		}
	}
	sent, err := tgSentLocked(ask.Account)
	if err != nil {
		return 0, "failed"
	}
	if mid, ok := sent[tgKey(chat, key)]; ok {
		return mid, ""
	}
	req := map[string]any{"op": ask.Kind, "item": item}
	receipt := tgReceipt{Item: key}
	if chat != tgSelf {
		req["chat"] = map[string]any{"id": chat, "hash": profile.Chat.Hash}
		receipt.Chat = chat
	}
	switch ask.Kind {
	case "text":
		if len(text) == 0 || len(text) > tgTextMax || !utf8.Valid(text) {
			return 0, "bad-args"
		}
		req["text"] = string(text)
	case "file":
		// A different Mac may have hosted it. No local bytes, public URL,
		// or tailnet link are needed to use an existing copy.
		it, ok := hostFind(id)
		if !ok {
			return 0, "not-hosted"
		}
		req["path"], req["name"] = filepath.Join(hostDir(), it.Token), it.Name
	default:
		return 0, "bad-args"
	}
	if ctx.Err() != nil || !primaryIsPrimary() {
		return 0, "cancelled"
	}
	wait := p.submit(req)
	if wait == nil {
		return 0, "busy"
	}
	f := &tgFlight{proc: p, account: ask.Account, item: item, manual: ask.Manual, done: make(chan struct{})}
	if tgRun.sending == nil {
		tgRun.sending = map[string]*tgFlight{}
	}
	tgRun.sending[id] = f
	tgRun.Unlock()
	// Keep the reservation and record the outcome even if the originating
	// Mac disconnects. A retry can then recover the original message ID.
	sctx, cancel := context.WithTimeout(context.Background(), tgSendWait)
	m, err := wait(sctx)
	cancel()
	if errors.Is(err, context.DeadlineExceeded) {
		p.cmd.Process.Kill()
		<-p.done
	}
	tgRun.Lock()
	delete(tgRun.sending, id)
	close(f.done)
	if err != nil {
		if f.stopped {
			return 0, "cancelled"
		}
		return 0, "unreachable"
	}
	if m["ok"] != true {
		code := tgCode(m["error"])
		if code == "signed-out" && tgRun.proc == p {
			tgSignedOutLocked()
		}
		return 0, code
	}
	mid, _ := m["message_id"].(float64)
	receipt.MessageID = int(mid)
	if receipt.append(f.account) != nil {
		p.receipts = nil
		return 0, "failed"
	}
	receipt.record(sent)
	if current := tgRun.proc; current != p {
		if current != nil && current.owner == f.account {
			current.receipts = nil // A restart raced this answer.
		}
		return 0, "stale"
	}
	return receipt.MessageID, ""
}
