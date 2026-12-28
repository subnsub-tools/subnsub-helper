package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

// Both hops are versioned: an old out, member helper or primary must fail
// closed rather than dropping the destination account or generation. These
// paths are dispatched only by hostServe for a member's authenticated key.
const (
	tgOp       = "telegram-v2"
	tgSendOp   = "telegram-send-v2"
	tgPath     = "/v1/host/telegram-v2"
	tgSendPath = "/v1/host/telegram-v2/send"
	tgTextMax  = 1 << 20
	tgReplyMax = 64 << 10
)

type tgState struct {
	State    string          `json:"state"`
	QR       string          `json:"qr,omitempty"`
	Expires  int64           `json:"expires,omitempty"`
	Name     string          `json:"name,omitempty"`
	Hint     string          `json:"hint,omitempty"`
	Error    string          `json:"error,omitempty"`
	Delivery string          `json:"delivery,omitempty"`
	ResendAt int64           `json:"resend_at,omitempty"`
	AppID    int             `json:"api_id"`
	Account  string          `json:"account"`
	Adding   bool            `json:"adding"`
	Accounts []tgAccount     `json:"accounts"`
	Settings tgSettings      `json:"settings"`
	Since    int64           `json:"since"`
	Progress map[string]int  `json:"progress"`
	Sent     *map[string]int `json:"sent,omitempty"`
	Checked  bool            `json:"checked,omitempty"` // Telegram itself was asked about Sent.
	Chat     *tgChat         `json:"chat,omitempty"`
	Chats    *[]tgChat       `json:"chats,omitempty"`
	// telegram_keep.go: the computer that answers, who keeps the copy, and
	// while off, the accounts still signed in, whether they are gone though
	// nobody removed them, and who turned it off.
	Primary string      `json:"primary,omitempty"`
	Copy    *tgCopyInfo `json:"copy,omitempty"`
	Kept    *[]string   `json:"kept,omitempty"`
	Lost    bool        `json:"lost,omitempty"`
	Last    *tgLast     `json:"last,omitempty"`
}

type tgAsk struct {
	Do       string      `json:"do,omitempty"`
	AppID    int         `json:"api_id,omitempty"`
	AppHash  string      `json:"api_hash,omitempty"`
	Password string      `json:"password,omitempty"`
	Phone    string      `json:"phone,omitempty"`
	Code     string      `json:"code,omitempty"`
	Account  string      `json:"account,omitempty"`
	Settings *tgSettings `json:"settings,omitempty"`
	Item     string      `json:"item,omitempty"`
	Items    []string    `json:"items"`
	// With "lookup": only those Telegram says are still there.
	Check    bool   `json:"check,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Since    int64  `json:"since,omitempty"`
	Manual   bool   `json:"manual,omitempty"`
	ResendID string `json:"resend_id,omitempty"`
	Chat     string `json:"chat,omitempty"` // tgSelf or a chat's ID, as listed.
	Query    string `json:"query,omitempty"`
	// Only from the helper itself: the sign-in this change is meant for.
	pending string
}

func tgRefusal(code string) json.RawMessage {
	b, _ := json.Marshal(map[string]any{"ok": false, "error": code})
	return b
}

func tgDispatch(ctx context.Context, ask putAsk, text []byte) json.RawMessage {
	if ask.Op == tgSendOp {
		mid, code := tgSend(ctx, ask, text)
		if code != "" {
			return tgRefusal(code)
		}
		b, _ := json.Marshal(map[string]any{"ok": true, "message_id": mid})
		return b
	}
	if ask.Op != tgOp {
		return tgRefusal("bad-args")
	}
	switch ask.Do {
	case "app":
		return tgGiveApp()
	case "copy":
		return tgGiveCopy(ctx)
	}
	var st tgState
	var code string
	if ask.Do == "restore" {
		if code = tgRestore(ctx, text); code == "" {
			tgEnsure()
		}
		st = tgSnapshot()
	} else {
		st, code = tgControl(ctx, ask.tgAsk)
	}
	if code != "" {
		st.Error = code
	}
	answer := struct {
		OK bool `json:"ok"`
		tgState
	}{code == "", st}
	b, _ := json.Marshal(answer)
	// Avatars are optional; account IDs and lookup results are not. The one
	// in use keeps its avatar the longest.
	for _, current := range []bool{false, true} {
		for i := len(answer.Accounts) - 1; i >= 0 && len(b) >= tgReplyMax; i-- {
			if a := &answer.Accounts[i]; a.Avatar != "" && (a.Account == answer.Account) == current {
				a.Avatar = ""
				b, _ = json.Marshal(answer)
			}
		}
	}
	if len(b) >= tgReplyMax {
		return tgRefusal("failed")
	}
	return b
}

// The owner's api_id and api_hash, for Out!'s chats on one of their Macs:
// entered once for the backups, they are not asked for again there. Only this
// answer and the copy (tgGiveCopy) carry the hash. It goes where every other answer
// does, to this user's put.sock or to a member's key on the tunnel, and holds
// no account, session or chat.
func tgGiveApp() json.RawMessage {
	if !primaryIsPrimary() {
		return tgRefusal("not-primary")
	}
	tgRun.Lock()
	app := tgReadApp()
	tgRun.Unlock()
	if app == nil {
		return tgRefusal("off")
	}
	b, _ := json.Marshal(map[string]any{"ok": true, "api_id": app.ID, "api_hash": app.Hash})
	return b
}

// On the tunnel, the same JSON line as on put.sock followed by the text
// bytes (if any). No account data or credentials in URLs.
func (h *directHandler) tgServe(w http.ResponseWriter, r *http.Request, agent string) {
	if r.Method != http.MethodPost || r.URL.Path != tgPath && r.URL.Path != tgSendPath {
		h.refuse(w, http.StatusNotFound, "unknown-frame")
		return
	}
	maxBody := int64(6*putLineMax + 1 + tgCopyMax) // JSON escaping on the member, and a copy to restore
	if r.URL.Path == tgSendPath {
		maxBody += tgTextMax
	}
	if r.ContentLength <= 0 || r.ContentLength > maxBody {
		h.refuse(w, http.StatusBadRequest, "bad-args")
		return
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	line, text, ok := bytes.Cut(b, []byte{'\n'})
	var ask putAsk
	if err != nil || int64(len(b)) != r.ContentLength || !ok || len(line) > 6*putLineMax || json.Unmarshal(line, &ask) != nil ||
		r.URL.Path == tgPath && (ask.Op != tgOp || ask.Do != "restore" && len(text) != 0 ||
			ask.Do == "restore" && (len(text) == 0 || len(text) > tgCopyMax || int64(len(text)) != ask.Size)) ||
		r.URL.Path == tgSendPath && (ask.Op != tgSendOp || ask.Kind == "text" && int64(len(text)) != ask.Size || ask.Kind != "text" && len(text) != 0) {
		h.refuse(w, http.StatusBadRequest, "bad-args")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(tgDispatch(context.WithValue(r.Context(), tgFromKey{}, agent), ask, text))
}

type tgRoad interface {
	tgCall(context.Context, string, []byte) (json.RawMessage, error)
}

func (t *hostTunnel) tgCall(ctx context.Context, path string, body []byte) (json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://tailcat"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := t.hc.Do(req)
	if err != nil {
		t.silent()
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotFound {
		return tgRefusal("unknown-op"), nil // Primary predates the account-bound protocol.
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, tgReplyMax))
	if err != nil || resp.StatusCode != http.StatusOK || len(b) >= tgReplyMax || !json.Valid(b) {
		return nil, errors.New("invalid telegram response")
	}
	return b, nil
}

func tgTake(c net.Conn, r *bufio.Reader, size int64) []byte {
	if putAnswer(c, map[string]any{"ok": true, "send": true}) != nil {
		return nil
	}
	c.SetReadDeadline(time.Now().Add(time.Minute))
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil
	}
	c.SetReadDeadline(time.Time{})
	return b
}

// Text, and a copy to restore, keep the put.sock handshake: {ok:true,send:true}, exactly Size
// bytes, then the final receipt. A file uses only its hosted Shelf ID.
func tgLocal(c net.Conn, r *bufio.Reader, ask putAsk) {
	defer c.Close()
	path, timeout := tgPath, tgFirstWait+tgAskWait
	var text []byte
	if ask.Op == tgSendOp {
		path, timeout = tgSendPath, tgSendWait+time.Minute
		if !tgAccountOK(ask.Account) || ask.Since <= 0 {
			putAnswer(c, tgRefusal("stale"))
			return
		}
		if !sessLooksUUID(ask.ID) || ask.Kind != "text" && ask.Kind != "file" || ask.ResendID != "" && !sessLooksUUID(ask.ResendID) {
			putAnswer(c, tgRefusal("bad-args"))
			return
		}
		if ask.Kind == "text" {
			if ask.Size <= 0 || ask.Size > tgTextMax {
				putAnswer(c, tgRefusal("bad-args"))
				return
			}
			if text = tgTake(c, r, ask.Size); text == nil {
				return
			}
		}
	} else if ask.Op != tgOp || ask.Do == "restore" && (ask.Size <= 0 || ask.Size > tgCopyMax) {
		putAnswer(c, tgRefusal("bad-args"))
		return
	} else if ask.Do == "restore" {
		if text = tgTake(c, r, ask.Size); text == nil {
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if primaryIsPrimary() {
		putAnswer(c, tgDispatch(ctx, ask, text))
		return
	}
	addr := hostAtRead()
	if addr == "" {
		putAnswer(c, tgRefusal("no-primary"))
		return
	}
	road, err := hostRoadFor(addr)
	if err != nil {
		putAnswer(c, tgRefusal("unavailable"))
		return
	}
	defer road.Close()
	tr, ok := road.(tgRoad)
	if !ok {
		putAnswer(c, tgRefusal("unavailable"))
		return
	}
	line, _ := json.Marshal(ask)
	b, err := tr.tgCall(ctx, path, append(append(line, '\n'), text...))
	if err != nil {
		putAnswer(c, tgRefusal("unreachable"))
		return
	}
	putAnswer(c, b)
}
