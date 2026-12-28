package main

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const tgMaxAccounts = 16
const tgAvatarMax = 12 << 10 // avatarMax in helper/telegram.

var tgHashRE = regexp.MustCompile(`^[0-9a-f]{32}$`)
var tgSessionRE = regexp.MustCompile(`^session-([0-9]+|legacy)$`)

func tgAccountOK(id string) bool {
	n, err := strconv.ParseInt(id, 10, 64)
	return err == nil && n > 0 && strconv.FormatInt(n, 10) == id
}

type tgSettings struct {
	Auto        bool     `json:"auto"`
	Paused      bool     `json:"paused"`
	Text        bool     `json:"text"`
	Images      bool     `json:"images"`
	Files       bool     `json:"files"`
	Screenshots bool     `json:"screenshots"`
	Excluded    []string `json:"excluded"`
	Limit       int      `json:"limit"`
}

func tgDefaults(upgrade bool) tgSettings {
	return tgSettings{Auto: upgrade, Text: true, Images: true, Files: true, Screenshots: true, Excluded: []string{}}
}

type tgAccount struct {
	Account  string `json:"account"`
	Name     string `json:"name"`
	Username string `json:"username"`
	Phone    string `json:"phone"`
	Avatar   string `json:"avatar,omitempty"`
	Valid    bool   `json:"valid"`
}

// Never serialize a profile or an app as the answer to a Mac; tgGiveApp
// names the two fields it gives.
type tgProfile struct {
	tgAccount
	Dir      string     `json:"dir"`
	Settings tgSettings `json:"settings"`
	Chat     *tgPeer    `json:"chat,omitempty"`  // nil: Saved Messages.
	Photo    string     `json:"photo,omitempty"` // The photo Avatar shows; none: a placeholder.
}

// The original app.json is also the atomic commit point for a switch. A
// session directory is allocated locally, never named by a request. Pending
// is a staged login; Active remains the choice to restore on cancel.
type tgApp struct {
	ID       int         `json:"api_id"`
	Hash     string      `json:"api_hash"`
	Since    int64       `json:"since,omitempty"`
	Version  int         `json:"version,omitempty"`
	Active   string      `json:"active,omitempty"`
	Pending  string      `json:"pending,omitempty"`
	Expected string      `json:"expected,omitempty"` // Reauthenticating a specific profile.
	Upgrade  bool        `json:"upgrade,omitempty"`
	Profiles []tgProfile `json:"profiles,omitempty"`
	Off      bool        `json:"off,omitempty"`    // Turned off, the accounts kept (telegram_keep.go).
	Keeper   *tgKeeper   `json:"keeper,omitempty"` // The computer that has the copy.
}

func (a *tgApp) profile(id string) *tgProfile {
	for i := range a.Profiles {
		if a.Profiles[i].Account == id {
			return &a.Profiles[i]
		}
	}
	return nil
}

// tgReadApp is the account list while Telegram is on. To everything that
// sends, chats or signs in, one that is off is as one never set up.
func tgReadApp() *tgApp {
	if a := tgReadKept(); a != nil && !a.Off {
		return a
	}
	return nil
}

// tgReadKept is the list on or off.
func tgReadKept() *tgApp {
	dir := tgDir()
	if dir == "" {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(dir, tgAppFile))
	if err != nil {
		return nil
	}
	return tgParseApp(b)
}

func tgParseApp(b []byte) *tgApp {
	var a tgApp
	if json.Unmarshal(b, &a) != nil || a.ID <= 0 || !tgHashRE.MatchString(a.Hash) || len(a.Profiles) > tgMaxAccounts {
		return nil
	}
	if a.Pending != "" && !tgSessionRE.MatchString(a.Pending) || a.Active != "" && a.profile(a.Active) == nil {
		return nil
	}
	if a.Expected != "" && (a.Pending == "" || a.profile(a.Expected) == nil) {
		return nil
	}
	if a.Version != 0 && a.Version != 2 {
		return nil
	}
	dirs := map[string]bool{a.Pending: true}
	ids := make(map[string]bool)
	for _, p := range a.Profiles {
		if !tgAccountOK(p.Account) || ids[p.Account] || (p.Valid || p.Dir != "") && (!tgSessionRE.MatchString(p.Dir) || dirs[p.Dir]) {
			return nil
		}
		dirs[p.Dir], ids[p.Account] = true, true
	}
	return &a
}

func (a *tgApp) save() error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return tgWrite(filepath.Join(tgDir(), tgAppFile), b)
}

// Round up so an item from earlier in this second is not picked up. The
// floor doubles as a generation, even for A -> B -> A in one second.
func (a *tgApp) resetSince() {
	a.Since = max(time.Now().Unix()+1, a.Since+1, tgRun.lastSince+1)
	tgRun.lastSince = a.Since
}

func (a *tgApp) stage() error {
	dir, err := os.MkdirTemp(tgDir(), "session-")
	if err != nil {
		return err
	}
	a.Pending = filepath.Base(dir)
	return nil
}

func (a *tgApp) session() string {
	if a.Pending != "" {
		return a.Pending
	}
	if p := a.profile(a.Active); p != nil && p.Valid {
		return p.Dir
	}
	return ""
}

// Move the old session once. A crash between rename and save is recoverable.
// Bind sent.json and the old automatic floor only to the identity of that
// session, never to a later login after a signed-out status.
func (a *tgApp) prepare() (string, error) {
	root := tgDir()
	if a.Version == 0 {
		dir := filepath.Join(root, "session-legacy")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		dest := filepath.Join(dir, tgSessionFile)
		if _, err := os.Stat(dest); os.IsNotExist(err) {
			if err := os.Rename(filepath.Join(root, tgSessionFile), dest); err != nil && !os.IsNotExist(err) {
				return "", err
			}
		}
		_, err := os.Stat(dest)
		if err != nil && !os.IsNotExist(err) {
			return "", err
		}
		a.Version, a.Pending, a.Upgrade = 2, "session-legacy", err == nil
	}
	if a.session() == "" {
		return "", nil // No implicit login after cancel or logout.
	}
	dir := filepath.Join(root, a.session())
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	keys, _ := json.Marshal(tgApp{ID: a.ID, Hash: a.Hash})
	if err := tgWrite(filepath.Join(dir, tgAppFile), keys); err != nil {
		return "", err
	}
	return dir, a.save()
}

func tgSnapshot() tgState {
	tgRun.Lock()
	defer tgRun.Unlock()
	st := tgRun.st
	app := tgReadApp()
	if app == nil {
		return tgOffState()
	}
	if primaryIsPrimary() {
		st.Primary, st.Copy = agentID(), app.copyInfo()
	}
	st.Accounts, st.Settings, st.Progress = []tgAccount{}, tgDefaults(false), map[string]int{}
	if st.State == "" {
		st.State = "starting"
	}
	st.AppID, st.Since, st.Account = app.ID, app.Since, app.Active
	st.Adding = app.Pending != ""
	if st.Error == "" && time.Now().Before(tgRun.saidUntil) {
		st.Error = tgRun.said
	}
	for _, p := range app.Profiles {
		st.Accounts = append(st.Accounts, p.tgAccount)
		if p.Account == app.Active {
			chat := p.chat()
			st.Settings, st.Chat = p.Settings, &chat
		}
	}
	for id, f := range tgRun.sending {
		if f.proc == tgRun.proc && f.account == st.Account {
			st.Progress[id] = f.progress
		}
	}
	return st
}

// Both the initial status and a login event must establish a concrete
// identity. Never choose a different account on a session mismatch.
func tgSignedInLocked(m map[string]any) {
	app, proc := tgReadApp(), tgRun.proc
	id, _ := m["account"].(string)
	tgRun.st = tgState{State: "failed", Error: "stale"}
	if proc == nil || app == nil || !primaryIsPrimary() || !tgAccountOK(id) || filepath.Base(proc.dir) != app.session() {
		return
	}
	var expiredDir string
	added := false
	p := app.profile(id)
	if app.Pending == "" {
		if id != app.Active || p == nil || !p.Valid {
			return
		}
	} else {
		if app.Expected != "" && app.Expected != id {
			tgRun.st.Error = "wrong-account"
			return
		}
		if p != nil && p.Valid {
			// Never replace a valid session with a duplicate login: that one
			// is ended, and the account selected as any sign-in selects it.
			tgRun.st = tgState{State: "starting"}
			if !proc.again {
				proc.again = true
				tgNoteDown("already-signed-in", "", id)
				go tgSignedInAgain(app.Pending, id)
			}
			return
		}
		if p == nil {
			if len(app.Profiles) >= tgMaxAccounts {
				tgRun.st.Error = "full"
				return
			}
			app.Profiles = append(app.Profiles, tgProfile{Settings: tgDefaults(app.Upgrade)})
			p = &app.Profiles[len(app.Profiles)-1]
		}
		if app.Upgrade && tgImportSent(id) != nil {
			tgRun.st.Error = "failed"
			return
		}
		if !app.Upgrade || app.Since <= 0 {
			app.resetSince()
		}
		expiredDir, added = p.Dir, true
		app.Expected = ""
		p.Dir, app.Active, app.Pending, app.Upgrade = app.Pending, id, "", false
	}
	name, _ := m["name"].(string)
	user, _ := m["username"].(string)
	phone, _ := m["phone"].(string)
	avatar, photo := tgAvatar(m["avatar"]), ""
	if id, _ := m["photo"].(string); id != "" && id == p.Photo && p.Avatar != "" {
		avatar, photo = p.Avatar, p.Photo // The photo itself, from an earlier run.
	}
	if len(name) > 256 {
		name = ""
	}
	if len(user) > 64 {
		user = ""
	}
	if len(phone) > 64 || !strings.ContainsAny(phone, "*\u2022\u2026") {
		phone = ""
	}
	p.Photo = photo
	p.tgAccount = tgAccount{Account: id, Name: name, Username: strings.TrimPrefix(user, "@"), Phone: phone, Avatar: avatar, Valid: true}
	if app.save() != nil {
		tgRun.st.Error = "failed"
		return
	}
	if added {
		tgNoteDown("signed-in", "", id)
	}
	if expiredDir != "" {
		os.RemoveAll(filepath.Join(tgDir(), expiredDir))
	}
	proc.owner = id
	tgRun.st = tgState{State: "on", Name: name, Account: id}
	// A backup of History that waited for this goes on (history_backup.go).
	hbackKick()
}

// On its own goroutine: the client's event reader, which found the duplicate,
// has to go on reading while that client is stopped.
func tgSignedInAgain(pending, id string) {
	ctx, cancel := context.WithTimeout(context.Background(), tgFirstWait)
	defer cancel()
	warning, code := tgChange(ctx, tgAsk{Do: "switch", Account: id, pending: pending})
	if code != "" {
		warnf("telegram: could not go back to the account signed in already: %s", code)
		return
	}
	tgRun.Lock()
	tgRun.said, tgRun.saidUntil = cmp.Or(warning, "already-signed-in"), time.Now().Add(tgSaidFor)
	tgRun.Unlock()
}

func tgAvatar(v any) string {
	s, _ := v.(string)
	if data, err := base64.StdEncoding.DecodeString(s); err != nil || len(data) > tgAvatarMax {
		return ""
	}
	return s
}

// The client has the photo itself, after the placeholder in the sign-in.
func tgPictureLocked(m map[string]any) {
	tgPictureForLocked(tgRun.proc, m)
}

func tgPictureForLocked(proc *tgProc, m map[string]any) []byte {
	app := tgReadApp()
	id, _ := m["account"].(string)
	photo, _ := m["photo"].(string)
	avatar := tgAvatar(m["avatar"])
	if proc == nil || app == nil || !tgAccountOK(id) || avatar == "" || len(photo) > 20 {
		return nil
	}
	p := app.profile(id)
	if p == nil || !p.Valid {
		return nil
	}
	switch {
	case proc == tgRun.proc:
		if proc.owner != id {
			return nil
		}
	case tgRun.talk[id] == proc:
		if p.Dir != filepath.Base(proc.dir) {
			return nil
		}
	default:
		return nil
	}
	if p.Avatar != avatar || p.Photo != photo {
		p.Avatar, p.Photo = avatar, photo
		app.save() // Optional: the next run asks again.
	}
	line, _ := json.Marshal(map[string]any{"event": "avatar", "account": id, "photo": photo, "avatar": avatar})
	return line
}

func tgAvatarEvent(proc *tgProc, turn int, m map[string]any) {
	tgRun.Lock()
	var line []byte
	if !tgRun.stopping && (turn < 0 || turn == tgRun.turn && proc == tgRun.proc) {
		line = tgPictureForLocked(proc, m)
	}
	tgRun.Unlock()
	if line != nil {
		tgTalkBroadcast(proc, line)
	}
}

func tgSignedOutLocked() {
	tgRun.st = tgState{State: "signed-out"}
	app := tgReadApp()
	if app == nil {
		return
	}
	if app.Pending == "" {
		if p := app.profile(app.Active); p != nil {
			if p.Valid {
				tgNoteDown("signed-out", "", p.Account)
			}
			// An expired session still identifies the destination. Only a
			// deliberate logout clears it; nothing can be sent until reauth.
			p.Valid = false
		}
	}
	app.Upgrade = false
	if app.save() != nil {
		tgRun.st = tgState{State: "failed", Error: "failed"}
	}
}

func tgEvent(turn int, ev string, m map[string]any) {
	str := func(k string) string { s, _ := m[k].(string); return s }
	tgSet(turn, func(st *tgState) {
		switch ev {
		case "progress":
			progress, ok := m["progress"].(float64)
			for _, f := range tgRun.sending {
				if ok && f.proc == tgRun.proc && f.item == str("item") && progress >= 0 && progress <= 100 {
					f.progress = int(progress)
				}
			}
		case "qr":
			exp, _ := m["expires"].(float64)
			*st = tgState{State: "qr", QR: str("url"), Expires: int64(exp)}
		case "requesting-code":
			*st = tgState{State: "requesting-code"}
		case "code":
			at, _ := m["resend_at"].(float64)
			*st = tgState{State: "code", Delivery: str("delivery"), ResendAt: int64(at)}
		case "password":
			*st = tgState{State: "password", Hint: str("hint")}
		case "signed-in":
			tgSignedInLocked(m)
		case "avatar":
			tgPictureLocked(m)
		case "signed-out":
			tgSignedOutLocked()
		case "login-failed":
			code := tgCode(m["error"])
			if code == "cancelled" {
				code = ""
			}
			*st = tgState{State: "signed-out", Error: code}
		}
	})
}

func tgCode(v any) string {
	code, _ := v.(string)
	switch code {
	case "busy", "bad-args", "bad-app", "bad-phone", "bad-code", "code-expired", "no-delivery", "wrong-password", "flood", "signed-out", "cancelled", "too-large", "no-chat", "missing", "failed":
		return code
	}
	return "failed"
}

func tgControl(ctx context.Context, a tgAsk) (tgState, string) {
	if !primaryIsPrimary() {
		return tgState{}, "not-primary"
	}
	var code, warning string
	var sent map[string]int
	var chats []tgChat
	switch a.Do {
	case "status":
		tgKeeperHere(tgFrom(ctx))
		tgEnsure()
	case "on", "off", "enable", "disable", "add", "cancel", "switch", "logout", "remove":
		warning, code = tgChange(ctx, a)
	case "lookup":
		sent, code = tgLookup(ctx, a)
	case "chats":
		chats, code = tgChats(ctx, a)
	case "settings", "stop", "chat":
		code = tgConfigure(a)
	case "login", "phone", "code", "resend", "password":
		code = tgLogin(ctx, a)
	default:
		code = "bad-args"
	}
	st := tgSnapshot()
	if warning != "" {
		st.Error = warning
	}
	if sent != nil {
		if st.Account != a.Account {
			return st, "stale"
		}
		st.Sent, st.Checked = &sent, a.Check
	}
	if chats != nil {
		st.Chats = &chats
	}
	return st, code
}

func tgLogin(ctx context.Context, a tgAsk) string {
	req := map[string]any{"op": a.Do}
	switch a.Do {
	case "phone", "code", "password":
		value := map[string]string{"phone": a.Phone, "code": a.Code, "password": a.Password}[a.Do]
		if value == "" {
			return "bad-args"
		}
		req[a.Do] = value
	}
	tgEnsure()
	tgRun.Lock()
	app, p := tgReadApp(), tgRun.proc
	if app == nil {
		tgRun.Unlock()
		return "off"
	}
	if p == nil || tgRun.stopping || tgRun.st.State == "starting" || app.Upgrade {
		tgRun.Unlock()
		return "not-ready"
	}
	if app.Pending == "" || filepath.Base(p.dir) != app.Pending || ctx.Err() != nil || !primaryIsPrimary() {
		tgRun.Unlock()
		return "stale"
	}
	want := "signed-out"
	switch a.Do {
	case "login", "phone":
		// The drawer starts QR on entry. Switching methods or refreshing
		// replaces that attempt in the client, without replacing the account.
		if tgRun.st.State == "qr" {
			want = "qr"
		}
	case "code", "resend":
		want = "code"
	case "password":
		want = "password"
	}
	if p.authBusy || tgRun.st.State != want {
		tgRun.Unlock()
		return "busy"
	}
	wait := p.submit(req)
	p.authBusy = wait != nil
	tgRun.Unlock()
	if wait == nil {
		return "busy"
	}
	actx, cancel := context.WithTimeout(ctx, tgAskWait)
	defer cancel()
	m, err := wait(actx)
	tgRun.Lock()
	defer tgRun.Unlock()
	p.authBusy = false
	if p.again {
		return "" // It succeeded, and its client may be gone by now.
	}
	if tgRun.proc != p {
		return "stale"
	}
	if err != nil {
		return "unreachable"
	}
	if m["ok"] != true && !(a.Do == "login" && m["error"] == "busy") {
		return tgCode(m["error"])
	}
	return ""
}

// The only changes that replace the running client. They neither reuse a
// connection across identities nor implicitly select a fallback on logout.
func tgChange(ctx context.Context, a tgAsk) (warning, code string) {
	tgLife.Lock()
	defer tgLife.Unlock()
	if !primaryIsPrimary() || ctx.Err() != nil {
		return "", "stale"
	}
	tgRun.Lock()
	defer func() {
		tgRun.stopping = false
		tgRun.Unlock()
		if (code == "" || code == "not-ready") && a.Do != "disable" {
			tgEnsure()
		}
	}()
	root, app, by := tgDir(), tgReadKept(), tgFrom(ctx)
	if root == "" {
		return "", "failed"
	}
	if a.pending != "" && (app == nil || app.Pending != a.pending) {
		return "", "stale" // That sign-in was cancelled or replaced meanwhile.
	}
	tgRun.said = ""
	tgRun.saidUntil = time.Time{}
	if a.Do == "on" || a.Do == "off" {
		return "", tgSwitchLocked(app, a.Do == "off", by)
	}
	if a.Do == "enable" || a.Do == "disable" {
		if a.Do == "enable" {
			a.AppHash = strings.ToLower(strings.TrimSpace(a.AppHash))
			if a.AppID <= 0 || a.AppID > 1<<31-1 || !tgHashRE.MatchString(a.AppHash) {
				return "", "bad-args"
			}
			if app == nil {
				if _, err := os.Stat(filepath.Join(root, tgAppFile)); !os.IsNotExist(err) {
					return "", "failed" // Never overwrite an unreadable account list.
				}
			}
			if app != nil && app.ID == a.AppID && app.Hash == a.AppHash {
				return "", tgSwitchLocked(app, false, by)
			}
			if app != nil && app.Off {
				// An Out! from before the switch shows nothing of the accounts
				// here, so it cannot have meant to end them.
				return "", "kept"
			}
			if app != nil && (app.Version == 0 || app.Upgrade) {
				// Do not lose an as-yet unidentified legacy session's receipts.
				return "", "not-ready"
			}
		}
		if app != nil {
			tgRun.lastSince = max(tgRun.lastSince, app.Since)
		}
		tgDrainLocked()
		if a.Do == "disable" {
			tgNoteDown("disable", by, "")
		} else if app != nil {
			tgNoteDown("credentials", by, "")
		}
		tgRun.Unlock()
		// Revocation still has its own deadline if the requesting Mac leaves.
		warning, code = tgEndAll(context.WithoutCancel(ctx), root, a.Do == "disable")
		tgRun.Lock()
		if a.Do == "disable" || code != "" {
			return warning, code
		}
		// Changing API credentials revokes sessions, not the owner's list,
		// settings or receipt history. Reauthentication binds by ID again.
		if app == nil {
			app = &tgApp{Version: 2}
		}
		app.ID, app.Hash, app.Active, app.Pending = a.AppID, a.AppHash, "", ""
		app.Expected = ""
		for i := range app.Profiles {
			app.Profiles[i].Dir, app.Profiles[i].Valid = "", false
		}
		if os.MkdirAll(root, 0o700) != nil || os.Chmod(root, 0o700) != nil || app.stage() != nil || app.save() != nil {
			return warning, "failed"
		}
		return warning, ""
	}
	if app == nil || app.Off {
		return "", "off"
	}
	if app.Version != 2 || app.Upgrade {
		return "", "not-ready"
	}
	var discard string
	switch a.Do {
	case "add":
		if app.Pending != "" {
			return "", "busy"
		}
		if a.Account != "" {
			p := app.profile(a.Account)
			if p == nil || p.Valid {
				return "", "stale"
			}
			app.Expected = a.Account
		}
		if app.stage() != nil {
			return "", "failed"
		}
	case "cancel":
		if app.Pending == "" {
			return "", ""
		}
		discard, app.Pending, app.Expected = app.Pending, "", ""
	case "switch", "logout", "remove":
		p := app.profile(a.Account)
		if p == nil {
			return "", "stale"
		}
		if a.Do == "switch" {
			if !p.Valid {
				return "", "signed-out"
			}
			if app.Active == a.Account && app.Pending == "" {
				return "", ""
			}
			discard, app.Pending, app.Expected = app.Pending, "", ""
			if app.Active != a.Account {
				app.Active = a.Account
				app.resetSince()
			}
		} else {
			if app.Pending != "" {
				return "", "busy"
			}
			discard, p.Dir, p.Valid = p.Dir, "", false
			if app.Active == a.Account {
				app.Active = ""
			}
			if a.Do == "remove" {
				for i := range app.Profiles {
					if app.Profiles[i].Account == a.Account {
						app.Profiles = append(app.Profiles[:i], app.Profiles[i+1:]...)
						break
					}
				}
			}
		}
	}
	tgDrainLocked()
	if app.save() != nil {
		return "", "failed"
	}
	if a.Do == "logout" || a.Do == "remove" {
		tgNoteDown(a.Do, by, a.Account)
	}
	if discard != "" {
		dir := filepath.Join(root, discard)
		tgRun.Unlock()
		if !tgLogout(ctx, dir) {
			warning = "not-signed-out"
		}
		err := os.RemoveAll(dir)
		tgRun.Lock()
		if err != nil {
			return warning, "failed"
		}
	}
	if a.Do == "remove" {
		if err := os.Remove(tgSentPath(a.Account)); err != nil && !os.IsNotExist(err) {
			return warning, "failed"
		}
	}
	return warning, ""
}

// Revocation is best effort even if the supervisor was not running. The
// client has its old credentials until this finishes. End orphaned sessions
// from an interrupted removal as well as those in the current account list.
func tgLogout(ctx context.Context, dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, tgSessionFile)); err != nil {
		return os.IsNotExist(err)
	}
	if ctx.Err() != nil {
		return false
	}
	bin := strings.TrimSpace(os.Getenv(tgBinEnv))
	if bin == "" {
		bin = filepath.Join(tgDir(), "subnsub-telegram"+exeSuffix())
	}
	p, err := tgStart(bin, dir, -1)
	if err != nil {
		return false
	}
	defer p.stop()
	lctx, cancel := context.WithTimeout(ctx, tgAskWait)
	defer cancel()
	m, err := p.ask(lctx, map[string]any{"op": "logout"})
	return err == nil && (m["ok"] == true || m["error"] == "signed-out")
}

func tgEndAll(parent context.Context, root string, disable bool) (warning, code string) {
	ctx, cancel := context.WithTimeout(parent, tgFirstWait)
	defer cancel()
	entries, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", "failed"
	}
	if !tgLogout(ctx, root) {
		warning = "not-signed-out"
	}
	for _, e := range entries {
		if e.IsDir() && tgSessionRE.MatchString(e.Name()) {
			dir := filepath.Join(root, e.Name())
			if !tgLogout(ctx, dir) {
				warning = "not-signed-out"
			}
			if !disable && os.RemoveAll(dir) != nil {
				code = "failed"
			}
		}
	}
	if disable {
		if os.RemoveAll(root) != nil {
			code = "failed"
		}
	} else if err := os.Remove(filepath.Join(root, tgSessionFile)); err != nil && !os.IsNotExist(err) {
		code = "failed"
	}
	return warning, code
}
