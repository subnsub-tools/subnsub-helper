package main

/* ── the cloud cards' keys, kept here, and their providers asked from here ──

   The Dashboard's cloud cards (today-modules.js: Oracle Cloud, Firewalls and
   the rest) used to send the provider's key with every reading to the
   site's server, which signed the provider's requests with it and answered.
   Since 2026-12-13 the keys belong to the account's main helper: every
   request to a provider is made by the helper, and the browser only shows
   what the helper passes on. All thirteen cards are here since 2026-12-14.

   So a key is kept HERE, on the account's main helper, in a file only
   this user can read (cloud-keys.json in the configuration directory), and
   every request to the provider is made from here. The page hands a key
   over once (cloud-key, a signed command, on the tunnel alone) and from
   then on names it by an id: what it reads back is the key's public names
   (an Oracle Cloud tenancy, user, fingerprint and region), never the
   secret. Nothing of a key goes to the relay or to the site.

   What the page asks:
     POST /v1/cloud       a reading: { p, op, acct, ref? } with op keys (what
                          is kept here, every provider's), summary, firewall
                          or detail, or one of a provider's own (where, bill,
                          list; traffic, domains; who). A browser on this
                          machine's list may ask, where a dashboard key is
                          pinned; the answer is the provider's, in the shape
                          the site's endpoints gave (until 2026-12-14), so
                          the cards draw it as they did. With raw, every
                          field the provider answered with in its place
                          (cloud_raw.go).
     command cloud-key    { op: add, p, name, f, keep? } a key kept (one of
                          the same account replaces it; with keep, only where
                          none or this very key is), { op: rm, id, mark? }
                          one forgotten.
     command cloud        { q, ok? }: a change, q the request (written into
                          the line as it was hashed), with the id of the
                          command that carries it: rules added to a
                          provider's firewalls or taken from them (change,
                          a list of them, one set each), an instance started,
                          stopped or restarted (power).
   Both commands are signed by a pinned dashboard key (signing.go), come by
   the tunnel alone (console.go mailboxRefusal), and are never a portable
   copy's or a delegated key's.

   What widens: a change that lets anything in, and any power action, waits
   for the owner's passkey as well (2026-12-13: a rule change that widens
   access, and starting or stopping a machine). The passkey is asked on
   approve.subnsub.com, over SHA-256 of a version line of this file's own and
   the hash of q (cloudOkChallenge); q holds the command's id, which a
   command may use once, so an approval answers one press. A browser's key
   is used by whatever runs in the Dashboard's page; a press on the approving
   page's button is not. Only a passkey pinned at this machine counts, as for
   the helper network (net.go netOkBy): one a browser's key added from afar
   could be that key's own approver. Taking a rule away needs no passkey.

   What is sent where: each provider's requests go to its own API's hosts,
   built here from what the key names (an Oracle Cloud region is checked for
   its shape before it is put in a host name), never across a redirect. A
   provider's own error text is not passed on, only which kind of refusal it
   was (but for Cloudflare's, cloud_cf.go, the key taken out of it). One
   reading asks others than a provider, with no key: when a domain runs out
   is asked of its registry (cloud_cf.go cfExpiry). */

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"subnsubmonitor/transport"
)

const (
	cloudKeysFile = "cloud-keys.json"
	// cloudOkVersion: the version line of an approval of a cloud change.
	// approve-page.js hashes under it when told v "cloud"; the helper
	// network's (net.go netOkSigVersion) and an enrolment's are others, so
	// no approval can be shown as another.
	cloudOkVersion = "subnsub-cloud-ok-v1"
	// cloudCmdMax: a cloud command's line. A key's private half in PEM is
	// some 1.7 KB (RSA 2048) to 3.3 KB (RSA 4096); a change of 40 rules with
	// its approval is about as much. Under the command frame's own ceiling.
	cloudCmdMax = 12 << 10
	// cloudReadMax: a reading's body.
	cloudReadMax = 4 << 10
	// cloudKeysMax: every key of every provider kept here.
	cloudKeysMax = 64
	// cloudAtOnce: readings and changes asked of the providers at one time.
	cloudAtOnce = 4
	// cloudPerMinute: readings of one account a minute; the page reads when
	// a card is drawn and on a press, so this is a guard, not a pace.
	cloudPerMinute = 30
)

// cloudKey is one provider's key as it is kept: F holds the provider's
// fields, the secret among them.
type cloudKey struct {
	P    string            `json:"p"`
	ID   string            `json:"id"`
	Name string            `json:"name,omitempty"`
	At   int64             `json:"at"`
	F    map[string]string `json:"f"`
}

type cloudFile struct {
	V    int        `json:"v"`
	Keys []cloudKey `json:"keys"`
}

// cloudQuery is what the page asks: a reading's body, or a change's q.
type cloudQuery struct {
	// The id of the command that carries a change (it is what its approval
	// answers); empty in a reading.
	ID     string `json:"id,omitempty"`
	P      string `json:"p"`
	Op     string `json:"op"`
	Acct   string `json:"acct,omitempty"`
	Ref    string `json:"ref,omitempty"`
	Action string `json:"action,omitempty"`
	// Svc and Region: which of a provider's services, and where, for those
	// that have more than one (AWS: ec2, ls; Alibaba Cloud: ecs, sas).
	Svc    string `json:"svc,omitempty"`
	Region string `json:"region,omitempty"`
	// What the readings of a whole account are asked with: where (Known:
	// the regions the card found before) and list (What, over Regions, From
	// the From-th thing on). Not: what a page from before 2026.12.14.9 asks
	// for AWS's bill with, which is refused.
	Known   []string `json:"known,omitempty"`
	Not     []string `json:"not,omitempty"`
	What    string   `json:"what,omitempty"`
	Regions []string `json:"regions,omitempty"`
	From    int      `json:"from,omitempty"`
	// Of: the account a usage card's key is asked about where it reads
	// several (Cloudflare: its ID; GitHub: its name); Org: whether GitHub's
	// is an organization, nil where that is not known.
	Of  string `json:"of,omitempty"`
	Org *bool  `json:"org,omitempty"`
	// Mark: the key a reading is meant for, as the page was last told it
	// (cloudKeyMark): an account's id stays when its key is replaced, and
	// what the new one reads is not the old one's. Empty: not said.
	Mark string `json:"mark,omitempty"`
	// Raw: what the provider answered the reading with, field by field, in
	// place of what the card is told (cloud_raw.go).
	Raw bool `json:"raw,omitempty"`
	// Changes: what a change does, a set at a time, in order. The Firewalls
	// card applies all it has staged with one press, and one passkey
	// answers for all of them.
	Changes []cloudChange `json:"changes,omitempty"`
}

// cloudChange: rules added to one set of a key's account, others taken from it.
type cloudChange struct {
	Acct   string            `json:"acct"`
	Svc    string            `json:"svc,omitempty"`
	Region string            `json:"region,omitempty"`
	Set    string            `json:"set"`
	Kind   string            `json:"kind"`
	Add    []json.RawMessage `json:"add,omitempty"`
	Remove []string          `json:"remove,omitempty"`
}

// cloudChangesMax: the sets one change may touch.
const cloudChangesMax = 24

// cloudWidens: q lets something in that was not, or acts on an instance.
// Every provider is held to the same: taking a rule away is all that needs
// no passkey.
func cloudWidens(q cloudQuery) bool {
	if q.Op != "change" {
		return true
	}
	for _, c := range q.Changes {
		if len(c.Add) > 0 {
			return true
		}
	}
	return false
}

// cloudProvider is what one provider is here.
type cloudProvider struct {
	// Name, as the page names it.
	Name string
	// Max: the keys of it kept here.
	Max int
	// PerMinute: readings of one account a minute, cloudPerMinute where 0.
	// A card that reads region by region and service by service asks more.
	PerMinute int
	// Check: the fields as they must be (each trimmed, checked for shape,
	// the secret parsed), the account they name (a key of the same account
	// replaces the one kept), or why not.
	Check func(f map[string]string) (clean map[string]string, account string, why string)
	// Public: the fields the page is told, the secret never among them.
	Public []string
	// Read answers the readings the provider has, and bad-request to any
	// other.
	Read func(ctx context.Context, k cloudKey, q cloudQuery) any
	// Change: one set's rules; Power: an instance's action (q's Ref and
	// Action, and its Svc and Region where the provider has them). Neither
	// where a provider is only read.
	Change func(ctx context.Context, k cloudKey, c cloudChange) map[string]any
	Power  func(ctx context.Context, k cloudKey, q cloudQuery) map[string]any
}

// cloudProviders: every provider this helper asks. One added here is
// offered to the page by the keys reading.
var cloudProviders = map[string]*cloudProvider{}

var cloudFileMu sync.Mutex

func cloudKeysPath() string { return filepath.Join(configDir(), cloudKeysFile) }

// loadCloudKeys is what is kept, each key checked again as it is read: a
// line a provider of this build does not know, or no longer takes, is left
// where it is and not used.
func loadCloudKeys() []cloudKey {
	b, err := os.ReadFile(cloudKeysPath())
	if err != nil {
		return nil
	}
	var f cloudFile
	if json.Unmarshal(b, &f) != nil || f.V != 1 {
		return nil
	}
	return f.Keys
}

func saveCloudKeys(keys []cloudKey) error {
	if keys == nil {
		keys = []cloudKey{}
	}
	b, err := json.Marshal(cloudFile{V: 1, Keys: keys})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		return err
	}
	// The temporary file is made 0600 (os.CreateTemp), and the rename keeps it so.
	if err := writeFileAtomic(cloudKeysPath(), b); err != nil {
		return err
	}
	return os.Chmod(cloudKeysPath(), 0o600)
}

// cloudKeyID names an account's key to the page: the same account, the same
// id, whatever key it holds now.
func cloudKeyID(p, account string) string {
	h := sha256.Sum256([]byte("subnsub-cloud-key\n" + p + "\n" + account))
	return hex.EncodeToString(h[:8])
}

// cloudKeyMark changes when the key does: the page keeps what it read under
// it, and drops that when a new key comes in under the same account.
func cloudKeyMark(k cloudKey) string {
	names := make([]string, 0, len(k.F))
	for n := range k.F {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	io.WriteString(h, "subnsub-cloud-mark\n"+k.P+"\n")
	for _, n := range names {
		io.WriteString(h, n+"="+strconv.Itoa(len(k.F[n]))+":"+k.F[n]+"\n")
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// cloudKeyFor is the key kept under id for provider p, re-checked.
func cloudKeyFor(p, id string) (cloudKey, bool) {
	prov := cloudProviders[p]
	if prov == nil || id == "" {
		return cloudKey{}, false
	}
	for _, k := range loadCloudKeys() {
		if k.P != p || k.ID != id {
			continue
		}
		clean, _, why := prov.Check(k.F)
		if why != "" {
			return cloudKey{}, false
		}
		k.F = clean
		return k, true
	}
	return cloudKey{}, false
}

// cloudKeysView: what the page is told of the keys kept here.
func cloudKeysView() map[string]any {
	list := []map[string]any{}
	for _, k := range loadCloudKeys() {
		prov := cloudProviders[k.P]
		if prov == nil {
			continue
		}
		clean, _, why := prov.Check(k.F)
		if why != "" {
			continue
		}
		pub := map[string]string{}
		for _, n := range prov.Public {
			pub[n] = clean[n]
		}
		list = append(list, map[string]any{"p": k.P, "id": k.ID, "name": k.Name, "at": k.At, "mark": cloudKeyMark(cloudKey{P: k.P, F: clean}), "f": pub})
	}
	ps := make([]string, 0, len(cloudProviders))
	for p := range cloudProviders {
		ps = append(ps, p)
	}
	sort.Strings(ps)
	// marks: a key's mark may be named, in a reading and to forget it, and
	// keep is known. free: nothing this helper asks a provider for is
	// charged for (cloud_free.go); one that does not say so is not asked for
	// what AWS has. openrouter: AI spend takes OpenRouter's key too. raw: a
	// reading may be asked for all the provider answers it with.
	return map[string]any{"ok": true, "keys": list, "providers": ps, "marks": true, "free": true, "openrouter": true, "raw": true}
}

// cloudName: a key's name as the page gave it (a profile's, in Oracle
// Cloud's file), with nothing in it that is not text.
func cloudName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > 40 {
		s = string(r[:40])
	}
	return s
}

// ── the tunnel's reading ───────────────────────────────────────────────

var cloudSlots = make(chan struct{}, cloudAtOnce)

var cloudPace = struct {
	sync.Mutex
	at map[string][]time.Time
}{at: map[string][]time.Time{}}

// cloudTooOften: this account has been read most times in the last minute.
func cloudTooOften(acct string, most int, now time.Time) bool {
	cloudPace.Lock()
	defer cloudPace.Unlock()
	for k, ts := range cloudPace.at {
		keep := ts[:0]
		for _, t := range ts {
			if now.Sub(t) < time.Minute {
				keep = append(keep, t)
			}
		}
		if len(keep) == 0 {
			delete(cloudPace.at, k)
		} else {
			cloudPace.at[k] = keep
		}
	}
	if len(cloudPace.at[acct]) >= most {
		return true
	}
	cloudPace.at[acct] = append(cloudPace.at[acct], now)
	return false
}

// cloudSlot waits for room to ask a provider; false when the request ended
// first or the wait outran a minute.
func cloudSlot(ctx context.Context) bool {
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	select {
	case cloudSlots <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	case <-t.C:
		return false
	}
}

func cloudFail(code string) map[string]any { return map[string]any{"ok": false, "error": code} }

// cloudRead answers POST /v1/cloud.
func (h *directHandler) cloudRead(w http.ResponseWriter, r *http.Request) {
	if !peerListed(r) || !loadTrust().sealed {
		h.refuse(w, http.StatusForbidden, "not-allowed")
		return
	}
	if r.Method != http.MethodPost {
		h.refuse(w, http.StatusMethodNotAllowed, "unknown-frame")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, cloudReadMax+1))
	if err != nil || len(body) > cloudReadMax {
		h.refuse(w, http.StatusRequestEntityTooLarge, "too-large")
		return
	}
	var q cloudQuery
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil {
		h.refuse(w, http.StatusBadRequest, "bad-frame")
		return
	}
	out := cloudAnswer(r.Context(), q, time.Now())
	f, err := transport.New(transport.TypeCloud, agentID(), r.Header.Get("X-Request-Id"), out)
	var b []byte
	if err == nil {
		b, err = transport.Encode(f)
	}
	if err != nil {
		// An answer past the frame's ceiling: said, rather than cut.
		f, err = transport.New(transport.TypeCloud, agentID(), r.Header.Get("X-Request-Id"), cloudFail("too-large"))
		if err == nil {
			b, err = transport.Encode(f)
		}
	}
	if err != nil {
		h.refuse(w, http.StatusInternalServerError, "unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}

// cloudAnswer is a reading's answer, whichever road asked.
func cloudAnswer(ctx context.Context, q cloudQuery, now time.Time) any {
	if q.Op == "keys" {
		return cloudKeysView()
	}
	switch q.Op {
	case "summary", "firewall", "detail", "where", "bill", "list", "traffic", "domains", "who":
	default:
		return cloudFail("bad-request")
	}
	if q.ID != "" || len(q.Changes) > 0 {
		return cloudFail("bad-request")
	}
	prov := cloudProviders[q.P]
	if prov == nil {
		return cloudFail("bad-request")
	}
	k, ok := cloudKeyFor(q.P, q.Acct)
	if !ok || (q.Mark != "" && q.Mark != cloudKeyMark(k)) {
		return cloudFail("no-key")
	}
	most := prov.PerMinute
	if most <= 0 {
		most = cloudPerMinute
	}
	if cloudTooOften(q.P+"/"+q.Acct, most, now) {
		return cloudFail("too-often")
	}
	if !cloudSlot(ctx) {
		return cloudFail("busy")
	}
	defer func() { <-cloudSlots }()
	c, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if q.Raw {
		return cloudRawOf(c, prov, k, q, now)
	}
	return cloudPlainZero(prov.Read(c, k, q))
}

// ── the commands ───────────────────────────────────────────────────────

// cloudKeyCmd is cloud-key's line.
type cloudKeyCmd struct {
	Op   string            `json:"op"`
	P    string            `json:"p,omitempty"`
	ID   string            `json:"id,omitempty"`
	Name string            `json:"name,omitempty"`
	F    map[string]string `json:"f,omitempty"`
	// Keep: the key is one a browser had from before, handed over by itself:
	// it takes no other's place. Two browsers may each have one, and the
	// second is told there is no room ("full") rather than that it is kept.
	Keep bool `json:"keep,omitempty"`
	// Mark: the key to forget, as the page was last told it; another in its
	// place since stays.
	Mark string `json:"mark,omitempty"`
}

// cloudCmd is cloud's line: the request, and the passkey's word on it where
// it widens. Q is kept as it is written in the line, the bytes the page
// hashed and the approval is over.
type cloudCmd struct {
	Q  json.RawMessage `json:"q"`
	Ok *cloudOkAs      `json:"ok,omitempty"`
}

// cloudOkAs: an assertion, as the approving page answers it.
type cloudOkAs struct {
	AD  string `json:"ad"`
	CD  string `json:"cd"`
	Sig string `json:"sig"`
}

// runCloudCommand runs cloud and cloud-key, verified already (direct.go).
func runCloudCommand(ctx context.Context, c consoleCmd) consoleResult {
	res := consoleResult{ID: c.ID, Kind: c.Kind, Code: -1}
	var data any
	if c.Kind == "cloud-key" {
		data = runCloudKey(c.Cmd)
	} else {
		data = runCloudChange(ctx, c.ID, c.Cmd, time.Now())
	}
	if m, ok := data.(map[string]any); ok {
		if v, _ := m["ok"].(bool); v {
			res.Code = 0
		} else if e, _ := m["error"].(string); e != "" {
			res.Error = e
		}
	}
	res.Data = data
	return res
}

func runCloudKey(line string) any {
	var k cloudKeyCmd
	dec := json.NewDecoder(strings.NewReader(line))
	dec.DisallowUnknownFields()
	if line == "" || len(line) > cloudCmdMax || dec.Decode(&k) != nil {
		return cloudFail("bad-request")
	}
	cloudFileMu.Lock()
	defer cloudFileMu.Unlock()
	keys := loadCloudKeys()
	switch k.Op {
	case "add":
		prov := cloudProviders[k.P]
		if prov == nil || k.F == nil {
			return cloudFail("bad-request")
		}
		clean, account, why := prov.Check(k.F)
		if why != "" {
			return cloudFail(why)
		}
		id := cloudKeyID(k.P, account)
		next := make([]cloudKey, 0, len(keys)+1)
		n := 0
		for _, x := range keys {
			if x.P == k.P && x.ID == id {
				if was, _, why := prov.Check(x.F); k.Keep && why == "" {
					if cloudKeyMark(cloudKey{P: k.P, F: was}) != cloudKeyMark(cloudKey{P: k.P, F: clean}) {
						return cloudFail("full")
					}
					v := cloudKeysView()
					v["id"] = id
					return v
				}
				continue
			}
			if x.P == k.P {
				n++
			}
			next = append(next, x)
		}
		if n >= prov.Max || len(next) >= cloudKeysMax {
			return cloudFail("full")
		}
		next = append(next, cloudKey{P: k.P, ID: id, Name: cloudName(k.Name), At: time.Now().Unix(), F: clean})
		if saveCloudKeys(next) != nil {
			return cloudFail("unwritable")
		}
		v := cloudKeysView()
		v["id"] = id
		return v
	case "rm":
		next := make([]cloudKey, 0, len(keys))
		for _, x := range keys {
			if x.ID == k.ID && (k.P == "" || x.P == k.P) {
				if k.Mark != "" {
					if prov := cloudProviders[x.P]; prov != nil {
						if was, _, why := prov.Check(x.F); why == "" && cloudKeyMark(cloudKey{P: x.P, F: was}) != k.Mark {
							return cloudFail("no-key")
						}
					}
				}
				continue
			}
			next = append(next, x)
		}
		if len(next) != len(keys) && saveCloudKeys(next) != nil {
			return cloudFail("unwritable")
		}
		return cloudKeysView()
	}
	return cloudFail("bad-request")
}

func runCloudChange(ctx context.Context, cid, line string, now time.Time) any {
	var c cloudCmd
	dec := json.NewDecoder(strings.NewReader(line))
	dec.DisallowUnknownFields()
	if line == "" || len(line) > cloudCmdMax || dec.Decode(&c) != nil || len(c.Q) == 0 || c.Q[0] != '{' {
		return cloudFail("bad-request")
	}
	var q cloudQuery
	qd := json.NewDecoder(strings.NewReader(string(c.Q)))
	qd.DisallowUnknownFields()
	if qd.Decode(&q) != nil {
		return cloudFail("bad-request")
	}
	// The request names the command that carries it: an approval of it is
	// good for this command, which runs once (signing.go rememberCommand).
	if q.ID == "" || q.ID != cid {
		return cloudFail("bad-request")
	}
	prov := cloudProviders[q.P]
	if prov == nil || prov.Change == nil || prov.Power == nil {
		return cloudFail("bad-request")
	}
	// what readings alone are asked with
	if len(q.Known) > 0 || len(q.Not) > 0 || q.What != "" || len(q.Regions) > 0 || q.From != 0 || q.Of != "" || q.Org != nil || q.Mark != "" {
		return cloudFail("bad-request")
	}
	switch q.Op {
	case "power":
		if q.Acct == "" || q.Ref == "" || q.Action == "" || len(q.Changes) > 0 {
			return cloudFail("bad-request")
		}
	case "change":
		if len(q.Changes) == 0 || len(q.Changes) > cloudChangesMax || q.Acct != "" || q.Ref != "" || q.Action != "" || q.Svc != "" || q.Region != "" {
			return cloudFail("bad-request")
		}
	default:
		return cloudFail("bad-request")
	}
	if cloudWidens(q) {
		if c.Ok == nil {
			return cloudFail("needs-passkey")
		}
		if !cloudOkBy(string(c.Q), *c.Ok) {
			return cloudFail("passkey-refused")
		}
	}
	// Every key the request names, before anything is asked: one no longer
	// kept here stops the whole of it.
	keys := map[string]cloudKey{}
	accts := []string{q.Acct}
	if q.Op == "change" {
		accts = accts[:0]
		for _, ch := range q.Changes {
			accts = append(accts, ch.Acct)
		}
	}
	for _, a := range accts {
		k, ok := cloudKeyFor(q.P, a)
		if !ok {
			return cloudFail("no-key")
		}
		keys[a] = k
	}
	if !cloudSlot(ctx) {
		return cloudFail("busy")
	}
	defer func() { <-cloudSlots }()
	// Not the request's context: a change once begun is carried to its end
	// though the page that asked has gone, so what was written is all known
	// here and none of it half.
	cx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if q.Op == "power" {
		return cloudPlainZero(prov.Power(cx, keys[q.Acct], q))
	}
	// One set after another, as the card staged them. A set that refused
	// part of its changes is not sent the rest: what follows for it is
	// answered as not tried.
	results := make([]map[string]any, len(q.Changes))
	failed := map[string]bool{}
	all := true
	for i, ch := range q.Changes {
		set := ch.Acct + "\n" + ch.Svc + "\n" + ch.Region + "\n" + ch.Set
		if failed[set] {
			results[i] = map[string]any{"ok": false, "error": "skipped"}
			all = false
			continue
		}
		r := prov.Change(cx, keys[ch.Acct], ch)
		if r == nil {
			r = cloudFail("refused")
		}
		if v, _ := r["ok"].(bool); !v {
			failed[set] = true
			all = false
		}
		results[i] = cloudPlainZero(r).(map[string]any)
	}
	return map[string]any{"ok": all, "results": results}
}

// cloudOkChallenge is the 32 bytes the passkey must have been asked to sign
// for a change asked as q: q's hash, in base64 as the approving page is
// handed it, as one length-prefixed field under the version line.
func cloudOkChallenge(q string) []byte {
	d := sha256.Sum256([]byte(q))
	f := base64.StdEncoding.EncodeToString(d[:])
	sum := sha256.Sum256([]byte(cloudOkVersion + "\n" + strconv.Itoa(len(f)) + ":" + f + "\n"))
	return sum[:]
}

// cloudOkBy: a passkey pinned at this machine, and not removed, signed this
// approval of q.
func cloudOkBy(q string, ok cloudOkAs) bool {
	ad := exactBase64(ok.AD, enrollAuthDataMax)
	cd := exactBase64(ok.CD, enrollClientDataMax)
	sig := exactBase64(ok.Sig, 1024)
	if ad == nil || cd == nil || sig == nil {
		return false
	}
	var pinned []passkey
	for _, p := range loadPasskeys() {
		if !p.byKey && !passkeyRevoked(p.fp) {
			pinned = append(pinned, p)
		}
	}
	if len(pinned) == 0 {
		return false
	}
	_, why := assertedBy(ad, cd, sig, cloudOkChallenge(q), pinned)
	return why == ""
}

// ── what every provider shares ─────────────────────────────────────────

// cloudHTTP is the client every provider's request goes out on: it follows
// no redirect (a 3xx is a refusal like any other answer that is not 2xx).
// Its transport is Go's own, but that it can keep what comes back for a
// reading that wants all of it (cloud_raw.go).
var cloudHTTP = &http.Client{
	Transport: cloudTap{},
	Timeout:   20 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// cloudText: a provider's string as it is shown, control characters and
// angle brackets made spaces, at most n bytes.
func cloudText(v any, n int) string {
	s, _ := v.(string)
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = s[:n]
		for len(s) > 0 && !utf8ValidTail(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

// utf8ValidTail: s does not end in the middle of a character.
func utf8ValidTail(s string) bool {
	for i := len(s) - 1; i >= 0 && i >= len(s)-4; i-- {
		b := s[i]
		if b < 0x80 {
			return true
		}
		if b >= 0xC0 {
			need := 2
			if b >= 0xF0 {
				need = 4
			} else if b >= 0xE0 {
				need = 3
			}
			return len(s)-i == need
		}
	}
	return false
}

// cloudNum: a provider's number, 0 where it is none.
func cloudNum(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case json.Number:
		f, err := x.Float64()
		if err == nil {
			return f
		}
	}
	return 0
}
