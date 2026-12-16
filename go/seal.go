package main

/* ── what this machine tells the relay, and who can read it ────────────────

   Two decisions that used to be made by nobody.

   WHETHER READINGS ARE KEPT ON THE RELAY is the owner's (2026-12-17:
   reporting needs their consent). `relay-store` in the config directory says `on` or `off`.
   Off, the push is a directory entry and nothing else: which machine this is
   and how a browser reaches it. No reading, no history, no tile. A machine
   whose tunnel is down is then a card the page cannot fill, and the page
   says so. On, a machine with no tunnel sends its reading as it always did.
   A machine installed before the switch existed has no file, and goes on as
   it was: nobody turns a running fleet's readings off from here.

   WHO CAN READ WHAT IS SENT is the browsers this machine allows, not the
   relay (2026-12-17: it stores, and cannot see). The name, the
   addresses and the reading are sealed to the keys in `allowed-clients`,
   the same X25519 keys the tunnel admits. What stays in the clear is what
   the relay acts on: the machine's id, its version, the switches that say
   which commands it takes, the key fingerprints, and when it was away.

   One data key seals everything, and that key is wrapped once for each
   allowed browser:

     kek  = HKDF-SHA256(X25519(machine, browser), salt "subnsub-monitor seal v1",
                        info agent "\n" machine-key "\n" browser-key)
     w[f] = base64(nonce || AES-256-GCM(kek, data key, aad "w\n" kid))
     c    = base64(nonce || AES-256-GCM(data key, JSON, aad "b\n" agent))

   f is the first eight bytes of SHA-256 over the browser's raw key, in hex.
   The data key is replaced when a browser is taken off the list, so a key
   that was removed opens nothing sent afterwards.

   The relay is asked first. A page from before sealing cannot read a sealed
   push, and pages stay open for days, so the relay's answer to each push
   says whether to seal (`seal`) and this machine does as the last answer
   said. The answer also says whether anybody has notifications on
   (`alerts`): only then does the push carry, in the clear, the few facts an
   alert is made of. */

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	relayStoreFile = "relay-store"
	sealDataFile   = "seal-data"
	sealHintFile   = "seal-hint"
	sealSalt       = "subnsub-monitor seal v1"
	sealVersion    = 1
	// As many browsers as a machine pins keys for (passkey.go trustedKeysMax).
	sealRecipientsMax = 64
	// A sealed reading grows by a third in base64, and the relay refuses a
	// body over 256 KB whole: what the reading may weigh before it is sealed.
	sealedBodyBudget = 150 << 10
	// What a sealed entry may weigh before it is sealed: the relay takes
	// 8 KiB of envelope for one (clean.js SEAL_ENTRY_MAX), which base64
	// makes of about 6 KiB.
	sealedEntryBudget = 5 << 10
	// What one push may weigh in all (the relay's body limit is 256 KiB).
	pushBodyBudget = 250 << 10
)

// relayStore: whether this machine's readings are kept on the relay.
// MON_STORE says so for one run; otherwise the file does, and no file is a
// machine from before the switch, which reported and goes on reporting.
// Only a file that is not there means that: one that cannot be read, or
// says neither word, is not consent, and the answer is no.
func relayStore() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("MON_STORE"))) {
	case "0", "off", "false", "no":
		return false
	case "1", "on", "true", "yes":
		return true
	}
	dir := configDir()
	if dir == "" {
		return true
	}
	b, err := os.ReadFile(filepath.Join(dir, relayStoreFile))
	if err != nil {
		return os.IsNotExist(err)
	}
	return strings.TrimSpace(string(b)) == "on"
}

func relayStoreWord() string {
	if relayStore() {
		return "on"
	}
	return "off"
}

func setRelayStore(on bool) error {
	dir := configDir()
	if dir == "" {
		return errors.New("no config directory to write to")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	word := "off\n"
	if on {
		word = "on\n"
	}
	path := filepath.Join(dir, relayStoreFile)
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(word), 0o600); err != nil {
		return err
	}
	if err := renameOver(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// runStore is the page's switch (console.go `store`): target is on or off.
func runStore(id, target string) consoleResult {
	start := time.Now()
	r := consoleResult{ID: id, Kind: "store", Target: target}
	if target != "on" && target != "off" {
		r.Code, r.Error = -1, "bad-target"
		return r
	}
	if err := setRelayStore(target == "on"); err != nil {
		warnf("store: could not write the setting: %v", err)
		r.Code, r.Error = -1, "store-failed"
		return r
	}
	if got := relayStoreWord(); got != target {
		// MON_STORE speaks over the file for this run: the file is written,
		// and what the machine does has not changed.
		warnf("store: the setting is written as %s, but MON_STORE holds this run at %s", target, got)
		r.Code, r.Error, r.Out = -1, "store-overridden", got
		return r
	}
	warnf("store: readings on the relay are now %s", target)
	r.Out = relayStoreWord()
	r.Ms = time.Since(start).Milliseconds()
	return r
}

func runStoreCLI(args []string) int {
	if len(args) > 0 {
		on := args[0] == "on" || args[0] == "1" || args[0] == "true" || args[0] == "yes"
		off := args[0] == "off" || args[0] == "0" || args[0] == "false" || args[0] == "no"
		if !on && !off {
			warnf("say 'store on' or 'store off'")
			return 2
		}
		if err := setRelayStore(on); err != nil {
			warnf("could not change the setting: %v", err)
			return 1
		}
	}
	if relayStore() {
		fmt.Println("on   this computer's readings are kept on the relay when no browser reaches it directly")
	} else {
		fmt.Println("off  the relay is told which computer this is and how to reach it, and no reading")
	}
	if n := len(loadAllowedClients()); n == 0 {
		fmt.Println("no browser is allowed yet, so nothing can be sealed —")
		fmt.Println("  subnsub-helper allow <nodekey:...>   (the key is on the Monitor page)")
	} else {
		fmt.Printf("sealed to %d browser key(s)\n", n)
	}
	return 0
}

/* ── what the relay last said ──────────────────────────────────────────── */

var sealHint struct {
	mu     sync.Mutex
	loaded bool
	seal   bool
	alerts bool
}

func sealHintLoad() {
	if sealHint.loaded {
		return
	}
	sealHint.loaded = true
	dir := configDir()
	if dir == "" {
		return
	}
	if b, err := os.ReadFile(filepath.Join(dir, sealHintFile)); err == nil {
		sealHint.seal = strings.TrimSpace(string(b)) == "seal"
	}
}

// noteSealHint files one push answer: whether the relay takes sealed pushes
// now, and whether somebody has notifications on. An answer that could not
// be read changes nothing about sealing, and withdraws the alert facts; one
// that was read and does not say `seal` is a relay that takes no sealed
// push, and sealing stops.
func noteSealHint(parsed bool, seal, alerts *bool) {
	sealHint.mu.Lock()
	defer sealHint.mu.Unlock()
	sealHintLoad()
	sealHint.alerts = parsed && alerts != nil && *alerts
	want := seal != nil && *seal
	if !parsed || want == sealHint.seal {
		return
	}
	sealHint.seal = want
	if dir := configDir(); dir != "" {
		word := "plain\n"
		if want {
			word = "seal\n"
		}
		path := filepath.Join(dir, sealHintFile)
		tmp := path + ".new"
		if os.WriteFile(tmp, []byte(word), 0o600) == nil {
			if renameOver(tmp, path) != nil {
				os.Remove(tmp)
			}
		}
	}
}

func relaySeals() bool {
	sealHint.mu.Lock()
	defer sealHint.mu.Unlock()
	sealHintLoad()
	return sealHint.seal
}

func relayAlerts() bool {
	sealHint.mu.Lock()
	defer sealHint.mu.Unlock()
	return sealHint.alerts
}

/* ── the data key ──────────────────────────────────────────────────────── */

type sealData struct {
	Kid string   `json:"kid"`
	Key string   `json:"key"`
	To  []string `json:"to"`
}

var sealMu sync.Mutex

// What a wrap costs is one X25519 and one HKDF for each browser, every
// thirty seconds, for a value that does not change: kept, by data key and
// browser.
var sealWraps = map[string]string{}

func sealDataPath() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, sealDataFile)
}

func sealDataRead() (sealData, bool) {
	var d sealData
	path := sealDataPath()
	if path == "" {
		return d, false
	}
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &d) != nil {
		return d, false
	}
	raw, err := hex.DecodeString(d.Key)
	if err != nil || len(raw) != 32 || len(d.Kid) != 8 {
		return d, false
	}
	return d, true
}

func sealDataWrite(d sealData) error {
	path := sealDataPath()
	if path == "" {
		return errors.New("no config directory to write to")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := renameOver(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// sealDataFor is the data key for these browsers: the one on file while
// every browser it was wrapped for is still allowed, a new one otherwise.
func sealDataFor(to []string) (sealData, error) {
	d, ok := sealDataRead()
	if ok {
		now := map[string]bool{}
		for _, k := range to {
			now[k] = true
		}
		for _, k := range d.To {
			if !now[k] {
				ok = false
				break
			}
		}
	}
	if ok && strings.Join(d.To, "\n") == strings.Join(to, "\n") {
		return d, nil
	}
	if !ok {
		raw := make([]byte, 36)
		if _, err := rand.Read(raw); err != nil {
			return d, err
		}
		d = sealData{Kid: hex.EncodeToString(raw[:4]), Key: hex.EncodeToString(raw[4:])}
		sealWraps = map[string]string{}
	}
	d.To = to
	if err := sealDataWrite(d); err != nil {
		return d, err
	}
	return d, nil
}

func sealGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealKEK: the key a data key is wrapped under for one browser. The same
// derivation as the sealed console's (econ.go econKey), under its own salt.
func sealKEK(priv *ecdh.PrivateKey, agent, peer string) (cipher.AEAD, error) {
	pub, ok := econParsePublic(peer)
	if !ok {
		return nil, errors.New("bad peer key")
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	mine := econKeyPrefix + hex.EncodeToString(priv.PublicKey().Bytes())
	k, err := hkdf.Key(sha256.New, shared, []byte(sealSalt), agent+"\n"+mine+"\n"+peer, 32)
	if err != nil {
		return nil, err
	}
	return sealGCM(k)
}

func sealBoxed(aead cipher.AEAD, plain, aad []byte) (string, error) {
	nonce := make([]byte, econNonceSz)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(append(nonce, aead.Seal(nil, nonce, plain, aad)...)), nil
}

// sealFingerprint names a browser's key in the envelope, as `tk` names a
// pinned one (passkey.go): eight bytes of SHA-256 over the raw key, in hex.
func sealFingerprint(peer string) string {
	raw, err := hex.DecodeString(strings.TrimPrefix(peer, econKeyPrefix))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// sealBox is the envelope: `x` in a push.
type sealBox struct {
	V   int               `json:"v"`
	Kid string            `json:"kid"`
	K   string            `json:"k"`
	W   map[string]string `json:"w"`
	C   string            `json:"c"`
}

// sealer seals for the browsers allowed now.
type sealer struct {
	agent string
	kid   string
	k     string
	w     map[string]string
	aead  cipher.AEAD
}

// sealAllowed is the allowed browsers' keys in text, sorted, at most
// sealRecipientsMax of them.
func sealAllowed() []string {
	var out []string
	seen := map[string]bool{}
	for _, k := range loadAllowedClients() {
		s := k.String()
		if !strings.HasPrefix(s, econKeyPrefix) || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	if len(out) > sealRecipientsMax {
		out = out[:sealRecipientsMax]
	}
	return out
}

// newSealer: nil when nothing can be sealed here — the relay has not said it
// takes a sealed push, or no browser is allowed yet.
func newSealer() *sealer {
	if !relaySeals() {
		return nil
	}
	return newSealerFor(agentID(), sealAllowed())
}

func newSealerFor(agent string, to []string) *sealer {
	if agent == "" || len(to) == 0 {
		return nil
	}
	priv, err := econPrivate()
	if err != nil {
		return nil
	}
	sealMu.Lock()
	defer sealMu.Unlock()
	d, err := sealDataFor(to)
	if err != nil {
		warnf("seal: no data key: %v", err)
		return nil
	}
	key, _ := hex.DecodeString(d.Key)
	aead, err := sealGCM(key)
	if err != nil {
		return nil
	}
	s := &sealer{agent: agent, kid: d.Kid, aead: aead, w: map[string]string{},
		k: econKeyPrefix + hex.EncodeToString(priv.PublicKey().Bytes())}
	for _, peer := range to {
		slot := d.Kid + "\n" + agent + "\n" + peer
		wrap, ok := sealWraps[slot]
		if !ok {
			kek, err := sealKEK(priv, agent, peer)
			if err != nil {
				continue
			}
			if wrap, err = sealBoxed(kek, key, []byte("w\n"+d.Kid)); err != nil {
				continue
			}
			sealWraps[slot] = wrap
		}
		if f := sealFingerprint(peer); f != "" {
			s.w[f] = wrap
		}
	}
	if len(s.w) == 0 {
		return nil
	}
	return s
}

// box seals one document.
func (s *sealer) box(v any) *sealBox {
	c, err := sealBoxed(s.aead, dump(v), []byte("b\n"+s.agent))
	if err != nil {
		return nil
	}
	return &sealBox{V: sealVersion, Kid: s.kid, K: s.k, W: s.w, C: c}
}

// rows seals the archive's closed buckets one by one: [start, box]. The
// start stays in the clear, because the relay files a row by it.
// Not sent yet: the relay has nowhere to keep them and the page nothing
// that reads them, so a push carries none (transport.go pushShape).
func (s *sealer) rows(rows []histRow) [][]any {
	var out [][]any
	for _, r := range rows {
		if len(r) == 0 {
			continue
		}
		var t int64
		switch v := r[0].(type) {
		case int64:
			t = v
		case int:
			t = int64(v)
		case float64:
			t = int64(v)
		default:
			continue
		}
		c, err := sealBoxed(s.aead, dump(r), []byte("h\n"+s.agent+"\n"+strconv.FormatInt(t, 10)))
		if err != nil {
			continue
		}
		out = append(out, []any{t, c})
	}
	return out
}

/* ── what the push is made of ──────────────────────────────────────────── */

// sealedEntry is what a sealed directory entry hides: the name and the
// machine's own addresses and plans.
type sealedEntry struct {
	AgentLabel string       `json:"agent_name,omitempty"`
	Ptys       *[]ptyListed `json:"ptys,omitempty"`
	PublicIPv4 string       `json:"public_ipv4,omitempty"`
	PublicCC   string       `json:"public_cc,omitempty"`
	UpdateNext int64        `json:"update_next,omitempty"`
	UpdateLast *updateLast  `json:"update_last,omitempty"`
}

// AlertFacts is what the relay's notifications are made of, sent in the
// clear beside a sealed push and only while the relay says somebody has
// notifications on: the name a notification calls this machine by, the
// tiles that are bad, and from a machine whose reading the relay keeps, the
// quota windows and how full the disks are.
type AlertFacts struct {
	AgentLabel string          `json:"agent_name,omitempty"`
	TilesBad   []TileAlert     `json:"tiles_bad,omitempty"`
	Providers  []alertProvider `json:"providers,omitempty"`
	System     *alertSystem    `json:"system,omitempty"`
}

type alertProvider struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	OK         bool     `json:"ok"`
	Source     string   `json:"source"`
	Account    string   `json:"account,omitempty"`
	AccountKey string   `json:"account_key,omitempty"`
	CapturedAt float64  `json:"captured_at"`
	RecordedAt *float64 `json:"recorded_at,omitempty"`
	Limits     []Limit  `json:"limits,omitempty"`
	Limited    bool     `json:"limited,omitempty"`
}

type alertSystem struct {
	OK bool `json:"ok"`
	// The relay takes no system block that does not say which system.
	Platform        string       `json:"platform"`
	DiskUsedPercent *float64     `json:"disk_used_percent,omitempty"`
	Mounts          []alertMount `json:"mounts,omitempty"`
}

type alertMount struct {
	Path        string   `json:"path"`
	UsedPercent *float64 `json:"used_percent,omitempty"`
}

// alertFacts: the facts for a sealed push. reading says the relay keeps
// this machine's reading, so the quota and disk alerts are its to raise.
func alertFacts(snap Snapshot, reading bool) *AlertFacts {
	a := &AlertFacts{AgentLabel: snap.AgentLabel, TilesBad: snap.TilesBad}
	if reading {
		for _, p := range snap.Providers {
			a.Providers = append(a.Providers, alertProvider{ID: p.ID, Name: p.Name, OK: p.OK, Source: p.Source,
				Account: p.Account, AccountKey: p.AccountKey, CapturedAt: p.CapturedAt, RecordedAt: p.RecordedAt,
				Limits: p.Limits, Limited: p.Limited})
		}
		if sys := snap.System; sys != nil {
			as := &alertSystem{OK: sys.OK, Platform: sys.Platform, DiskUsedPercent: sys.DiskUsedPercent}
			for _, m := range sys.Mounts {
				as.Mounts = append(as.Mounts, alertMount{Path: m.Path, UsedPercent: m.UsedPercent})
			}
			a.System = as
		}
	}
	return a
}
