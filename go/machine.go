package main

// machine — this computer's own key towards the relay, and how it joins the
// owner's network.
//
// THE KEY is the identity mesh.go derives from mesh-seed: one key says who
// this computer is, at the end of a stream and to the relay. Every request
// to the relay carries a signature under it (relaySign). The token names the
// account and is the same on every computer of it, so by itself it lets any
// of them speak as any other; the relay remembers which key a machine id
// came with, and for a computer that is in the owner's network takes that id
// from no other key (monitor-worker, the machine gate).
//
// JOINING: the install line of a computer added from a signed-in device
// carries a seed (MON_JOIN; the installer writes it to join-seed). That
// device signed a voucher for the key the seed gives (a name, tags, an
// expiry) and kept the seed out of the account: it travels in the line
// alone. Here the seed signs this computer's key once (the join, net-join)
// and is deleted. Voucher and join together tell every other computer that
// this one is the owner's, and no server can make either (net.go).

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	machineSigVersion = "subnsub-machine-v1"
	joinSigVersion    = "subnsub-join-v1"
	joinSeedFile      = "join-seed"
	joinFile          = "net-join"

	relayKeyHeader   = "X-Mon-Key"
	relayAgentHeader = "X-Mon-Agent"
	relayAtHeader    = "X-Mon-At"
	relaySigHeader   = "X-Mon-Sig"
	relayNonceHeader = "X-Mon-Nonce"

	// A clock further than this from the relay's is corrected by the relay's
	// own Date before a request is signed.
	relaySkewMin = 90
)

// machineKey is this computer's key: who it is to the relay and to the
// owner's other computers.
func machineKey() (ed25519.PrivateKey, error) { return meshIdentity() }

// machinePublic is that key's public half in base64, "" where there is none.
func machinePublic() string {
	priv, err := machineKey()
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
}

// relayClock is how far the relay's clock is ahead of this one, in seconds,
// where that is more than relaySkewMin: a signature carries a time, and a
// machine whose clock is wrong would otherwise never be believed.
var relayClock atomic.Int64

// noteRelayDate reads the relay's clock off a response: the relay's own
// statement where it makes one (a refusal does), else the Date every
// response carries.
func noteRelayDate(h http.Header) {
	if n, err := strconv.ParseInt(h.Get("X-Mon-Now"), 10, 64); err == nil && n > 0 {
		noteRelayNow(n)
		return
	}
	if t, err := http.ParseTime(h.Get("Date")); err == nil {
		noteRelayNow(t.Unix())
	}
}

func noteRelayNow(unix int64) {
	d := unix - time.Now().Unix()
	if d > -relaySkewMin && d < relaySkewMin {
		d = 0
	}
	relayClock.Store(d)
}

// machineSigningInput is what a request's signature covers: which leg of the
// relay it is for, which machine says so, when, a random word the relay
// takes once (so a request copied on the way is not a second request), and
// the body.
func machineSigningInput(leg, agent, at, nonce string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(machineSigVersion + "\n" + leg + "\n" + agent + "\n" + at + "\n" + nonce + "\n" + hex.EncodeToString(sum[:]) + "\n")
}

// relaySign puts this computer's signature on a request to the relay. A
// machine with no key to sign with sends the request as every helper did
// before: the relay takes that from a computer it has no key for.
func relaySign(req *http.Request, agent string, body []byte) {
	priv, err := machineKey()
	if err != nil {
		return
	}
	relaySignAs(req, agent, body, priv)
}

// relaySignHeld signs with the key this computer already has and makes
// none: an uninstall must leave nothing new behind.
func relaySignHeld(req *http.Request, agent string, body []byte) {
	seed := meshPath(meshSeedFile)
	if seed == "" {
		return
	}
	if _, err := os.Stat(seed); err != nil {
		return
	}
	relaySign(req, agent, body)
}

func relaySignAs(req *http.Request, agent string, body []byte, priv ed25519.PrivateKey) {
	if req == nil || agent == "" {
		return
	}
	at := strconv.FormatInt(time.Now().Unix()+relayClock.Load(), 10)
	word := make([]byte, 15)
	if _, err := rand.Read(word); err != nil {
		return
	}
	nonce := base64.RawURLEncoding.EncodeToString(word)
	sig := ed25519.Sign(priv, machineSigningInput(path.Base(req.URL.Path), agent, at, nonce, body))
	req.Header.Set(relayNonceHeader, nonce)
	req.Header.Set(relayAgentHeader, agent)
	req.Header.Set(relayKeyHeader, base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)))
	req.Header.Set(relayAtHeader, at)
	req.Header.Set(relaySigHeader, base64.StdEncoding.EncodeToString(sig))
}

// ── joining ──────────────────────────────────────────────────────────────

// netJoin is this computer's key signed by the key a voucher names: K is
// that key, M this computer's.
type netJoin struct {
	K     string `json:"k"`
	Agent string `json:"agent"`
	M     string `json:"m"`
	Sig   string `json:"sig"`
}

func joinSigningInput(agent, m string) []byte {
	return []byte(joinSigVersion + "\n" + agent + "\n" + m + "\n")
}

// joinOK: the key K signed that the machine id Agent is the key M.
func joinOK(j netJoin) bool {
	k, m := exactKey(j.K), exactKey(j.M)
	sig := exactBase64(j.Sig, ed25519.SignatureSize)
	if k == nil || m == nil || len(sig) != ed25519.SignatureSize || !putAgentRE.MatchString(j.Agent) {
		return false
	}
	return ed25519.Verify(k, joinSigningInput(j.Agent, j.M), sig)
}

var joinMu sync.Mutex

// takeJoinSeed turns a seed the installer left into this computer's join,
// once, and deletes the seed. A seed that is not one is deleted too: it is
// good for one computer, and a file kept would be a key lying about. A seed
// that could not be used this time (no key of this computer's own yet, a
// disk that would not take the join) stays for the next start.
func takeJoinSeed() {
	joinMu.Lock()
	defer joinMu.Unlock()
	seedPath, joinPath := meshPath(joinSeedFile), meshPath(joinFile)
	if seedPath == "" {
		return
	}
	b, err := os.ReadFile(seedPath)
	if err != nil {
		return
	}
	seed, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		os.Remove(seedPath)
		warnf("join: the install line's joining key is not one; this computer waits to be approved from the Dashboard instead")
		return
	}
	priv, err := machineKey()
	agent := agentID()
	if err != nil || agent == "" {
		warnf("join: this computer has no key of its own to join with")
		return
	}
	v := ed25519.NewKeyFromSeed(seed)
	m := base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	j := netJoin{
		K: base64.StdEncoding.EncodeToString(v.Public().(ed25519.PublicKey)), Agent: agent, M: m,
		Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(v, joinSigningInput(agent, m))),
	}
	out, err := json.Marshal(j)
	if err != nil {
		return
	}
	tmp := joinPath + ".new"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		warnf("join: could not keep this computer's join: %v", err)
		return
	}
	if err := renameOver(tmp, joinPath); err != nil {
		warnf("join: could not keep this computer's join: %v", err)
		return
	}
	os.Remove(seedPath)
}

// loadJoin is the join this computer holds for its key as it is now.
func loadJoin() (netJoin, bool) {
	var j netJoin
	p := meshPath(joinFile)
	if p == "" {
		return j, false
	}
	b, err := os.ReadFile(p)
	if err != nil || json.Unmarshal(b, &j) != nil || !joinOK(j) {
		return j, false
	}
	if j.Agent != agentID() || j.M != machinePublic() {
		// Made for a key or an id this computer no longer has.
		return j, false
	}
	return j, true
}

var errNoRelayNet = errors.New("the relay does not keep the network")
