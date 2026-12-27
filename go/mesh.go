package main

// mesh — the owner's computers reaching each other's services through their
// helpers: a TCP port on another computer's loopback (its sshd, a dev
// server), opened from a computer the owner's Monitor page says may open it,
// and carried by other helpers in between where the one asking names them.
//
// WHO IS A PEER, AND WHAT IT MAY ASK: only what a Monitor page says in signed
// commands over the tunnel (mesh-key, mesh-peer, mesh-peers and mesh-narrow below; refused
// on the relay road, from a portable copy and from a delegated key). An entry
// names one other computer: its agent id and name, and whichever of these
// apply —
//
//	addr  its tunnel address: this computer may dial it
//	key   the tailcat key it dials this computer from: it may come to the door
//	id    its identity (ed25519): who it is at the far end of a stream
//	in    what it may ask of this computer: "ssh", "tcp:<port>", "carry"
//	via   the helpers this computer goes through to reach it, in order,
//	      when the command line names none: the road the page chose
//
// The list is a file, mesh-peers (0600), and nothing else adds to it. Each
// entry remembers the pinned key that signed it and counts only while that
// key is pinned. The rules are the owner's and live with the page; what a
// computer holds is its own row of them, which it enforces itself.
//
// TWO KEYS, AND WHY: a computer dials each peer from a tailcat key of its
// own, derived from a seed (mesh-seed, 0600) and the peer's agent id, as put
// does and for the same reason — one key in two clients would push each other
// off the DERP relay. That key says who is at the door. A stream carried by
// other helpers arrives from the last of them, so who ASKED is proven inside
// the stream instead: both ends hold an identity key derived from the same
// seed, and every stream is a TLS 1.3 session between the two, each side
// checking the other's key against its entry (mesh_stream.go). A helper in
// between carries ciphertext and can pass for neither end.
//
// THE SWITCHES ON THIS MACHINE come first, whatever an entry says:
//
//   - ssh and tcp are served only while the console is on: a port on the
//     loopback is at least what a shell line could reach.
//   - carrying for others is off until 'subnsub-helper carry on' here; it
//     spends this machine's traffic, and an entry must name "carry" as well.
//   - MON_MESH=off closes all of it.
//
// A destination is a loopback port and nothing else: no other address, no
// other machine on this one's network.

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"subnsubmonitor/transport"

	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
)

const (
	meshPeersFile = "mesh-peers"
	meshSeedFile  = "mesh-seed"
	meshCarryFile = "mesh-carry"
	meshEnvVar    = "MON_MESH"
	// The owner's computers; more than this is not one person's.
	meshMaxPeers = 64
	// Services one entry may name.
	meshMaxIn = 32
	// Helpers a stream may cross on its way, the destination not counted.
	meshMaxCarriers = 3

	meshSvcSSH   = "ssh"
	meshSvcCarry = "carry"
)

// Where the unix socket and the stream code run: everywhere this helper is
// built, Windows too since 2026-12-08 (Windows 10 1803 and later have unix
// sockets). Kept as the one place to say otherwise. A test may not change it.
var meshSupported = true

// meshPeer is one of the owner's other computers as a page described it.
type meshPeer struct {
	Agent string   `json:"agent"`
	Name  string   `json:"name"`
	Addr  string   `json:"addr,omitempty"`
	Key   string   `json:"key,omitempty"`
	ID    string   `json:"id,omitempty"`
	In    []string `json:"in,omitempty"`
	Via   []string `json:"via,omitempty"`
	// The pinned key that signed this entry, base64.
	By string `json:"by"`

	node key.NodePublic
	id   ed25519.PublicKey
	by   ed25519.PublicKey
	// net: worked out here from the owner's signed network (net.go), not sent
	// by a page. By is then the device key that signed the policy.
	net bool
	// meas: its card says it measures the roads to its peers, so it is one
	// this computer may measure (mesh_probe.go). Of the signed network only.
	meas bool
}

// live: the key the entry stands on still speaks for the owner here: pinned,
// for an entry a page sent; for one out of the signed network, the policy's
// signer as net.go judges it.
func (p meshPeer) live() bool {
	if p.net {
		return netLive()
	}
	return trustsKey(p.by)
}

// meshLive is live for a whole list: the pinned keys read once.
func meshLive() func(meshPeer) bool {
	t := loadTrust()
	var net *bool
	return func(p meshPeer) bool {
		if p.net {
			if net == nil {
				v := netLive()
				net = &v
			}
			return *net
		}
		if !t.sealed || len(p.by) == 0 {
			return false
		}
		for _, have := range t.keys {
			if have.Equal(p.by) {
				return true
			}
		}
		return false
	}
}

// may: the entry lets this peer ask svc of this computer.
func (p meshPeer) may(svc string) bool { return slices.Contains(p.In, svc) }

var meshState struct {
	sync.Mutex
	loaded bool
	peers  []meshPeer
	// While this computer holds a policy of the owner's network (netOn), net
	// is the list and peers, what pages sent before, counts for nothing.
	net   []meshPeer
	netOn bool
}

func meshPath(name string) string {
	conf := configDir()
	if conf == "" {
		return ""
	}
	return filepath.Join(conf, name)
}

// meshOff: the environment closes it, whatever the files say.
func meshOff() bool {
	v := strings.TrimSpace(os.Getenv(meshEnvVar))
	return v == "0" || strings.EqualFold(v, "off") || strings.EqualFold(v, "false")
}

// meshOn: this machine takes part at all — a key is pinned, so there is
// somebody whose entries count.
func meshOn() bool {
	if !meshSupported || meshOff() {
		return false
	}
	// A key pinned here, as ever; or the owner's signed network held under
	// a passkey pinned here, which needs no browser's key (net.go).
	return loadTrust().sealed || (meshNetHeld() && netRooted())
}

// meshServing: a peer may be given a port here.
func meshServing() bool { return meshOn() && consoleEnabled() }

func meshCarryOn() bool {
	path := meshPath(meshCarryFile)
	if path == "" {
		return false
	}
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

// meshCarrying: this machine carries streams between its peers.
func meshCarrying() bool { return meshOn() && meshCarryOn() }

func setMeshCarry(on bool) error {
	path := meshPath(meshCarryFile)
	if path == "" {
		return errors.New("no config directory")
	}
	if !on {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte("on\n"), 0o600)
}

// meshSvcOK: a service an entry may name.
func meshSvcOK(s string) bool {
	if s == meshSvcSSH || s == meshSvcCarry {
		return true
	}
	_, ok := meshTCPPort(s)
	return ok
}

// meshTCPPort reads "tcp:<port>", in the one spelling an entry holds.
func meshTCPPort(s string) (int, bool) {
	rest, ok := strings.CutPrefix(s, "tcp:")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != rest {
		return 0, false
	}
	return n, true
}

// meshSvcOpens: a service a stream may be asked for: "ssh", which the
// helper at the other end answers itself (mesh_ssh_unix.go), or a port of
// its loopback. Not carry, and nothing this helper does not know.
func meshSvcOpens(svc string) bool {
	if svc == meshSvcSSH {
		return true
	}
	_, ok := meshTCPPort(svc)
	return ok
}

func meshParsePeer(p meshPeer) (meshPeer, bool) {
	if !putAgentRE.MatchString(p.Agent) || !putNameOK(p.Name) || len(p.Addr) > putAddrMax || len(p.In) > meshMaxIn {
		return p, false
	}
	if p.Addr == "" && p.Key == "" && p.ID == "" {
		return p, false
	}
	if p.Addr != "" {
		if _, err := tailcat.ParseAddr(tailcat.Addr(p.Addr)); err != nil {
			return p, false
		}
	}
	p.node = key.NodePublic{}
	if p.Key != "" {
		k, ok := transport.ParseNodeKey(p.Key)
		if !ok {
			return p, false
		}
		text, _ := k.MarshalText()
		p.Key, p.node = string(text), k
	}
	p.id = nil
	if p.ID != "" {
		id, err := base64.StdEncoding.DecodeString(p.ID)
		if err != nil || len(id) != ed25519.PublicKeySize {
			return p, false
		}
		p.ID, p.id = base64.StdEncoding.EncodeToString(id), ed25519.PublicKey(id)
	}
	in := append([]string(nil), p.In...)
	sort.Strings(in)
	in = slices.Compact(in)
	for _, s := range in {
		if !meshSvcOK(s) {
			return p, false
		}
	}
	p.In = in
	if len(p.Via) > meshMaxCarriers {
		return p, false
	}
	for i, a := range p.Via {
		if !putAgentRE.MatchString(a) || a == p.Agent || slices.Contains(p.Via[:i], a) {
			return p, false
		}
	}
	if len(p.Via) == 0 {
		p.Via = nil
	}
	by, err := base64.StdEncoding.DecodeString(p.By)
	if err != nil || len(by) != ed25519.PublicKeySize {
		return p, false
	}
	p.by = ed25519.PublicKey(by)
	return p, true
}

// meshLoadLocked reads the file once; afterwards the list in memory is the
// one this process wrote, and the door asks it on every request.
func meshLoadLocked() {
	if meshState.loaded {
		return
	}
	meshState.loaded = true
	path := meshPath(meshPeersFile)
	if path == "" {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var list []meshPeer
	if json.Unmarshal(b, &list) != nil {
		warnf("mesh: %s is unreadable; no computer is a peer until the Monitor page sends the list again", path)
		return
	}
	for _, p := range list {
		if p, ok := meshParsePeer(p); ok && len(meshState.peers) < meshMaxPeers {
			meshState.peers = append(meshState.peers, p)
		}
	}
}

func meshSaveLocked() error {
	path := meshPath(meshPeersFile)
	if path == "" {
		return errors.New("no config directory")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(meshState.peers)
	if err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return renameOver(tmp, path)
}

func meshPeers() []meshPeer {
	meshState.Lock()
	defer meshState.Unlock()
	meshLoadLocked()
	if meshState.netOn {
		return append([]meshPeer(nil), meshState.net...)
	}
	return append([]meshPeer(nil), meshState.peers...)
}

// meshPageEntries: how many entries pages have sent here.
func meshPageEntries() int {
	meshState.Lock()
	defer meshState.Unlock()
	meshLoadLocked()
	return len(meshState.peers)
}

// meshDropPageList forgets the entries pages sent, in memory and on disk.
func meshDropPageList() {
	meshState.Lock()
	defer meshState.Unlock()
	meshLoadLocked()
	if len(meshState.peers) == 0 {
		return
	}
	meshState.peers = nil
	if err := meshSaveLocked(); err != nil {
		warnf("mesh: could not clear the list the Monitor page sent: %v", err)
	}
}

// meshNetHeld: this computer's entries come from the owner's signed network,
// and a page's mesh-peer is not taken.
func meshNetHeld() bool {
	meshState.Lock()
	defer meshState.Unlock()
	return meshState.netOn
}

// meshSetNet puts the entries net.go worked out in force (on), or goes back
// to what pages sent (off: no policy is held). A stream ends where what it
// stood on is gone or changed, as when a page changed an entry.
func meshSetNet(list []meshPeer, on bool) {
	meshState.Lock()
	meshLoadLocked()
	old := meshState.peers
	if meshState.netOn {
		old = meshState.net
	}
	meshState.net, meshState.netOn = list, on
	now := meshState.peers
	if on {
		now = list
	}
	old, now = append([]meshPeer(nil), old...), append([]meshPeer(nil), now...)
	meshState.Unlock()
	for _, o := range old {
		i := slices.IndexFunc(now, func(n meshPeer) bool { return n.Agent == o.Agent })
		if i < 0 || now[i].net != o.net || meshGrounds(now[i]) != meshGrounds(o) {
			meshCut(o.Agent)
		}
	}
	for _, n := range now {
		if n.node.IsZero() {
			continue
		}
		if !slices.ContainsFunc(old, func(o meshPeer) bool { return o.node == n.node }) {
			admitNow(n.node)
		}
	}
}

// activeMeshNodes are the keys the tunnel admits for the mesh (direct.go
// Allowed): the peers that may come to the door, while their entries count.
func activeMeshNodes() []key.NodePublic {
	if !meshOn() {
		return nil
	}
	var out []key.NodePublic
	live := meshLive()
	for _, p := range meshPeers() {
		if !p.node.IsZero() && live(p) {
			out = append(out, p.node)
		}
	}
	return out
}

// meshPeerForNode is the peer that dials this computer from k, while the
// mesh is on and its entry counts.
func meshPeerForNode(k key.NodePublic) (meshPeer, bool) {
	if k.IsZero() || !meshOn() {
		return meshPeer{}, false
	}
	for _, p := range meshPeers() {
		if p.node == k && p.live() {
			return p, true
		}
	}
	return meshPeer{}, false
}

func meshPeerByAgent(agent string) (meshPeer, bool) {
	for _, p := range meshPeers() {
		if p.Agent == agent {
			return p, true
		}
	}
	return meshPeer{}, false
}

// meshPeerByID is the peer whose identity id is, while its entry counts.
func meshPeerByID(id ed25519.PublicKey) (meshPeer, bool) {
	if len(id) != ed25519.PublicKeySize {
		return meshPeer{}, false
	}
	for _, p := range meshPeers() {
		if len(p.id) != 0 && p.id.Equal(id) && p.live() {
			return p, true
		}
	}
	return meshPeer{}, false
}

// meshEntryDigest names one entry as held, so a page can tell whether this
// computer already holds the entry it would send: SHA-256 over agent, key,
// address, name, identity, the services (sorted, joined by commas) and the
// road (in order, joined by commas), joined by tabs and ended by a newline,
// and the first 16 hex digits of it. Who signed it is not in it: mesh-key
// leaves out an entry whose signer is gone, and the page sends that one again.
func meshEntryDigest(p meshPeer) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.Agent, p.Key, p.Addr, p.Name, p.ID, strings.Join(p.In, ","), strings.Join(p.Via, ","))
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// meshGrounds is what a stream to or from a peer stands on: its entry without
// the name and without the road. A page that renames a computer, or sends
// the next stream another way, ends nothing that is open.
func meshGrounds(p meshPeer) string {
	return p.Agent + "\t" + p.Key + "\t" + p.Addr + "\t" + p.ID + "\t" + strings.Join(p.In, ",")
}

// ── this computer's keys ─────────────────────────────────────────────────

var meshSeedState struct {
	sync.Mutex
	seed []byte
}

func meshSeed() ([]byte, error) {
	meshSeedState.Lock()
	defer meshSeedState.Unlock()
	if meshSeedState.seed != nil {
		return meshSeedState.seed, nil
	}
	path := meshPath(meshSeedFile)
	if path == "" {
		return nil, errors.New("no config directory")
	}
	if b, err := os.ReadFile(path); err == nil {
		if seed, err := hex.DecodeString(strings.TrimSpace(string(b))); err == nil && len(seed) == 32 {
			meshSeedState.seed = seed
			return seed, nil
		}
	}
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(hex.EncodeToString(seed)+"\n"), 0o600); err != nil {
		return nil, err
	}
	if err := renameOver(tmp, path); err != nil {
		return nil, err
	}
	meshSeedState.seed = seed
	return seed, nil
}

// meshKeyFor is the tailcat key this computer dials the peer with this agent
// id from.
func meshKeyFor(agent string) (key.NodePrivate, error) {
	seed, err := meshSeed()
	if err != nil {
		return key.NodePrivate{}, err
	}
	mac := hmac.New(sha256.New, seed)
	io.WriteString(mac, "mesh client key\x00"+agent)
	raw := mac.Sum(nil)
	raw[0] &= 248
	raw[31] = (raw[31] & 127) | 64
	var priv key.NodePrivate
	if err := priv.UnmarshalText([]byte("privkey:" + hex.EncodeToString(raw))); err != nil {
		return key.NodePrivate{}, err
	}
	return priv, nil
}

// meshIdentity is who this computer is at the end of a stream.
func meshIdentity() (ed25519.PrivateKey, error) {
	seed, err := meshSeed()
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, seed)
	io.WriteString(mac, "mesh identity")
	return ed25519.NewKeyFromSeed(mac.Sum(nil)), nil
}

// ── the page's three commands ────────────────────────────────────────────

// meshPageGate is the gate of the commands that change the list: a machine
// holding the owner's signed network takes its entries from there alone.
func meshPageGate(res *consoleResult) bool {
	if !meshCommandGate(res) {
		return false
	}
	if meshNetHeld() {
		res.Error = "net-held"
		return false
	}
	return true
}

func meshCommandGate(res *consoleResult) bool {
	if !meshSupported || meshOff() {
		res.Error = "unsupported"
		return false
	}
	if !loadTrust().sealed {
		res.Error = "unpinned"
		return false
	}
	return true
}

// runMeshKey tells a page that this computer takes its signature — only a
// command verified under a pinned key gets here — and gives it this
// computer's identity, for each agent id in Cmd (a JSON array) the key this
// computer dials that one from, for each entry that counts the digest of it,
// and how the switches here stand. No address leaves this computer this way.
func runMeshKey(c consoleCmd) consoleResult {
	res := consoleResult{ID: c.ID, Kind: c.Kind, Code: -1}
	if !meshCommandGate(&res) {
		return res
	}
	var dests []string
	if json.Unmarshal([]byte(c.Cmd), &dests) != nil || len(dests) > 4*meshMaxPeers {
		res.Error = "bad-args"
		return res
	}
	ident, err := meshIdentity()
	if err != nil {
		res.Error = "unavailable"
		return res
	}
	keys := map[string]string{}
	self := agentID()
	for _, d := range dests {
		if !putAgentRE.MatchString(d) || d == self {
			continue
		}
		priv, err := meshKeyFor(d)
		if err != nil {
			res.Error = "unavailable"
			return res
		}
		text, _ := priv.Public().MarshalText()
		keys[d] = string(text)
	}
	// A page that has just saved the network: fetched now, so that the
	// answer below is how this computer stands under it (net.go).
	netCatchUp(c.Target)
	held := map[string]string{}
	live := meshLive()
	for _, p := range meshPeers() {
		if live(p) {
			held[p.Agent] = meshEntryDigest(p)
		}
	}
	b, _ := json.Marshal(map[string]any{
		"id":   base64.StdEncoding.EncodeToString(ident.Public().(ed25519.PublicKey)),
		"keys": keys, "held": held,
		// Whether a port would be given here now, and whether this machine
		// carries for others: the page shows a rule that a switch holds back.
		"serving": meshServing(), "carry": meshCarrying(),
		// This helper uses no UDP: what it sends goes through the relay
		// (udp.go).
		"udp_off": udpOff(),
		// The switch for UDP is automatic, and where it stands; null where
		// it is not (udp_auto.go).
		"udp_auto": udpAutoView(udpOff()),
		// The environment holds UDP off here whatever the switch says; and
		// the switch says another road than this process is on, so that it
		// is about to start again.
		"udp_held": udpHeld(), "udp_turning": udpTurned(),
		// The owner's signed network as held here (net.go): the number of the
		// policy in force, 0 for none, and whether it counts this computer in.
		"net": netViewNow(),
	})
	res.Code, res.Out = 0, string(b)
	return res
}

type meshPeerArgs struct {
	Name string   `json:"n"`
	Addr string   `json:"a,omitempty"`
	Key  string   `json:"k,omitempty"`
	ID   string   `json:"i,omitempty"`
	In   []string `json:"in,omitempty"`
	Via  []string `json:"v,omitempty"`
}

// runMeshPeer adds, changes or (with an empty Cmd) removes one peer: Target
// is its agent id, Cmd its entry. Answered with the digest of the entry now
// held ("" when removed). The entry is the signing key's: it counts while
// that key is pinned. A removed peer's streams end at once, and those of one
// whose keys, address or services changed (meshGrounds).
func runMeshPeer(c consoleCmd) consoleResult {
	res := consoleResult{ID: c.ID, Kind: c.Kind, Target: c.Target, Code: -1}
	if !meshPageGate(&res) {
		return res
	}
	agent := strings.TrimSpace(c.Target)
	if !putAgentRE.MatchString(agent) || agent == agentID() {
		res.Error = "bad-target"
		return res
	}
	var next *meshPeer
	if strings.TrimSpace(c.Cmd) != "" {
		signer := commandSigner(c, agentID(), loadTrust())
		if signer == nil {
			// Verified a moment ago and unpinned since, or not a pinned
			// key's at all: an entry needs a key to stand behind it.
			res.Error = "bad-signature"
			return res
		}
		var a meshPeerArgs
		if json.Unmarshal([]byte(c.Cmd), &a) != nil {
			res.Error = "bad-args"
			return res
		}
		p, ok := meshParsePeer(meshPeer{Agent: agent, Name: a.Name, Addr: a.Addr, Key: a.Key, ID: a.ID, In: a.In, Via: a.Via,
			By: base64.StdEncoding.EncodeToString(signer)})
		if !ok || slices.Contains(p.Via, agentID()) {
			res.Error = "bad-args"
			return res
		}
		next = &p
	}
	meshState.Lock()
	meshLoadLocked()
	list := make([]meshPeer, 0, len(meshState.peers)+1)
	var was *meshPeer
	for i, p := range meshState.peers {
		if p.Agent == agent {
			was = &meshState.peers[i]
			continue
		}
		list = append(list, p)
	}
	if next != nil {
		// With the owner's passkey pinned, how wide the network is is the
		// passkey's to say, and that word comes in the signed policy
		// (net.go). Over the tunnel a browser's key keeps an entry or takes
		// from it: no new computer, no other key, no service the entry did
		// not hold. A relay that withholds the policy gains nothing by it.
		if netOwned() {
			wider := was == nil || was.Key != next.Key || was.ID != next.ID
			for _, s := range next.In {
				wider = wider || was == nil || !slices.Contains(was.In, s)
			}
			if wider {
				meshState.Unlock()
				res.Error = "needs-passkey"
				return res
			}
		}
		if len(list) >= meshMaxPeers {
			meshState.Unlock()
			res.Error = "too-many"
			return res
		}
		// One key, one peer: a key held by two entries would let the door
		// take one computer for another.
		for _, p := range list {
			if (next.Key != "" && p.Key == next.Key) || (next.ID != "" && p.ID == next.ID) {
				meshState.Unlock()
				res.Error = "bad-args"
				return res
			}
		}
		list = append(list, *next)
	}
	changed := was != nil && (next == nil || meshGrounds(*was) != meshGrounds(*next))
	old := meshState.peers
	meshState.peers = list
	if err := meshSaveLocked(); err != nil {
		meshState.peers = old
		meshState.Unlock()
		res.Error = "save-failed"
		return res
	}
	digest := ""
	if next != nil {
		digest = meshEntryDigest(*next)
	}
	meshState.Unlock()
	if changed {
		meshCut(agent)
	}
	if next != nil && !next.node.IsZero() {
		admitNow(next.node)
	}
	res.Code, res.Out = 0, digest
	return res
}

// runMeshPeers keeps the peers whose agent ids Cmd lists (a JSON array) and
// drops the rest: the page's way of saying a computer is no longer named by
// any rule.
func runMeshPeers(c consoleCmd) consoleResult {
	res := consoleResult{ID: c.ID, Kind: c.Kind, Code: -1}
	if !meshPageGate(&res) {
		return res
	}
	var keep []string
	if json.Unmarshal([]byte(c.Cmd), &keep) != nil || len(keep) > 4*meshMaxPeers {
		res.Error = "bad-args"
		return res
	}
	meshState.Lock()
	meshLoadLocked()
	var list []meshPeer
	var dropped []string
	for _, p := range meshState.peers {
		if slices.Contains(keep, p.Agent) {
			list = append(list, p)
		} else {
			dropped = append(dropped, p.Agent)
		}
	}
	old := meshState.peers
	meshState.peers = list
	if len(dropped) > 0 {
		if err := meshSaveLocked(); err != nil {
			meshState.peers = old
			meshState.Unlock()
			res.Error = "save-failed"
			return res
		}
	}
	n := len(list)
	meshState.Unlock()
	for _, agent := range dropped {
		meshCut(agent)
	}
	res.Code, res.Out = 0, strconv.Itoa(n)
	return res
}

// runMeshNarrow leaves the entry for a peer (Target) with no more than the
// services Cmd lists ({"in": […], "v": […]}) and with the road it gives,
// keeping the address, the keys and the signature the entry stands on. It is
// how a page takes a service away when it cannot make the whole entry again:
// the peer has not answered in that browser, so its keys are not to hand
// there. Nothing is given by it: a service the entry does not hold already is
// not added, and an entry whose signing key is no longer pinned stays as
// dormant as it was. Answers the entry's digest, "" where there is none.
func runMeshNarrow(c consoleCmd) consoleResult {
	res := consoleResult{ID: c.ID, Kind: c.Kind, Target: c.Target, Code: -1}
	if !meshPageGate(&res) {
		return res
	}
	agent := strings.TrimSpace(c.Target)
	if !putAgentRE.MatchString(agent) || agent == agentID() {
		res.Error = "bad-target"
		return res
	}
	var a struct {
		In  []string `json:"in"`
		Via []string `json:"v"`
	}
	if json.Unmarshal([]byte(c.Cmd), &a) != nil || len(a.In) > meshMaxIn || slices.Contains(a.Via, agentID()) {
		res.Error = "bad-args"
		return res
	}
	meshState.Lock()
	meshLoadLocked()
	at := -1
	for i, p := range meshState.peers {
		if p.Agent == agent {
			at = i
		}
	}
	if at < 0 {
		meshState.Unlock()
		res.Code = 0
		return res
	}
	was := meshState.peers[at]
	next := was
	next.In = nil
	for _, s := range was.In {
		if slices.Contains(a.In, s) {
			next.In = append(next.In, s)
		}
	}
	next.Via = a.Via
	next, ok := meshParsePeer(next)
	if !ok {
		meshState.Unlock()
		res.Error = "bad-args"
		return res
	}
	if meshEntryDigest(next) != meshEntryDigest(was) {
		list := append([]meshPeer(nil), meshState.peers...)
		list[at] = next
		old := meshState.peers
		meshState.peers = list
		if err := meshSaveLocked(); err != nil {
			meshState.peers = old
			meshState.Unlock()
			res.Error = "save-failed"
			return res
		}
	}
	changed := meshGrounds(was) != meshGrounds(next)
	meshState.Unlock()
	if changed {
		meshCut(agent)
	}
	res.Code, res.Out = 0, meshEntryDigest(next)
	return res
}
