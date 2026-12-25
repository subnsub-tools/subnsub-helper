package main

// primary_copies.go — what the primary does of the page's errands with no
// page open (user 2026-12-25: 为什么很多事情不是应该由 main helper 来做的吗):
// the word about portable copies, and its own roster.
//
// PORTABLE COPIES (clone.go). A copy is admitted and revoked by the page
// that made it, over each machine's tunnel, and so only while that page is
// open: a copy revoked while its machine was off stayed good there until the
// same browser had the page open with the machine on. Now the page leaves
// with the primary what it could not deliver itself: the certificate of a
// copy still to be admitted, or the id of one revoked, and the machines owed
// it (the primary-copies kind, a full pinned key's alone). The coordinator's
// round carries each to its machine as the clone / unclone kind under the
// primary's signature, and to this machine in process, until the machine has
// answered or the copy has run out.
//
// Nothing new is granted by it. A machine admits a certificate only where a
// key pinned THERE signed it (checkClone reads trusted-keys, never the
// delegated keys), whoever carried it, and never one it has revoked (the
// tombstone in clones.revoked); a revocation only takes away. What the
// primary's key gains is the power to end a copy early, and to deliver a
// certificate its owner signed for that very machine.
//
// THE ROSTER. A member's name follows the name the room has for it (the names
// are the primary's to keep now, primary_names.go: the page gave the roster
// the same name, while it was open). A member that no longer answers at the
// address the roster has is tried at the one its own card names (net.go: the
// card is signed by the machine's key, which the owner's policy names).
// Adding a machine stays the page's: a member takes the primary's word only
// once a browser's key has said so there (delegate.go).

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"subnsubmonitor/transport"

	"github.com/tailscale/tailcat"
)

const (
	primaryCopiesFile = "primary-copies"
	// Copies carried at once: a dashboard issues a handful (clonesMax is what
	// one machine keeps).
	primaryCopiesMax = 64
	// One member's whole turn in a round, however many copies it is owed.
	copiesCallTime = 30 * time.Second
	// The most of the record one answer carries.
	copiesAnswerMax = 128 << 10
)

// primaryCopy is one copy the page left word of. Done says how each machine
// stands: "clone" (admitted), "unclone" (told it is revoked), or "no:<why>"
// where the machine refused the certificate for good.
type primaryCopy struct {
	ID      string            `json:"id"`
	Cert    string            `json:"cert,omitempty"`
	Revoked bool              `json:"revoked,omitempty"`
	Exp     int64             `json:"exp"`
	Agents  []string          `json:"agents"`
	Done    map[string]string `json:"done,omitempty"`
}

type copiesPut struct {
	ID      string   `json:"id"`
	Cert    string   `json:"cert"`
	Revoked bool     `json:"revoked"`
	Exp     int64    `json:"exp"`
	Agents  []string `json:"agents"`
}

type copiesArgs struct {
	Put *copiesPut `json:"put"`
}

// copyOwed: the machine has not yet been told what stands for this copy. A
// certificate refused for good is not offered again; a revocation is owed
// whatever became of the certificate.
func copyOwed(c primaryCopy, agent string) bool {
	if c.Revoked {
		return c.Done[agent] != "unclone"
	}
	return c.Done[agent] == ""
}

// primaryCopiesLoad is the record without what has run out: past its expiry
// a copy counts nowhere (each machine sees to that by its own clock), so
// there is nothing left to tell. pruned: the file holds more than this.
// Callers hold primaryFileMu.
func primaryCopiesLoad(now time.Time) (list []primaryCopy, pruned bool) {
	path := primaryPath(primaryCopiesFile)
	if path == "" {
		return nil, false
	}
	var all []primaryCopy
	if err := readJSONFile(path, &all); err != nil {
		if !os.IsNotExist(err) {
			warnf("primary: %s is unreadable; the copies read empty", path)
		}
		return nil, false
	}
	for _, c := range all {
		if !cloneIDRe.MatchString(c.ID) || len(c.Agents) == 0 || len(c.Agents) > cloneScopeMax || now.Unix() >= c.Exp+int64(commandSkew/time.Second) {
			pruned = true
			continue
		}
		list = append(list, c)
	}
	return list, pruned
}

func primaryCopiesSave(list []primaryCopy) error {
	if list == nil {
		list = []primaryCopy{}
	}
	return writeJSONFile(primaryPath(primaryCopiesFile), list)
}

// copiesPutInto is the record with one copy's word added; why is "" where it
// was taken, changed whether the record now says more than it did. A copy
// once revoked stays revoked, whatever is said of it later.
func copiesPutInto(list []primaryCopy, p copiesPut, now time.Time) (out []primaryCopy, changed bool, why string) {
	out, why = copiesPut1(list, p, now)
	if why != "" {
		return nil, false, why
	}
	a, _ := json.Marshal(list)
	b, _ := json.Marshal(out)
	return out, string(a) != string(b), ""
}

func copiesPut1(list []primaryCopy, p copiesPut, now time.Time) ([]primaryCopy, string) {
	if !cloneIDRe.MatchString(p.ID) || len(p.Agents) == 0 || len(p.Agents) > cloneScopeMax {
		return nil, "bad-args"
	}
	exp := p.Exp
	var cert cloneCert
	if p.Cert != "" {
		c, ok := parseCloneCert(p.Cert)
		if !ok || c.ID != p.ID {
			return nil, "bad-clone"
		}
		// Whole as it was signed: a machine would refuse it otherwise, and
		// the record would carry it round after round. Whether the signer
		// counts is each machine's to say, by its own pinned keys.
		sig, _ := base64.StdEncoding.DecodeString(c.Sig)
		if !ed25519.Verify(exactKey(c.By), cloneSigningInput(c), sig) {
			return nil, "bad-clone"
		}
		if time.Unix(c.EXP, 0).Sub(time.Unix(c.IAT, 0)) > cloneMaxLife {
			return nil, "clone-too-long"
		}
		cert, exp = c, c.EXP
	} else if !p.Revoked {
		// a copy to be admitted is its certificate
		return nil, "bad-args"
	}
	// A revocation is taken as long as the record would keep it
	// (primaryCopiesLoad): a machine whose clock is a little behind this one
	// still counts the copy.
	slack := int64(0)
	if p.Revoked {
		slack = int64(commandSkew / time.Second)
	}
	if exp+slack <= now.Unix() {
		return nil, "clone-expired"
	}
	if exp > now.Add(cloneMaxLife+commandSkew).Unix() {
		return nil, "bad-args"
	}
	seen := map[string]bool{}
	var agents []string
	for _, a := range p.Agents {
		if !cloneAgentRe.MatchString(a) {
			return nil, "bad-args"
		}
		// A certificate goes only where it names; that a copy is revoked may
		// be told anywhere.
		if seen[a] || (!p.Revoked && !cloneInScope(cert.Scope, a)) {
			continue
		}
		seen[a] = true
		agents = append(agents, a)
	}
	if len(agents) == 0 {
		return nil, "bad-args"
	}
	out := append([]primaryCopy(nil), list...)
	for i := range out {
		if out[i].ID != p.ID {
			continue
		}
		had := out[i]
		if had.Cert == "" && p.Cert != "" {
			had.Cert, had.Exp = p.Cert, exp
		} else if had.Cert == "" && exp > had.Exp {
			had.Exp = exp
		}
		had.Revoked = had.Revoked || p.Revoked
		merged := append([]string(nil), had.Agents...)
		for _, a := range agents {
			known := false
			for _, b := range merged {
				known = known || a == b
			}
			if !known && len(merged) < cloneScopeMax {
				merged = append(merged, a)
			}
		}
		had.Agents = merged
		out[i] = had
		return out, ""
	}
	if len(out) >= primaryCopiesMax {
		return nil, "too-many"
	}
	sort.Strings(agents)
	return append(out, primaryCopy{ID: p.ID, Cert: p.Cert, Revoked: p.Revoked, Exp: exp, Agents: agents}), ""
}

// runPrimaryCopies answers primary-copies: {"put": {id, cert, revoked, exp,
// agents}} leaves word of one copy (a certificate fills a command, so one a
// call) and is answered with how that copy stands; with no put, how every
// copy carried stands — {"copies": [{id, revoked, done}]} — which the page
// folds into its own record of who has been told.
func runPrimaryCopies(c consoleCmd) consoleResult {
	res, ok := primarySealed(c)
	if !ok {
		return res
	}
	if !primaryIsPrimary() {
		res.Error = "not-primary"
		return res
	}
	var args copiesArgs
	if cmd := strings.TrimSpace(c.Cmd); cmd != "" {
		if json.Unmarshal([]byte(cmd), &args) != nil {
			res.Error = "bad-args"
			return res
		}
	}
	now := time.Now()
	primaryFileMu.Lock()
	list, pruned := primaryCopiesLoad(now)
	changed := false
	if args.Put != nil {
		next, more, why := copiesPutInto(list, *args.Put, now)
		if why != "" {
			primaryFileMu.Unlock()
			res.Error = why
			return res
		}
		list, changed = next, more
	}
	if pruned || changed {
		if err := primaryCopiesSave(list); err != nil {
			primaryFileMu.Unlock()
			res.Error = "save-failed"
			return res
		}
	}
	primaryFileMu.Unlock()
	type view struct {
		ID      string            `json:"id"`
		Revoked bool              `json:"revoked,omitempty"`
		Done    map[string]string `json:"done,omitempty"`
	}
	views := []view{}
	size := 0
	for _, c := range list {
		if args.Put != nil && c.ID != args.Put.ID {
			continue
		}
		v := view{ID: c.ID, Revoked: c.Revoked, Done: c.Done}
		// well inside what one answer carries (transport.Limits): the
		// fullest record there can be would not fit whole
		one, _ := json.Marshal(v)
		if size += len(one) + 1; size > copiesAnswerMax {
			break
		}
		views = append(views, v)
	}
	b, _ := json.Marshal(map[string]any{"copies": views})
	res.Code, res.Out = 0, string(b)
	// Only for word that is new: the same word left again starts no round.
	if changed {
		primaryWake()
	}
	return res
}

// copyMark is what a machine's answer settles for a copy: the kind where it
// took it, "no:<why>" where it refused a certificate for good, "" where it
// is to be asked again (the console off there, the signer not pinned yet, an
// older helper that takes these from a browser alone).
func copyMark(kind string, r consoleResult) string {
	if r.Code == 0 && r.Error == "" {
		return kind
	}
	if kind == "clone" {
		switch r.Error {
		case "bad-clone", "clone-too-long", "clone-expired", "clone-not-here", "clone-revoked":
			return "no:" + r.Error
		}
	}
	return ""
}

// primaryCopiesRound tells each machine what it is still owed: every member
// at once, each within copiesCallTime, and this machine in process.
func primaryCopiesRound(ctx context.Context, sign ed25519.PrivateKey, roster []primaryMember) {
	now := time.Now()
	primaryFileMu.Lock()
	list, pruned := primaryCopiesLoad(now)
	if pruned {
		if err := primaryCopiesSave(list); err != nil {
			warnf("primary: could not save primary-copies: %v", err)
		}
	}
	primaryFileMu.Unlock()
	type task struct{ id, kind, cmd string }
	owed := map[string][]task{}
	for _, c := range list {
		t := task{c.ID, "clone", c.Cert}
		if c.Revoked {
			t = task{c.ID, "unclone", c.ID}
		}
		for _, a := range c.Agents {
			if copyOwed(c, a) {
				owed[a] = append(owed[a], t)
			}
		}
	}
	if len(owed) == 0 {
		return
	}
	members := map[string]primaryMember{}
	for _, m := range roster {
		members[m.Agent] = m
	}
	var mu sync.Mutex
	marks := map[string]map[string]string{} // copy → machine → what its answer settled
	mark := func(id, agent, v string) {
		if v == "" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if marks[id] == nil {
			marks[id] = map[string]string{}
		}
		marks[id][agent] = v
	}
	self := agentID()
	var wg sync.WaitGroup
	for agent, tasks := range owed {
		if agent == self {
			for _, t := range tasks {
				cc := consoleCmd{ID: primaryCmdID(), Kind: t.kind, Cmd: t.cmd}
				if t.kind == "clone" {
					mark(t.id, agent, copyMark(t.kind, runClone(cc)))
				} else {
					mark(t.id, agent, copyMark(t.kind, runUnclone(cc)))
				}
			}
			continue
		}
		m, in := members[agent]
		if !in {
			// not a machine this primary speaks for: the page tells it, as before
			continue
		}
		wg.Add(1)
		go func(m primaryMember, tasks []task) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(ctx, copiesCallTime)
			defer cancel()
			conn, caps, err := primaryHello(ctx, m, sign)
			if err != nil || !capsHas(caps, transport.CapCopies) {
				return
			}
			for _, t := range tasks {
				r, err := conn.command(ctx, t.kind, "", t.cmd)
				if err != nil {
					return
				}
				mark(t.id, m.Agent, copyMark(t.kind, r))
			}
		}(m, tasks)
	}
	wg.Wait()
	if len(marks) == 0 {
		return
	}
	// Onto the record as it is now: the page may have left more word meanwhile.
	primaryFileMu.Lock()
	defer primaryFileMu.Unlock()
	list, _ = primaryCopiesLoad(time.Now())
	for i := range list {
		for agent, v := range marks[list[i].ID] {
			// that a machine was told of the revocation is never written over
			if list[i].Done[agent] == "unclone" {
				continue
			}
			if list[i].Done == nil {
				list[i].Done = map[string]string{}
			}
			list[i].Done[agent] = v
		}
	}
	if err := primaryCopiesSave(list); err != nil {
		warnf("primary: could not save primary-copies: %v", err)
	}
}

// primaryRosterNames gives each member the name the room has for it. Only a
// name the room holds: where it holds none the roster keeps what the page
// gave, which this machine cannot know better. Reports whether anything
// changed, so the round that pushes the names to the Macs can be woken.
func primaryRosterNames(names map[string]string) bool {
	primaryFileMu.Lock()
	defer primaryFileMu.Unlock()
	list := primaryRosterLoad()
	changed := false
	for i := range list {
		n := strings.TrimSpace(names[list[i].Agent])
		if n == "" || n == list[i].Name || !putNameOK(n) {
			continue
		}
		list[i].Name, changed = n, true
	}
	if !changed {
		return false
	}
	if err := primaryRosterSave(list); err != nil {
		warnf("primary: could not save the roster: %v", err)
		return false
	}
	return true
}

// primaryRosterAddrs: the members in quiet did not answer at the address
// given with each, the roster's when the round began. Where a member's own
// card, as this machine holds and has verified it, names another address,
// the roster takes that one: the next round dials it. Only over the address
// that was tried: one the page or the member's own join wrote meanwhile has
// not been, and stands. Reports whether any address changed. A member that
// is simply off has the same address on its card, and nothing changes.
func primaryRosterAddrs(quiet map[string]string, cardAddr func(agent string) string) bool {
	if len(quiet) == 0 {
		return false
	}
	primaryFileMu.Lock()
	defer primaryFileMu.Unlock()
	list := primaryRosterLoad()
	changed := false
	for i := range list {
		m := &list[i]
		if tried, miss := quiet[m.Agent]; !miss || tried != m.Addr {
			continue
		}
		addr := cardAddr(m.Agent)
		if addr == "" || addr == m.Addr || len(addr) > putAddrMax {
			continue
		}
		if _, err := tailcat.ParseAddr(tailcat.Addr(addr)); err != nil {
			continue
		}
		warnf("primary: %s is tried at the address its card names", m.Name)
		m.Addr, changed = addr, true
	}
	if !changed {
		return false
	}
	if err := primaryRosterSave(list); err != nil {
		warnf("primary: could not save the roster: %v", err)
		return false
	}
	return true
}

// primaryCardAddr is the tunnel address on a member's card, "" where this
// machine holds no card of it that its key signed under a policy that
// counts here.
var primaryCardAddr = func(agent string) string {
	netEnsureLoaded()
	netState.Lock()
	e := netState.held.Policy
	w := netState.world
	netState.Unlock()
	// as netPairOpen reads it: the policy's signer has to count here now
	if e == nil || !w.live || !netSignerOK(w.by, e.Cert) {
		return ""
	}
	return w.cards[agent].Addr
}
