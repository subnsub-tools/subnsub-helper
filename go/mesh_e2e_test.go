package main

// Three helpers as three processes, each with a home of its own, over real
// tunnels and the public DERP, and a page played here: it pins its key on
// each, asks each for its keys, sends each its entries, and then a command
// line on the first reaches a port on the third, straight and through the
// second. Opt-in: it needs the network and a built helper.
//
//	go build -o /tmp/helper . && MON_MESH_BIN=/tmp/helper go test -run E2EMeshProcesses -v .

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"subnsubmonitor/transport"

	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

type meshProc struct {
	name, home, addr, agent string
	browser                 key.NodePrivate
	cl                      *tailcat.Client
	hc                      *http.Client
	log                     *bytes.Buffer
	// What mesh-key answered.
	id   string
	keys map[string]string
}

func TestE2EMeshProcesses(t *testing.T) {
	bin := os.Getenv("MON_MESH_BIN")
	if bin == "" {
		t.Skip("set MON_MESH_BIN to a built helper to run three of them against a real DERP")
	}
	// Before any helper is started: where there is no mesh there is nothing
	// to try, and on Windows HOME alone would not keep the commands below
	// away from this user's own configuration.
	if !meshSupported {
		t.Skip("no mesh on this system")
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	env := func(m *meshProc) []string {
		var out []string
		for _, e := range os.Environ() {
			if strings.HasPrefix(e, "HOME=") || strings.HasPrefix(e, "USERPROFILE=") || strings.HasPrefix(e, "XDG_CONFIG_HOME=") || strings.HasPrefix(e, "MON_") || strings.HasPrefix(e, "SUBNSUB_") {
				continue
			}
			out = append(out, e)
		}
		return append(out, "HOME="+m.home, "USERPROFILE="+m.home)
	}
	run := func(m *meshProc, stdin string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = env(m)
		cmd.Stdin = strings.NewReader(stdin)
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		if err != nil {
			return out.String() + errOut.String(), err
		}
		return out.String(), nil
	}
	must := func(m *meshProc, args ...string) string {
		t.Helper()
		out, err := run(m, "", args...)
		if err != nil {
			t.Fatalf("%s: %v: %v\n%s", m.name, args, err, out)
		}
		return out
	}
	command := func(m *meshProc, kind, target, cmd string) consoleResult {
		t.Helper()
		var b [8]byte
		rand.Read(b[:])
		id := hex.EncodeToString(b[:])
		at := time.Now().Unix()
		sig := ed25519.Sign(priv, commandSigningInput(m.agent, id, kind, target, at, cmd))
		f, _ := transport.New(transport.TypeCommand, m.agent, id, transport.Command{Kind: kind, Cmd: cmd, Target: target, Sig: base64.StdEncoding.EncodeToString(sig), At: at})
		body, _ := transport.Encode(f)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://tailcat/v1/command", bytes.NewReader(body))
		resp, err := m.hc.Do(req)
		if err != nil {
			t.Fatalf("%s: %s: %v", m.name, kind, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		out, err := transport.Decode(raw)
		if err != nil {
			t.Fatalf("%s: %s: unreadable answer (%d): %s", m.name, kind, resp.StatusCode, raw)
		}
		var res consoleResult
		json.Unmarshal(out.Body, &res)
		if res.Code != 0 {
			t.Fatalf("%s: %s %s: %+v (%s)", m.name, kind, target, res, raw)
		}
		return res
	}

	procs := []*meshProc{{name: "alpha"}, {name: "carrier"}, {name: "omega"}}
	a, c, o := procs[0], procs[1], procs[2]
	for _, m := range procs {
		// A short path: the helper's sockets are under it, and a unix
		// socket's address has room for 108 bytes, which the names
		// t.TempDir() makes on a Windows runner leave too little of.
		base, terr := os.MkdirTemp("", "m")
		if terr != nil {
			t.Fatal(terr)
		}
		t.Cleanup(func() { os.RemoveAll(base) })
		m.home = filepath.Join(base, m.name)
		os.MkdirAll(m.home, 0o700)
		m.browser = key.NewNode()
		must(m, "name", m.name)
		must(m, "trust", base64.StdEncoding.EncodeToString(pub))
		must(m, "allow", m.browser.Public().String())
		must(m, "direct", "on")
		must(m, "console", "on")
	}
	must(c, "carry", "on")
	for _, m := range procs {
		m.log = &bytes.Buffer{}
		d := exec.Command(bin, "connect", "https://relay.invalid")
		d.Env = env(m)
		d.Stdout, d.Stderr = m.log, m.log
		if err := d.Start(); err != nil {
			t.Fatal(err)
		}
		m := m
		t.Cleanup(func() {
			d.Process.Kill()
			d.Wait()
			if t.Failed() {
				t.Logf("%s's helper said:\n%s", m.name, m.log.String())
			}
		})
	}
	// Each tunnel up, and the page connected to it under a key of its own.
	for _, m := range procs {
		deadline := time.Now().Add(2 * time.Minute)
		for m.addr == "" {
			out, _ := run(m, "", "address")
			if line := strings.TrimSpace(strings.SplitN(out, "\n", 2)[0]); line != "" && !strings.HasPrefix(line, "(") {
				if _, err := tailcat.ParseAddr(tailcat.Addr(line)); err == nil {
					m.addr = line
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s published no address:\n%s\n%s", m.name, out, m.log.String())
			}
			time.Sleep(time.Second)
		}
		cl := &tailcat.Client{Server: tailcat.ConnBlob(m.addr), Key: m.browser, Logf: logger.Discard}
		t.Cleanup(func() { cl.Close() })
		m.cl = cl
		m.hc = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return cl.DialTCPPort(ctx, directPort)
		}}}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://tailcat/v1/hello", nil)
		resp, err := m.hc.Do(req)
		if err != nil {
			cancel()
			t.Fatalf("%s: hello: %v", m.name, err)
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		resp.Body.Close()
		cancel()
		f, err := transport.Decode(raw)
		if err != nil || f.AgentID == "" {
			t.Fatalf("%s: hello: %v %s", m.name, err, raw)
		}
		m.agent = f.AgentID
		if !strings.Contains(string(raw), `"mesh"`) {
			t.Fatalf("%s's hello does not name mesh: %s", m.name, raw)
		}
	}
	// Every helper's keys.
	for _, m := range procs {
		var others []string
		for _, x := range procs {
			if x != m {
				others = append(others, x.agent)
			}
		}
		dj, _ := json.Marshal(others)
		r := command(m, "mesh-key", "", string(dj))
		var k struct {
			ID      string            `json:"id"`
			Keys    map[string]string `json:"keys"`
			Serving bool              `json:"serving"`
			Carry   bool              `json:"carry"`
		}
		if err := json.Unmarshal([]byte(r.Out), &k); err != nil || k.ID == "" || len(k.Keys) != 2 || !k.Serving || k.Carry != (m == c) {
			t.Fatalf("%s: mesh-key: %s", m.name, r.Out)
		}
		m.id, m.keys = k.ID, k.Keys
	}
	port := echoPort(t)
	svc := "tcp:" + strconv.Itoa(port)
	entry := func(on *meshProc, of *meshProc, e meshPeerArgs) {
		t.Helper()
		e.Name = of.name
		b, _ := json.Marshal(e)
		command(on, "mesh-peer", of.agent, string(b))
	}
	// alpha may dial both, and knows who omega is.
	entry(a, o, meshPeerArgs{Addr: o.addr, ID: o.id})
	entry(a, c, meshPeerArgs{Addr: c.addr})
	// carrier carries for alpha, to omega.
	entry(c, a, meshPeerArgs{Key: a.keys[c.agent], In: []string{"carry"}})
	entry(c, o, meshPeerArgs{Addr: o.addr})
	// omega gives alpha the port, whether it comes itself or is carried.
	entry(o, a, meshPeerArgs{Key: a.keys[o.agent], ID: a.id, In: []string{svc}})
	entry(o, c, meshPeerArgs{Key: c.keys[o.agent]})

	if out := must(a, "peers"); !strings.Contains(out, "omega") || !strings.Contains(out, "carrier") || !strings.Contains(out, "alpha") {
		t.Fatalf("alpha's peers:\n%s", out)
	}
	if out := must(o, "peers"); !strings.Contains(out, "may ask here: "+svc) {
		t.Fatalf("omega's peers:\n%s", out)
	}
	t0 := time.Now()
	out, err := run(a, "straight there", "nc", "omega", strconv.Itoa(port))
	if err != nil || out != "straight there" {
		t.Fatalf("nc omega: %q %v\nalpha: %s\nomega: %s", out, err, a.log.String(), o.log.String())
	}
	t.Logf("straight: %s", time.Since(t0).Round(time.Millisecond))
	t0 = time.Now()
	out, err = run(a, "through the carrier", "nc", "omega", strconv.Itoa(port), "--via", "carrier")
	if err != nil || out != "through the carrier" {
		t.Fatalf("nc omega --via carrier: %q %v\nalpha: %s\ncarrier: %s\nomega: %s", out, err, a.log.String(), c.log.String(), o.log.String())
	}
	t.Logf("carried: %s", time.Since(t0).Round(time.Millisecond))
	// A megabyte each way through the carrier, whole.
	big := strings.Repeat("0123456789abcdef", 1<<16)
	t0 = time.Now()
	out, err = run(a, big, "nc", "omega", strconv.Itoa(port), "--via", "carrier")
	if err != nil || out != big {
		t.Fatalf("a megabyte through the carrier: %d bytes back, %v", len(out), err)
	}
	t.Logf("1 MiB each way, carried: %s", time.Since(t0).Round(time.Millisecond))
	// How far the others are from alpha, as its helper measures it.
	lj, _ := json.Marshal([]string{o.agent, c.agent})
	type linksAnswer struct {
		Links   map[string]meshLink `json:"links"`
		Pending []string            `json:"pending"`
	}
	var links linksAnswer
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
		links = linksAnswer{}
		r := command(a, "mesh-links", "", string(lj))
		if err := json.Unmarshal([]byte(r.Out), &links); err != nil {
			t.Fatalf("mesh-links: %v: %s", err, r.Out)
		}
		if len(links.Pending) == 0 && len(links.Links) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("mesh-links never settled: %s", r.Out)
		}
	}
	for _, m := range []*meshProc{o, c} {
		l := links.Links[m.agent]
		if l.Err != "" || l.Ms <= 0 || l.Road == "" {
			t.Fatalf("alpha to %s: %+v", m.name, l)
		}
		t.Logf("alpha to %s: %.1f ms, %s", m.name, l.Ms, l.Road)
	}
	// The road the page chose: alpha's entry for omega names the carrier, and
	// a command line that names no road takes it.
	entry(a, o, meshPeerArgs{Addr: o.addr, ID: o.id, Via: []string{c.agent}})
	if out := must(a, "peers"); !strings.Contains(out, "through carrier") {
		t.Fatalf("alpha's peers do not say the road:\n%s", out)
	}
	out, err = run(a, "the road the page chose", "nc", "omega", strconv.Itoa(port))
	if err != nil || out != "the road the page chose" {
		t.Fatalf("nc omega by the page's road: %q %v", out, err)
	}
	// What omega does not give, and what the carrier does not do.
	if out, err := run(a, "", "nc", "omega", "1"); err == nil || !strings.Contains(out, "does not give") {
		t.Fatalf("a port omega's entry does not name: %q %v", out, err)
	}
	must(c, "carry", "off")
	if out, err := run(a, "", "nc", "omega", strconv.Itoa(port), "--via", "carrier"); err == nil || !strings.Contains(out, "carry on") {
		t.Fatalf("through a carrier switched off: %q %v", out, err)
	}
	if out, err := run(a, "", "nc", "omega", strconv.Itoa(port)); err == nil || !strings.Contains(out, "carry on") {
		t.Fatalf("the page's road, its carrier switched off: %q %v", out, err)
	}
	if out, err := run(a, "straight after all", "nc", "omega", strconv.Itoa(port), "--direct"); err != nil || out != "straight after all" {
		t.Fatalf("nc omega --direct: %q %v", out, err)
	}
	// omega may not reach alpha: no entry on omega lets it dial.
	if out, err := run(o, "", "nc", "alpha", strconv.Itoa(port)); err == nil {
		t.Fatalf("omega reached alpha: %q", out)
	} else {
		t.Logf("omega to alpha: %s", strings.TrimSpace(out))
	}
	// SSH: omega's helper answers it itself, whether or not this host runs
	// an sshd, and the rule is the login.
	entry(o, a, meshPeerArgs{Key: a.keys[o.agent], ID: a.id, In: []string{svc, "ssh"}})
	out, _ = run(a, "SSH-2.0-meshtest\r\n", "nc", "omega", "ssh", "--direct")
	if !strings.HasPrefix(out, "SSH-2.0-subnsub-helper") {
		t.Fatalf("the helper's SSH greeting through the mesh: %q", out)
	}
	// A coding agent on alpha looks at omega's files: the MCP server, its
	// stream opened by the first message and the files asked for over it.
	if err := os.MkdirAll(filepath.Join(o.home, "proj"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o.home, "proj", "AGENTS.md"), []byte("the rules on omega\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t0 = time.Now()
	out, err = run(a, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`+"\n"+
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read","arguments":{"path":"AGENTS.md"}}}`+"\n"+
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"grep","arguments":{"pattern":"rules on"}}}`+"\n",
		"mcp", "omega", "--direct", "--root", "~/proj")
	if err != nil || !strings.Contains(out, "That folder holds AGENTS.md") || !strings.Contains(out, `1\tthe rules on omega`) ||
		!strings.Contains(out, "AGENTS.md:1: the rules on omega") || strings.Contains(out, `"isError":true`) {
		t.Fatalf("mcp omega: %q %v\nomega: %s", out, err, o.log.String())
	}
	t.Logf("mcp omega, a read and a search: %s", time.Since(t0).Round(time.Millisecond))
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Logf("no ssh client on this host; the system's own not tried")
		return
	}
	// The system's ssh, with no key to offer and a name omega has no user
	// of: a command, and a file by scp where there is one.
	// A configuration of its own, empty, so that the user's is not read.
	conf := filepath.Join(a.home, "ssh_config")
	if err := os.WriteFile(conf, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	opts := []string{"-F", conf, "-o", "ProxyCommand=" + bin + " nc %h ssh --direct", "-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=" + filepath.Join(a.home, "known"), "-o", "IdentityAgent=none", "-o", "IdentityFile=none", "-o", "BatchMode=yes"}
	tool := func(name string, args ...string) (string, string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = env(a)
		// Files are named from here, with no drive letter for scp to read
		// as a host's name.
		cmd.Dir = a.home
		var so, se bytes.Buffer
		cmd.Stdout, cmd.Stderr = &so, &se
		err := cmd.Run()
		return so.String(), se.String(), err
	}
	t0 = time.Now()
	line := "echo in; pwd; exit 7"
	if runtime.GOOS == "windows" {
		// The session there is cmd.exe.
		line = "echo in& cd& exit 7"
	}
	so, se, err := tool(sshBin, append(append([]string{}, opts...), "nobody-here@omega", line)...)
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 7 || !strings.EqualFold(strings.ReplaceAll(so, "\r", ""), "in\n"+o.home+"\n") {
		t.Fatalf("ssh omega: %q %v\n%s\nomega: %s", so, err, se, o.log.String())
	}
	t.Logf("ssh omega, a command: %s", time.Since(t0).Round(time.Millisecond))
	if scpBin, err := exec.LookPath("scp"); err == nil {
		src := filepath.Join(a.home, "sent.txt")
		if err := os.WriteFile(src, []byte(big), 0o600); err != nil {
			t.Fatal(err)
		}
		if so, se, err := tool(scpBin, append(append([]string{}, opts...), "sent.txt", "nobody-here@omega:got.txt")...); err != nil {
			t.Fatalf("scp to omega: %v\n%s%s", err, so, se)
		}
		if b, err := os.ReadFile(filepath.Join(o.home, "got.txt")); err != nil || string(b) != big {
			t.Fatalf("what scp left on omega: %d bytes, %v", len(b), err)
		}
	}
	// The rule gone, so is the login.
	entry(o, a, meshPeerArgs{Key: a.keys[o.agent], ID: a.id, In: []string{svc}})
	if so, _, err := tool(sshBin, append(append([]string{}, opts...), "nobody-here@omega", "echo in")...); err == nil {
		t.Fatalf("ssh omega without the rule: %q", so)
	}
}
