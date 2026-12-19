//go:build linux || darwin || freebsd || windows

package main

// The helper network's "ssh" (mesh_stream.go): this helper answers it itself.
//
// Until 2026-12-08 the stream was joined to the machine's own sshd, and a
// rule that let one computer use SSH on another still left the login to
// OpenSSH there: a key to install, a user to name. The owner's decision that
// day was that the helper network is the whole of it and nothing is passed
// on. So the SSH protocol is spoken here, on the stream, and nothing listens
// on a port for it.
//
// Who may come in was settled before the first byte of SSH: the stream's own
// session proved which computer is asking, and the owner's rule names it for
// "ssh" (meshAnswer). So no key, password or account name is asked for, and
// the name the client sends is not read: whoever a rule lets in is the user
// this helper runs as, in that user's own shell, as the page's terminal is.
// The console switch is the switch for this too (meshServing).
//
// What a session may be: a shell, a command (the user's shell -c; cmd.exe /c
// on Windows), sftp (sshfs.go), and the files as a coding agent asks for
// them (mesh_agent.go). The process side of a session is each
// system's own: mesh_ssh_unix.go, mesh_ssh_windows.go. A port of this machine's own loopback may be opened
// through it, as a shell here could open it; nothing is listened for on the
// caller's behalf, and no agent or display is forwarded.
//
// A rule that names "ssh" is a shell from the moment this helper runs, also a
// rule written while "ssh" was still a way to the machine's sshd: that is
// what the owner asked for (nothing is passed on), and the page says which of
// the two a computer does (hello's mesh-ssh).
//
// The host key is this computer's mesh identity (meshIdentity), the key the
// stream's session has already proved: it changes only when the identity does.

import (
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	meshSSHHere = true

	sshShakeWait = 20 * time.Second
	// Channels one connection may hold open at once: sessions and ports.
	sshMaxChannels = 64
	// What a client may put in a session's environment.
	sshMaxEnv      = 32
	sshMaxEnvBytes = 4096
	sshMaxSide     = 4096
	// How long a terminal that says nothing more is waited on once its shell
	// is gone: what is left on it is a job the shell did not wait for.
	sshDrainWait = 500 * time.Millisecond
	// How long what ignores a hangup is left before it is killed.
	sshKillWait = 2 * time.Second
	// How long the caller has to close its side of a channel closed here.
	sshCloseWait = 10 * time.Second
	// How long the sessions have to end before this process becomes its
	// successor (meshSSHStop).
	sshStopWait = time.Second
)

// sshSftpArg is the hidden first argument this program answers sftp under
// (main.go): the subsystem is this binary again, as a process of its own.
const sshSftpArg = "sftp-server"

// sshAgentSub is the subsystem a coding agent's bridge asks for
// (mesh_mcp.go), and sshAgentArg the hidden argument this program answers
// it under, as sftp's is (mesh_agent.go).
const (
	sshAgentSub = "subnsub-agent"
	sshAgentArg = "agent-server"
)

func sshServerConfig() (*ssh.ServerConfig, error) {
	ident, err := meshIdentity()
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromSigner(ident)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true, ServerVersion: "SSH-2.0-subnsub-helper"}
	cfg.AddHostKey(signer)
	return cfg, nil
}

// sshConn is one caller's connection: everything it started ends with it.
type sshConn struct {
	c net.Conn

	mu    sync.Mutex
	ended bool
	next  int
	ends  map[int]func()
}

// hold names something to end with the connection, and gives back what
// forgets it. Already ended: it is ended now.
func (s *sshConn) hold(end func()) func() {
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		end()
		return func() {}
	}
	s.next++
	id := s.next
	s.ends[id] = end
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.ends, id)
		s.mu.Unlock()
	}
}

func (s *sshConn) end() {
	s.mu.Lock()
	s.ended = true
	ends := s.ends
	s.ends = map[int]func(){}
	s.mu.Unlock()
	for _, f := range ends {
		f()
	}
}

// meshSSHServe speaks SSH to the caller on c until either side is done. The
// caller is one a rule names for "ssh"; c closing (the rule gone, the console
// turned off, the tunnel lost) ends every session on it.
func meshSSHServe(c net.Conn) {
	cfg, err := sshServerConfig()
	if err != nil {
		return
	}
	c.SetDeadline(time.Now().Add(sshShakeWait))
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	s := &sshConn{c: c, ends: map[int]func(){}}
	defer s.end()
	defer sc.Close()
	// Nothing is listened for on the caller's behalf, and a keepalive is
	// answered by being refused like the rest.
	go ssh.DiscardRequests(reqs)
	slots := make(chan struct{}, sshMaxChannels)
	for nc := range chans {
		kind := nc.ChannelType()
		if kind != "session" && kind != "direct-tcpip" {
			nc.Reject(ssh.UnknownChannelType, "not offered")
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			nc.Reject(ssh.ResourceShortage, "too many channels")
			continue
		}
		go func(nc ssh.NewChannel) {
			defer func() { <-slots }()
			if kind == "session" {
				s.session(nc)
			} else {
				s.port(nc)
			}
		}(nc)
	}
}

// settle waits for the caller's own close of a channel closed here, reading
// what it still asks meanwhile: until then the channel is not gone, and its
// place among the connection's is not given to another. A caller that never
// closes its side has the whole connection closed.
func (s *sshConn) settle(reqs <-chan *ssh.Request) {
	t := time.NewTimer(sshCloseWait)
	defer t.Stop()
	for {
		select {
		case r, ok := <-reqs:
			if !ok {
				return
			}
			if r.WantReply {
				r.Reply(false, nil)
			}
		case <-t.C:
			s.c.Close()
			ssh.DiscardRequests(reqs)
			return
		}
	}
}

// ── a port of this machine ───────────────────────────────────────────────

// sshDialLoopback dials the loopback address the caller named, and no other:
// a service on ::1 is not the one on 127.0.0.1 at the same port. Only the
// name "localhost" is either.
func sshDialLoopback(host string, port int) (net.Conn, bool, error) {
	if strings.EqualFold(host, "localhost") {
		c, err := meshDialLocal(port)
		return c, true, err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, false, nil
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)), 2*time.Second)
	return c, true, err
}

// port is ssh -L, -D and what an editor's remote mode opens: a port on this
// machine's own loopback, which the shell the caller may have could reach.
func (s *sshConn) port(nc ssh.NewChannel) {
	var p struct {
		Host     string
		Port     uint32
		From     string
		FromPort uint32
	}
	if ssh.Unmarshal(nc.ExtraData(), &p) != nil || p.Port < 1 || p.Port > 65535 {
		nc.Reject(ssh.Prohibited, "only this computer's own ports")
		return
	}
	local, loop, err := sshDialLoopback(p.Host, int(p.Port))
	if !loop {
		nc.Reject(ssh.Prohibited, "only this computer's own ports")
		return
	}
	if err != nil {
		nc.Reject(ssh.ConnectionFailed, "refused")
		return
	}
	defer local.Close()
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	// The channel closed by the caller, not only done writing: the port is
	// let go of, whatever it has yet to say.
	closed := make(chan struct{})
	go func() {
		ssh.DiscardRequests(reqs)
		local.Close()
		close(closed)
	}()
	forget := s.hold(func() { local.Close(); ch.Close() })
	defer forget()
	back := make(chan struct{})
	go func() {
		io.Copy(ch, local)
		ch.CloseWrite()
		close(back)
	}()
	io.Copy(local, ch)
	if cw, ok := local.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
	<-back
	ch.Close()
	select {
	case <-closed:
	case <-time.After(sshCloseWait):
		s.c.Close()
		<-closed
	}
}

// ── a session ────────────────────────────────────────────────────────────

const (
	sshShell = iota
	sshExec
	sshSftp
	sshAgent
)

// sshSubArg is the hidden argument a subsystem's process is this program run
// under; "" for a shell and a command, which are not subsystems.
func sshSubArg(kind int) string {
	switch kind {
	case sshSftp:
		return sshSftpArg
	case sshAgent:
		return sshAgentArg
	}
	return ""
}

type sshSession struct {
	ch   ssh.Channel
	env  []string
	envN int

	wantTTY    bool
	term       string
	modes      string
	cols, rows uint32

	mu      sync.Mutex
	started bool
	// The process and what it is reached through, each system's own.
	sshProc
	gone bool
	// Closed once the process has been waited for.
	waited chan struct{}
	// The session ran to its own end: its process gone and its output
	// delivered. Nothing is signalled after that.
	finished bool
}

// The sessions with a process, for the one moment all of them are ended at
// once (meshSSHStop).
var sshLive struct {
	sync.Mutex
	m map[*sshSession]struct{}
}

func sshSide(n uint32) uint16 {
	if n < 1 {
		return 1
	}
	if n > sshMaxSide {
		return sshMaxSide
	}
	return uint16(n)
}

// sshTermOK: a terminal's name as terminfo spells one.
func sshTermOK(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' || r == '+') {
			return false
		}
	}
	return true
}

// sshEnvOK: the names a client may set, the ones sshd takes where it takes
// any: the language, and how many colours the terminal has.
func sshEnvOK(name, value string) bool {
	if strings.ContainsAny(value, "\x00\n") {
		return false
	}
	return name == "LANG" || name == "COLORTERM" || (strings.HasPrefix(name, "LC_") && len(name) <= 32 && !strings.ContainsAny(name, "=\x00"))
}

func (s *sshConn) session(nc ssh.NewChannel) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	se := &sshSession{ch: ch, waited: make(chan struct{})}
	forget := s.hold(se.kill)
	defer forget()
	done := make(chan uint32, 1)
	for open := true; open; {
		select {
		case r, ok := <-reqs:
			if !ok {
				// Closed by the caller, or the connection is gone.
				se.kill()
				ch.Close()
				return
			}
			ok = se.request(r, done)
			if r.WantReply {
				r.Reply(ok, nil)
			}
		case code := <-done:
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
			open = false
		}
	}
	se.kill()
	ch.Close()
	s.settle(reqs)
}

func (se *sshSession) request(r *ssh.Request, done chan<- uint32) bool {
	switch r.Type {
	case "pty-req":
		var p struct {
			Term             string
			Cols, Rows, W, H uint32
			Modes            string
		}
		if se.isStarted() || ssh.Unmarshal(r.Payload, &p) != nil || len(p.Modes) > 4096 {
			return false
		}
		se.wantTTY, se.term, se.modes, se.cols, se.rows = true, p.Term, p.Modes, p.Cols, p.Rows
		return true
	case "window-change":
		var p struct{ Cols, Rows, W, H uint32 }
		if ssh.Unmarshal(r.Payload, &p) != nil {
			return false
		}
		se.mu.Lock()
		defer se.mu.Unlock()
		if !se.started || se.gone {
			return false
		}
		return se.resize(sshSide(p.Cols), sshSide(p.Rows))
	case "env":
		var p struct{ Name, Value string }
		if se.isStarted() || ssh.Unmarshal(r.Payload, &p) != nil || !sshEnvOK(p.Name, p.Value) {
			return false
		}
		if len(se.env) >= sshMaxEnv || se.envN+len(p.Name)+len(p.Value) > sshMaxEnvBytes {
			return false
		}
		se.envN += len(p.Name) + len(p.Value)
		se.env = append(se.env, p.Name+"="+p.Value)
		return true
	case "shell":
		return se.start(sshShell, "", done) == nil
	case "exec":
		var p struct{ Command string }
		if ssh.Unmarshal(r.Payload, &p) != nil {
			return false
		}
		return se.start(sshExec, p.Command, done) == nil
	case "subsystem":
		var p struct{ Name string }
		if ssh.Unmarshal(r.Payload, &p) != nil {
			return false
		}
		switch p.Name {
		case "sftp":
			return se.start(sshSftp, "", done) == nil
		case sshAgentSub:
			return se.start(sshAgent, "", done) == nil
		}
		return false
	case "signal":
		var p struct{ Signal string }
		if ssh.Unmarshal(r.Payload, &p) != nil {
			return false
		}
		se.mu.Lock()
		defer se.mu.Unlock()
		if !se.started || se.gone || se.isWaited() {
			return false
		}
		return se.signal(p.Signal)
	}
	return false
}

func (se *sshSession) isStarted() bool {
	se.mu.Lock()
	defer se.mu.Unlock()
	return se.started
}

func (se *sshSession) isWaited() bool {
	select {
	case <-se.waited:
		return true
	default:
		return false
	}
}

// begun: the session has its process (se.mu held), and is one meshSSHStop
// ends.
func (se *sshSession) begun() {
	se.started = true
	sshLive.Lock()
	if sshLive.m == nil {
		sshLive.m = map[*sshSession]struct{}{}
	}
	sshLive.m[se] = struct{}{}
	sshLive.Unlock()
}

// ended: the process is gone and what it wrote has been passed on.
func (se *sshSession) ended(code uint32, done chan<- uint32) {
	se.mu.Lock()
	se.finished = true
	se.mu.Unlock()
	done <- code
}

// kill ends the session: the hangup now, and a moment later no appeal, as
// the page's terminal ends its shell (ptyStart).
func (se *sshSession) kill() {
	off, ok := se.hang()
	if !ok {
		return
	}
	go func() {
		time.Sleep(sshKillWait)
		off()
	}()
}

// meshSSHStop ends every SSH session before this process becomes its
// successor (restart_unix.go): the new image keeps none of the connections,
// and nothing would be left to end what ran on them. They get a moment to
// go by themselves, and then no more.
func meshSSHStop() {
	sshLive.Lock()
	var all []*sshSession
	for se := range sshLive.m {
		all = append(all, se)
	}
	sshLive.Unlock()
	var offs []func()
	var waits []chan struct{}
	for _, se := range all {
		if off, ok := se.hang(); ok {
			offs = append(offs, off)
			waits = append(waits, se.waited)
		}
	}
	if len(offs) == 0 {
		return
	}
	t := time.NewTimer(sshStopWait)
	defer t.Stop()
wait:
	for _, w := range waits {
		select {
		case <-w:
		case <-t.C:
			break wait
		}
	}
	for _, off := range offs {
		off()
	}
}
