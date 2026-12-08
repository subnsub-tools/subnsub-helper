//go:build linux || darwin || freebsd || windows

package main

import (
	"crypto/ed25519"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshOver is an SSH client on a stream this machine opened to itself: no key
// and no password, a name nobody here has, and the host key the entry's
// identity says it must be.
func sshOver(t *testing.T, f *meshFixture) (*ssh.Client, func()) {
	t.Helper()
	c, done := f.open(t, "macOther01", nil, "ssh", "")
	ident, err := meshIdentity()
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewPublicKey(ident.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	cc, chans, reqs, err := ssh.NewClientConn(c, "other", &ssh.ClientConfig{User: "nobody-here", HostKeyCallback: ssh.FixedHostKey(host)})
	if err != nil {
		done()
		t.Fatalf("no SSH on the stream: %v", err)
	}
	c.SetDeadline(time.Time{})
	cl := ssh.NewClient(cc, chans, reqs)
	return cl, func() { cl.Close(); done() }
}

func sshEntry(t *testing.T, f *meshFixture, in ...string) meshPeerArgs {
	t.Helper()
	return meshPeerArgs{Name: "Other", Addr: testPutAddr(t), Key: f.dialKey(t, "macOther01"), ID: f.selfID(t), In: in}
}
