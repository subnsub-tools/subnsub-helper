//go:build windows

package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestWinSSHLines(t *testing.T) {
	xml := []byte(`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='OpenSSH'/><EventID>4</EventID><TimeCreated SystemTime='2026-12-08T13:13:02.3962173Z'/><Execution ProcessID='3432' ThreadID='3436'/><Channel>OpenSSH/Operational</Channel><Security UserID='S-1-5-18'/></System><EventData><Data Name='process'>sshd</Data><Data Name='payload'>Accepted publickey for bob from 203.0.113.9 port 33364 ssh2: ED25519 SHA256:abc</Data></EventData></Event><Event xmlns='x'><System><Provider Name="OpenSSH"/><Security UserID="S-1-5-18"/><Execution ThreadID='1' ProcessID='77'/><TimeCreated SystemTime='2026-12-08T13:14:00.5Z'/></System><EventData><Data Name='process'>sshd</Data><Data Name='payload'>Failed password for invalid user a&amp;b from 198.51.100.7 port 4 ssh2</Data></EventData></Event><Event xmlns='x'><System><Provider Name='OpenSSH'/><TimeCreated SystemTime='2026-12-08T13:15:00Z'/><Execution ProcessID='5'/><Security UserID='S-1-5-18'/></System><EventData><Data Name='process'>other</Data><Data Name='payload'>Accepted publickey for eve from 192.0.2.1 port 1 ssh2</Data></EventData></Event><Event xmlns='x'><System><Provider Name='OpenSSH'/><TimeCreated SystemTime='2026-12-08T13:16:00Z'/><Execution ProcessID='6'/><Security UserID='S-1-5-21-1-2-3-1001'/></System><EventData><Data Name='process'>sshd</Data><Data Name='payload'>Accepted publickey for mallory from 192.0.2.2 port 1 ssh2</Data></EventData></Event>`)
	lines, whole := winSSHLines(xml)
	if !whole {
		t.Fatal("whole events read as cut")
	}
	if _, whole := winSSHLines(xml[:len(xml)-20]); whole {
		t.Error("cut events read as whole")
	}
	// The same as wevtutil writes it when asked for Unicode.
	wide := []byte{0xff, 0xfe}
	for _, c := range string(xml) {
		wide = append(wide, byte(c), byte(c>>8))
	}
	if again, _ := winSSHLines(winEventText(wide)); len(again) != len(lines) {
		t.Errorf("UTF-16: %d lines, not %d", len(again), len(lines))
	}
	if len(lines) != 2 || lines[0].pid != 3432 || lines[0].ident != "sshd" || lines[1].msg != "Failed password for invalid user a&b from 198.51.100.7 port 4 ssh2" {
		t.Fatalf("lines: %+v", lines)
	}
	if lines[0].at.Unix() != time.Date(2026, 12, 8, 13, 13, 2, 0, time.UTC).Unix() {
		t.Errorf("time: %v", lines[0].at)
	}
	evs := sshdEvents(lines)
	okN, failN := 0, 0
	for _, e := range evs {
		if e.ok {
			okN++
		} else {
			failN++
		}
	}
	if okN != 1 || failN != 1 {
		t.Errorf("events: %+v", evs)
	}
}

// The logins of the machine the test runs on: whatever it has, the frame
// is whole, and where OpenSSH is installed its state and log are read.
func TestWindowsLoginsRead(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	b := loginsRead(ctx, time.Now())
	j, _ := json.Marshal(b)
	t.Logf("%s", j)
	if b.OS != "windows" || b.TS.State != "absent" || b.SSHD.Kbd || b.SSHD.Root != "" {
		t.Fatalf("frame: %s", j)
	}
	switch b.SSHD.State {
	case "ok":
		if b.Open.State != "ok" && b.Open.State != "denied" && b.Open.State != "absent" {
			t.Errorf("OpenSSH's log: %q", b.Open.State)
		}
	case "absent", "denied":
	default:
		t.Errorf("sshd: %q", b.SSHD.State)
	}
}
