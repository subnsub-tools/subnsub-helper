package main

import (
	"bufio"
	"io"
	"strings"
	"testing"
	"time"
)

// fakeOutGuide is out on this Mac waiting to be asked for its guide: it
// answers what it is asked with answer, and says what it was asked.
func fakeOutGuide(t *testing.T, answer string) <-chan string {
	t.Helper()
	asked := make(chan string, 1)
	c, err := sockDial(putSockPath(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	io.WriteString(c, "{\"op\":\"guide\"}\n")
	go func() {
		defer c.Close()
		c.SetDeadline(time.Now().Add(30 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			asked <- ""
			return
		}
		asked <- strings.TrimSpace(line)
		io.WriteString(c, answer+"\n")
	}()
	return asked
}

func waitGuideParked(t *testing.T, n int) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if putGuideWaiting() == n {
			return
		}
	}
	t.Fatalf("%d guide connections waiting, want %d", putGuideWaiting(), n)
}

// out waiting here is asked for its guide, with the entry's name, and its
// answer is what is told; with no out waiting nothing is asked and nothing
// waited for.
func TestPutGuideAsksOut(t *testing.T) {
	putHistoryFixture(t)
	if putGuideAsk("disk", "subnsub") {
		t.Fatal("a guide with no out waiting")
	}
	asked := fakeOutGuide(t, `{"ok":true}`)
	waitGuideParked(t, 1)
	if !putGuideAsk("disk", "subnsub") {
		t.Fatal("out said its guide comes up, and that was not told")
	}
	if a := <-asked; a != `{"ask":"disk","name":"subnsub"}` {
		t.Fatalf("out was asked %q", a)
	}
	if putGuideWaiting() != 0 {
		t.Fatal("an asked connection is still waiting")
	}
	// out with a guide up already, or with nothing to show, says no.
	fakeOutGuide(t, `{"ok":false}`)
	waitGuideParked(t, 1)
	if putGuideAsk("disk", "subnsub") {
		t.Fatal("out said no, and a guide was told")
	}
}

// An out that has quit is not asked: the one still waiting is.
func TestPutGuideSkipsOutGone(t *testing.T) {
	putHistoryFixture(t)
	gone, err := sockDial(putSockPath(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(gone, "{\"op\":\"guide\"}\n")
	waitGuideParked(t, 1)
	gone.Close()
	waitGuideParked(t, 0)
	asked := fakeOutGuide(t, `{"ok":true}`)
	waitGuideParked(t, 1)
	if !putGuideAsk("disk", "subnsub") {
		t.Fatal("the out still waiting was not asked")
	}
	if a := <-asked; a == "" {
		t.Fatal("out was asked nothing")
	}
}

// A page that has System Settings opened has out asked for its guide, by the
// name the entry has in the list; one whose System Settings did not open
// has not.
func TestAccessOpenAsksForGuide(t *testing.T) {
	full := false
	accessStub(t, &full, func(string) bool { return false })
	named := make(chan string, 1)
	accessGuide = func(name string) bool { named <- name; return true }
	body, code := runAccessCommand("access-open")
	if b, ok := body.(accessBody); code != "" || !ok || !b.Guide {
		t.Fatalf("access-open: %+v %q, want the guide told of", body, code)
	}
	select {
	case name := <-named:
		if name != accessName() {
			t.Fatalf("the guide was asked for %q, the entry is %q", name, accessName())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("out was not asked for its guide")
	}
	accessOpen = func() string { return "no-screen" }
	if _, code := runAccessCommand("access-open"); code != "no-screen" {
		t.Fatalf("access-open with no screen: %q", code)
	}
	select {
	case <-named:
		t.Fatal("a guide was asked for beside a System Settings that did not open")
	case <-time.After(200 * time.Millisecond):
	}
}
