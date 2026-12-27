package main

// out's guide beside System Settings, for what this program is allowed there.
//
// What macOS gives only by a switch in System Settings (Full Disk Access,
// access.go) the person turns on by hand, on a page this program can open and
// do no more with. out has a guide for such pages: it sits beside System
// Settings, says each step, follows them, and goes once the switch is on. So
// out on this Mac keeps a connection waiting at put.sock ({"op":"guide"},
// put.go), and when a page has this program open System Settings, the
// connection is asked, {"ask":"disk","name":"<the entry in the list>"}; out
// answers one line, {"ok":true} where it took the request (its guide comes up
// a moment later, unless the switch is on already), and leaves another
// connection. With no out here, or one from before the guide, nothing waits
// and System Settings is all the person gets, as before.
//
// Nothing is given to out but the name of the entry, and out is told nothing
// it could not see on this Mac's screen.

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"
)

const (
	// out keeps one waiting; more are its earlier ones.
	putGuideParked = 2
	// out on this Mac answers in milliseconds.
	putGuideWait = 2 * time.Second
)

// putGuideConn is one of out's connections waiting here. Its watcher reads
// it until out goes away (out sends nothing before it is asked), and lets go
// of it when it is taken (as putHistoryConn).
type putGuideConn struct {
	c    net.Conn
	done chan struct{}
	// lost: out went away, or sent what it must not; set before done closes.
	lost bool
}

var putGuideLocal struct {
	sync.Mutex
	conns []*putGuideConn
}

func putParkGuide(c net.Conn) {
	w := &putGuideConn{c: c, done: make(chan struct{})}
	putGuideLocal.Lock()
	if len(putGuideLocal.conns) >= putGuideParked {
		// Its watcher finds it gone from the list and only stops.
		putGuideLocal.conns[0].c.Close()
		putGuideLocal.conns = putGuideLocal.conns[1:]
	}
	putGuideLocal.conns = append(putGuideLocal.conns, w)
	putGuideLocal.Unlock()
	go w.watch()
}

func (w *putGuideConn) watch() {
	var b [1]byte
	_, err := w.c.Read(b[:])
	var ne net.Error
	taken := errors.As(err, &ne) && ne.Timeout()
	putGuideLocal.Lock()
	for i, x := range putGuideLocal.conns {
		if x == w {
			// Nobody took it: out has gone, or broke the protocol.
			putGuideLocal.conns = append(putGuideLocal.conns[:i], putGuideLocal.conns[i+1:]...)
			w.c.Close()
			break
		}
	}
	putGuideLocal.Unlock()
	w.lost = !taken
	close(w.done)
}

// putTakeGuide takes the newest waiting connection, its watcher stopped.
func putTakeGuide() net.Conn {
	for {
		putGuideLocal.Lock()
		n := len(putGuideLocal.conns)
		if n == 0 {
			putGuideLocal.Unlock()
			return nil
		}
		w := putGuideLocal.conns[n-1]
		putGuideLocal.conns = putGuideLocal.conns[:n-1]
		putGuideLocal.Unlock()
		w.c.SetReadDeadline(time.Now())
		<-w.done
		if w.lost {
			w.c.Close()
			continue
		}
		w.c.SetReadDeadline(time.Time{})
		return w.c
	}
}

func putGuideWaiting() int {
	putGuideLocal.Lock()
	defer putGuideLocal.Unlock()
	return len(putGuideLocal.conns)
}

func putGuideReset() {
	putGuideLocal.Lock()
	conns := putGuideLocal.conns
	putGuideLocal.conns = nil
	putGuideLocal.Unlock()
	for _, w := range conns {
		w.c.Close()
		<-w.done
	}
}

// putGuideAsk asks out on this Mac for its guide to what (now "disk": Full
// Disk Access for this program, listed in System Settings as name). True
// where out said it took the request.
func putGuideAsk(what, name string) bool {
	ask, err := json.Marshal(map[string]any{"ask": what, "name": name})
	if err != nil {
		return false
	}
	ask = append(ask, '\n')
	for tries := 0; tries <= putGuideParked; tries++ {
		c := putTakeGuide()
		if c == nil {
			return false
		}
		c.SetDeadline(time.Now().Add(putGuideWait))
		if _, err := c.Write(ask); err == nil {
			if line, err := bufio.NewReaderSize(c, 256).ReadSlice('\n'); err == nil {
				var a struct {
					OK bool `json:"ok"`
				}
				if json.Unmarshal(line, &a) == nil {
					c.Close()
					return a.OK
				}
			}
		}
		// Gone between its wait and the question: the next one, if any.
		c.Close()
	}
	return false
}
