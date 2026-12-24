package main

import (
	"encoding/json"
	"net/http"
	"runtime"
	"testing"

	"subnsubmonitor/transport"
	"tailscale.com/types/key"
)

func TestPermsView(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no user id and group list to read on Windows")
	}
	f := newFilesFixture(t)
	permsUse(t, 1000, []string{"users", "sudo"}, true, false)
	rec := speedCall(t, f.h, &f.peer, "GET", "/v1/perms", nil)
	if rec.Code != 200 {
		t.Fatalf("view: %d %s", rec.Code, rec.Body.String())
	}
	fr, err := transport.Decode(rec.Body.Bytes())
	if err != nil || fr.Type != transport.TypePerms {
		t.Fatalf("frame: %v %+v", err, fr)
	}
	var b permsBody
	if err := json.Unmarshal(fr.Body, &b); err != nil {
		t.Fatal(err)
	}
	if b.As != "admin" || len(b.Groups) != 1 || b.Groups[0] != "sudo" || b.Disk == nil || b.Disk.Full {
		t.Fatalf("body: %+v", b)
	}
	// Only a browser on the list.
	stranger := key.NewNode().Public()
	if rec := speedCall(t, f.h, &stranger, "GET", "/v1/perms", nil); rec.Code != http.StatusForbidden {
		t.Errorf("stranger: %d", rec.Code)
	}
	if rec := speedCall(t, f.h.mux, nil, "GET", "/v1/perms", nil); rec.Code != http.StatusForbidden {
		t.Errorf("no peer: %d", rec.Code)
	}
	if !tailnetInnerOK("/v1/perms") {
		t.Error("/v1/perms is not served on the tailnet road")
	}
	rec = speedCall(t, f.h, &f.peer, "GET", "/v1/hello", nil)
	fr, _ = transport.Decode(rec.Body.Bytes())
	var hello transport.Hello
	json.Unmarshal(fr.Body, &hello)
	if !containsStr(hello.Caps, transport.CapPerms) {
		t.Fatalf("hello caps: %v", hello.Caps)
	}
}

// out's panel (manage.go): the state says how Full Disk Access stands on a
// Mac, and "disk" is out saying it is taking the person to the switch.
func TestManageDisk(t *testing.T) {
	manageFixture(t)
	full := false
	oldFull, oldOn := accessFull, accessOn
	accessFull, accessOn = func() bool { return full }, true
	clear := func() {
		accessAskedState.Lock()
		accessAskedState.read, accessAskedState.asked = false, false
		accessAskedState.Unlock()
	}
	clear()
	t.Cleanup(func() {
		accessFull, accessOn = oldFull, oldOn
		clear()
	})
	disk := func(s map[string]any) map[string]any {
		d, _ := s["disk"].(map[string]any)
		return d
	}
	permsUse(t, 501, []string{"staff", "admin"}, true, false)
	accessFull = func() bool { return full }
	s := manageAsk(t, map[string]any{"what": "state"})
	if d := disk(s); d == nil || d["full"] != false || d["asked"] != false || (runtime.GOOS != "windows" && s["as"] != "admin") {
		t.Fatalf("state: %v", s)
	}
	if d := disk(manageAsk(t, map[string]any{"what": "disk"})); d == nil || d["full"] != false || d["asked"] != true {
		t.Fatalf("after disk: %v", d)
	}
	full = true
	if d := disk(manageAsk(t, map[string]any{"what": "state"})); d == nil || d["full"] != true {
		t.Fatalf("switched on: %v", d)
	}
	// Not a Mac: nothing to say and nothing to ask for.
	accessOn = false
	if s := manageAsk(t, map[string]any{"what": "state"}); disk(s) != nil {
		t.Fatalf("state elsewhere: %v", s)
	}
	if s := manageAsk(t, map[string]any{"what": "disk"}); s["ok"] != false || s["error"] != "unsupported" {
		t.Fatalf("disk elsewhere: %v", s)
	}
}
