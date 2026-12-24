package main

import (
	"net/http"

	"subnsubmonitor/transport"
)

// permsView answers GET /v1/perms: what the system lets this helper do, to
// a browser on the allowlist.
func (h *directHandler) permsView(w http.ResponseWriter, r *http.Request) {
	if !peerListed(r) || !permsSupported() {
		h.refuse(w, http.StatusForbidden, "not-allowed")
		return
	}
	f, err := transport.New(transport.TypePerms, agentID(), r.Header.Get("X-Request-Id"), permsNow())
	var b []byte
	if err == nil {
		b, err = transport.Encode(f)
	}
	if err != nil {
		h.refuse(w, http.StatusInternalServerError, "unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}
