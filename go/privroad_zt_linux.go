package main

import (
	"os"
	"strconv"
	"syscall"
)

// zerotierListenerOK: every socket on the API's port that 127.0.0.1 reaches
// belongs to root or to the user the service's folder belongs to (the service
// drops to its own user where it has one), and there is one.
var zerotierListenerOK = func(port int) bool {
	st, err := os.Stat(zerotierHome())
	if err != nil {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	tcp, _ := os.ReadFile("/proc/net/tcp")
	tcp6, _ := os.ReadFile("/proc/net/tcp6")
	owners := ztListeners(string(tcp), string(tcp6), port)
	if len(owners) == 0 {
		return false
	}
	svc := strconv.FormatUint(uint64(sys.Uid), 10)
	for _, u := range owners {
		if u != "0" && u != svc {
			return false
		}
	}
	return true
}
