package main

// The system tools the macOS process and port readers run (ports_darwin.go,
// procs_darwin.go), each resolved from a fixed list of absolute paths and
// refused if anyone but the owner can write it (usableBinary). They began as
// the Antigravity language-server probe's, hence the names; that probe is
// gone (antigravity.go), these stayed with their other callers.

var agPsPaths = []string{"/bin/ps", "/usr/bin/ps"}
var agLsofPaths = []string{"/usr/sbin/lsof", "/usr/bin/lsof", "/bin/lsof"}

func agTool(paths []string) string {
	for _, p := range paths {
		if usableBinary(p) {
			return p
		}
	}
	return ""
}

// Output cut at its cap is refused, not parsed: a half-line at the cut can
// read as a complete one.
var errAgTruncated = &agErr{"output was truncated"}

type agErr struct{ s string }

func (e *agErr) Error() string { return e.s }
