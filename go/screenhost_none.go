//go:build !(linux && !android) && !(windows && (amd64 || arm64))

package main

// Only Windows and Linux have the helper's own screen host
// (screenhost_session.go).
func runScreenHost([]string) int { return 2 }
