//go:build !windows

package main

// installHostIdentity is the system's install id for an install command's
// mark (installUseMark): what hostid.go reads, "" where there is none.
func installHostIdentity() string { return hostIdentity() }
