//go:build freebsd

package main

// sshRenameNoReplace: FreeBSD has no rename that refuses a taken name in one
// step.
func sshRenameNoReplace(from, to string) error { return sshRenameCheck(from, to) }
