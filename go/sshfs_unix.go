//go:build linux || darwin || freebsd

package main

import (
	"path/filepath"
	"syscall"
)

const sshFSRoot = "/"

// A path as a client writes it is a path here.
func sshFSLocal(p string) string  { return filepath.FromSlash(p) }
func sshFSRemote(p string) string { return filepath.ToSlash(p) }

// Every full path is on this computer, a name is the only one its entry
// has, and where a link leads is said as it is written.
func sshFSRooted(string) bool      { return true }
func sshFSLong(p string) string    { return p }
func sshFSLinkOut(t string) string { return t }

// A name is removed as what it is asked to be removed as: a folder is not
// removed as a file, nor a file as a folder.
func sshRmdir(p string) error  { return syscall.Rmdir(p) }
func sshUnlink(p string) error { return syscall.Unlink(p) }
