//go:build !windows

package transport

import "os"

// permBits says a file's permission bits mean something here.
const permBits = true

// OwnerOnly reports whether the file or folder is its owner's alone: no
// permission bit set for the group or for others. The path is what Windows
// goes by (owner_windows.go).
func OwnerOnly(_ string, fi os.FileInfo) bool { return fi.Mode().Perm()&0o077 == 0 }
