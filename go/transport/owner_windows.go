//go:build windows

package transport

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// permBits is false on Windows: the bits Go reports are made up from the
// read-only flag (0666 or 0444, 0777 for a folder), and chmod changes that
// flag alone.
const permBits = false

// OwnerOnly reports whether the file or folder at path is its owner's alone,
// read from where Windows keeps that: its owner and its access list. Asked
// the Unix way, "no bit for the group or for others", every file here would
// be refused, and the tunnel could never keep a key.
//
// It is the owner's alone when it belongs to this user, to SYSTEM or to the
// administrators, and every entry that lets somebody in names one of those
// three (or the owner as such). That is what a file made under the user's
// own profile has. An entry for anybody else, however little it allows, an
// entry of a kind not known here, no list at all (which is everybody), or a
// list that cannot be read: not the owner's alone. Entries that refuse
// access take nothing away from that, and entries that only say what new
// files inside will inherit are not about this one.
//
// Nothing here can make a folder the owner's alone as chmod does on Unix:
// one that is not is refused, and "icacls <path> /inheritance:r /grant:r
// %USERNAME%:F" is what puts it right.
func OwnerOnly(path string, _ os.FileInfo) bool {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return false
	}
	return ownerOnly(sd)
}

// OwnerOnlyEntry is OwnerOnly for an entry that is opened as what it is and
// not as what it stands for: a Unix socket's name, which Windows keeps as a
// reparse point and will not open any other way.
func OwnerOnlyEntry(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return false
	}
	return ownerOnly(sd)
}

func ownerOnly(sd *windows.SECURITY_DESCRIPTOR) bool {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil {
		return false
	}
	me := user.User.Sid
	ours := func(sid *windows.SID) bool {
		return sid != nil && (sid.Equals(me) ||
			sid.IsWellKnown(windows.WinLocalSystemSid) ||
			sid.IsWellKnown(windows.WinBuiltinAdministratorsSid))
	}
	owner, _, err := sd.Owner()
	if err != nil || !ours(owner) {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return false
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			return false
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return false
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !ours(sid) && !sid.IsWellKnown(windows.WinCreatorOwnerRightsSid) {
			return false
		}
	}
	return true
}
