//go:build windows

package main

import (
	"golang.org/x/sys/windows/registry"
)

// installHostIdentity is the system's install id for an install command's
// mark (installUseMark): MachineGuid, which Windows writes once when it is
// installed. Read for the mark alone and hashed with the command's name
// there; hostid.go, which this is not part of, keeps no id on Windows.
func installHostIdentity() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue("MachineGuid")
	if err != nil {
		return ""
	}
	return hostIDClean(v)
}
