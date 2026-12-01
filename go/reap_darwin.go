//go:build darwin

package main

import "golang.org/x/sys/unix"

// childPIDs: the programs whose parent is ppid, every account's (the kernel's
// list of processes says each one's parent).
func childPIDs(ppid int) []int {
	kps, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil
	}
	var out []int
	for i := range kps {
		if int(kps[i].Eproc.Ppid) == ppid && kps[i].Proc.P_pid > 0 {
			out = append(out, int(kps[i].Proc.P_pid))
		}
	}
	return out
}
