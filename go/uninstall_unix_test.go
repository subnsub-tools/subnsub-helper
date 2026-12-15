//go:build unix

package main

import (
	"strings"
	"testing"
)

func TestMountinfoUnder(t *testing.T) {
	info := []byte(strings.Join([]string{
		"22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/root rw",
		`95 22 0:47 / /home/u/.config/subnsub-helperx rw - tmpfs tmpfs rw`,
		`96 22 0:48 / /data/adb/subnsub-monitor/.linux/root/sd\040card rw - fuse x rw`,
	}, "\n"))
	for _, tc := range []struct {
		dir  string
		want bool
	}{
		{"/home/u/.config/subnsub-helper", false},
		{"/home/u/.config/subnsub-helperx", true},
		{"/data/adb/subnsub-monitor", true},
		{"/data/adb/subnsub-monitor/.linux/root/sd card", true},
		{"/data/local/tmp/subnsub-monitor-home", false},
	} {
		if got := mountinfoUnder(info, tc.dir); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.dir, got, tc.want)
		}
	}
}
