//go:build linux

package main

// readOS on Linux: a phone's Android release from its system properties, else
// os-release, where every distribution since systemd names itself. A system
// with no such file (a bare initramfs, an old embedded image) says nothing,
// and the page falls back to "Linux".
func readOS() OSInfo {
	if onAndroid() {
		return OSInfo{ID: "android", Name: "Android", Version: shortVersion(getprop("ro.build.version.release"))}
	}
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if v, ok := readSmall(p); ok {
			// Judged as it would be sent: a file whose values do not pass
			// (tidy) is no answer, and the next one is asked.
			if o := osFromRelease(v).tidy(); o != nil {
				return *o
			}
		}
	}
	return OSInfo{}
}
