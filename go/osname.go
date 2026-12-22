package main

// Which system a machine runs: "Ubuntu 24.04", "macOS 15.6", "Windows 11
// 24H2". Asked for by the operator on 2026-12-23: the platform and the kernel
// ("linux", "6.8") say what KIND of system it is and not which one, and a
// board of machines is read by the second.
//
// What is sent is the system's own name, an identifier for it and a version
// cut to at most two numbers, or to the release Windows names ("24H2"). The
// same bar as the kernel next to it: the patch level, the build and the
// vendor's suffix stay on the machine. "Ubuntu 24.04" is what the owner would
// call it; "24.04.3" or a build number also says how far behind its updates
// are to anyone who reads the relay.

import (
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
)

type OSInfo struct {
	// The system's identifier, lower case: os-release's ID on Linux
	// ("ubuntu", "debian", "alpine"), else "macos", "windows", "android",
	// "freebsd". The page picks its mark by this.
	ID string `json:"id,omitempty"`
	// What the system calls itself: os-release's NAME ("Ubuntu", "Debian
	// GNU/Linux"), "macOS", "Windows 11", "Windows Server 2022".
	Name string `json:"name,omitempty"`
	// "24.04", "12", "15.6", "24H2". Empty where the system has none (a
	// rolling release) or names it in a way that is not a version.
	Version string `json:"version,omitempty"`
}

// The answer is kept for an hour and not for the life of the process: a
// system upgraded under a running helper says so within the hour, and the
// phone's getprop, which is a process to start, is not started every push.
const osKeepFor = time.Hour

var osKept struct {
	sync.Mutex
	at   time.Time
	read bool
	o    *OSInfo
}

// machineOS is this machine's system, or nil when nothing about it could be
// read. A panic in a platform reader costs the field and nothing else.
func machineOS() *OSInfo {
	osKept.Lock()
	defer osKept.Unlock()
	if osKept.read && time.Since(osKept.at) < osKeepFor {
		return osKept.o
	}
	osKept.o = nil
	func() {
		defer func() { _ = recover() }()
		osKept.o = readOS().tidy()
	}()
	osKept.at, osKept.read = time.Now(), true
	return osKept.o
}

var (
	osIDRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	osVersionRe = regexp.MustCompile(`^(\d{1,4}(\.\d{1,4})?|\d{2}H[12])$`)
)

// tidy is the OSInfo as it is sent: an identifier that is not shaped like one
// dropped, the name cleaned, a version that is not one dropped, and nil when
// neither the identifier nor the name is left.
func (o OSInfo) tidy() *OSInfo {
	o.ID = strings.ToLower(strings.TrimSpace(o.ID))
	if !osIDRe.MatchString(o.ID) {
		o.ID = ""
	}
	o.Name = osText(o.Name)
	if !osVersionRe.MatchString(o.Version) {
		o.Version = ""
	}
	if o.ID == "" && o.Name == "" {
		return nil
	}
	return &o
}

const osNameMax = 48

// osText is a system's name fit to send: cleaned like a model name, 48
// characters at most, and "" when it holds anything but letters, digits,
// spaces and the punctuation such names use ("Debian GNU/Linux", "Pop!_OS").
// The relay holds it to the same shape (monitor-worker clean.js cleanOS).
func osText(s string) string {
	s = devText(s)
	if r := []rune(s); len(r) > osNameMax {
		s = strings.TrimSpace(string(r[:osNameMax]))
	}
	for i, c := range s {
		ok := unicode.IsLetter(c) || unicode.IsNumber(c)
		if !ok && i > 0 {
			ok = strings.ContainsRune(" .,+-_()/'&#!", c)
		}
		if !ok {
			return ""
		}
	}
	return s
}

// shortVersion is a version cut to its first two numbers, as they are
// written: "24.04.3" -> "24.04" (never "24.4"), "15.8.4" -> "15.8", "12" ->
// "12", "14.1-RELEASE-p5" -> "14.1". A first part that is not a number of at
// most four digits is no version at all ("SNAPSHOT", a build date) and gives
// "".
func shortVersion(s string) string {
	parts := strings.SplitN(strings.TrimSpace(s), ".", 3)
	major := leadingDigits(parts[0])
	if major == "" || len(major) > 4 {
		return ""
	}
	if rest := parts[0][len(major):]; rest != "" {
		// "14-RELEASE": the number before the dash, and nothing after it.
		if rest[0] == '-' {
			return major
		}
		return ""
	}
	if len(parts) == 1 {
		return major
	}
	minor := leadingDigits(parts[1])
	if minor == "" || len(minor) > 4 {
		return major
	}
	return major + "." + minor
}

func leadingDigits(s string) string {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	return s[:end]
}

// osFromRelease reads os-release (os-release(5)): the system's ID, its NAME
// and its VERSION_ID. Not PRETTY_NAME, VERSION, BUILD_ID or VARIANT, which
// carry the patch level, a build and sometimes an image's own name.
func osFromRelease(text string) OSInfo {
	return OSInfo{
		ID:      confValue(text, "ID"),
		Name:    confValue(text, "NAME"),
		Version: shortVersion(confValue(text, "VERSION_ID")),
	}
}

// The release a Windows build number is. A build that is not here (an
// Insider build, a release newer than this table) is sent without one.
var winReleases = map[uint32]string{
	10240: "1507", 10586: "1511", 14393: "1607", 15063: "1703", 16299: "1709",
	17134: "1803", 17763: "1809", 18362: "1903", 18363: "1909", 19041: "2004",
	19042: "20H2", 19043: "21H1", 19044: "21H2", 19045: "22H2",
	22000: "21H2", 22621: "22H2", 22631: "23H2", 26100: "24H2", 26200: "25H2",
}

// The long-term releases of Windows Server, by build.
var winServers = map[uint32]string{
	14393: "Windows Server 2016", 17763: "Windows Server 2019",
	20348: "Windows Server 2022", 26100: "Windows Server 2025",
}

// windowsOS names a Windows from what RtlGetVersion says. Windows 10 and 11
// are both 10.0 to the kernel; the build tells them apart (11 starts at
// 22000), and the build is used here for that and for the release name only:
// it is not sent.
func windowsOS(major, minor, build uint32, server bool) OSInfo {
	o := OSInfo{ID: "windows", Name: "Windows"}
	if major != 10 || minor != 0 {
		return o
	}
	if server {
		o.Name = "Windows Server"
		if n := winServers[build]; n != "" {
			o.Name = n
		}
		return o
	}
	o.Name = "Windows 10"
	if build >= 22000 {
		o.Name = "Windows 11"
	}
	o.Version = winReleases[build]
	return o
}
