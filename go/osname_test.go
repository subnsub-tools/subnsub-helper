package main

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

func TestShortVersion(t *testing.T) {
	for in, want := range map[string]string{
		"24.04":             "24.04",
		"24.04.3":           "24.04",
		"12":                "12",
		"15.8.4":            "15.8",
		"3.20.3":            "3.20",
		"2023":              "2023",
		"8.1.0":             "8.1",
		"14.1-RELEASE-p5":   "14.1",
		"14-RELEASE":        "14",
		"7.6":               "7.6",
		" 9.4 \n":           "9.4",
		"21.02-SNAPSHOT":    "21.02",
		"12.rc1":            "12",
		"12.12345":          "12",
		"":                  "",
		"SNAPSHOT":          "",
		"20241210":          "",
		"Baklava":           "",
		"12beta":            "",
		"v3.1":              "",
		"-1.2":              "",
		"6.8.0-1050-oracle": "6.8",
	} {
		if got := shortVersion(in); got != want {
			t.Errorf("shortVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOSFromRelease(t *testing.T) {
	ubuntu := `PRETTY_NAME="Ubuntu 24.04.3 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.3 LTS (Noble Numbat)"
VERSION_CODENAME=noble
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
`
	if got := *osFromRelease(ubuntu).tidy(); got != (OSInfo{ID: "ubuntu", Name: "Ubuntu", Version: "24.04"}) {
		t.Errorf("ubuntu: %+v", got)
	}
	debian := "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nID=debian\n"
	if got := *osFromRelease(debian).tidy(); got != (OSInfo{ID: "debian", Name: "Debian GNU/Linux", Version: "12"}) {
		t.Errorf("debian: %+v", got)
	}
	// A rolling release has no VERSION_ID; BUILD_ID is not a version.
	arch := "NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\n"
	if got := *osFromRelease(arch).tidy(); got != (OSInfo{ID: "arch", Name: "Arch Linux"}) {
		t.Errorf("arch: %+v", got)
	}
	alpine := "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.20.3\n"
	if got := *osFromRelease(alpine).tidy(); got != (OSInfo{ID: "alpine", Name: "Alpine Linux", Version: "3.20"}) {
		t.Errorf("alpine: %+v", got)
	}
	// A date for a version is a build, and is not sent.
	tw := "NAME=\"openSUSE Tumbleweed\"\nID=\"opensuse-tumbleweed\"\nVERSION_ID=\"20241210\"\n"
	if got := *osFromRelease(tw).tidy(); got != (OSInfo{ID: "opensuse-tumbleweed", Name: "openSUSE Tumbleweed"}) {
		t.Errorf("tumbleweed: %+v", got)
	}
	pop := "NAME=\"Pop!_OS\"\nID=pop\nVERSION_ID=\"22.04\"\n"
	if got := *osFromRelease(pop).tidy(); got != (OSInfo{ID: "pop", Name: "Pop!_OS", Version: "22.04"}) {
		t.Errorf("pop: %+v", got)
	}
	if got := osFromRelease("# nothing here\nFOO=bar\n").tidy(); got != nil {
		t.Errorf("an os-release that names nothing gave %+v", got)
	}
}

func TestOSTidy(t *testing.T) {
	// An identifier or a name that is not shaped like one is dropped on its
	// own; the rest stays.
	if got := (OSInfo{ID: "Ubuntu", Name: "Ubuntu", Version: "24.04"}).tidy(); got == nil || got.ID != "ubuntu" {
		t.Errorf("an upper-case identifier is lowered: %+v", got)
	}
	if got := (OSInfo{ID: "../etc", Name: "Ubuntu"}).tidy(); got == nil || got.ID != "" || got.Name != "Ubuntu" {
		t.Errorf("a bad identifier: %+v", got)
	}
	if got := (OSInfo{ID: "ubuntu", Name: "<b>build-07</b>"}).tidy(); got == nil || got.Name != "" || got.ID != "ubuntu" {
		t.Errorf("a bad name: %+v", got)
	}
	if got := (OSInfo{ID: "ubuntu", Name: "alice@build-07"}).tidy(); got == nil || got.Name != "" {
		t.Errorf("a name with an at sign: %+v", got)
	}
	if got := (OSInfo{ID: "x", Name: strings.Repeat("a", 80)}).tidy(); got == nil || len(got.Name) != osNameMax {
		t.Errorf("a long name is cut: %+v", got)
	}
	for _, v := range []string{"24.04.3", "6.8.0-1050-oracle", "26100", "26100.2314", "24H3", "rolling", "1.2.3"} {
		if got := (OSInfo{ID: "x", Version: v}).tidy(); got == nil || got.Version != "" {
			t.Errorf("version %q was kept: %+v", v, got)
		}
	}
	for _, v := range []string{"24.04", "12", "15.8", "2023", "24H2", "21H1"} {
		if got := (OSInfo{ID: "x", Version: v}).tidy(); got == nil || got.Version != v {
			t.Errorf("version %q was dropped: %+v", v, got)
		}
	}
	if got := (OSInfo{Version: "24.04"}).tidy(); got != nil {
		t.Errorf("a version with no system to belong to gave %+v", got)
	}
	if got := (OSInfo{}).tidy(); got != nil {
		t.Errorf("nothing gave %+v", got)
	}
}

func TestWindowsOS(t *testing.T) {
	for _, c := range []struct {
		major, minor, build uint32
		server              bool
		want                OSInfo
	}{
		{10, 0, 19045, false, OSInfo{ID: "windows", Name: "Windows 10", Version: "22H2"}},
		{10, 0, 22631, false, OSInfo{ID: "windows", Name: "Windows 11", Version: "23H2"}},
		{10, 0, 26100, false, OSInfo{ID: "windows", Name: "Windows 11", Version: "24H2"}},
		// A build the table does not know: which Windows, and no release.
		{10, 0, 27842, false, OSInfo{ID: "windows", Name: "Windows 11"}},
		{10, 0, 20348, true, OSInfo{ID: "windows", Name: "Windows Server 2022"}},
		{10, 0, 26100, true, OSInfo{ID: "windows", Name: "Windows Server 2025"}},
		{10, 0, 25398, true, OSInfo{ID: "windows", Name: "Windows Server"}},
		{6, 3, 9600, false, OSInfo{ID: "windows", Name: "Windows"}},
	} {
		got := windowsOS(c.major, c.minor, c.build, c.server)
		if got != c.want {
			t.Errorf("windowsOS(%d, %d, %d, %v) = %+v, want %+v", c.major, c.minor, c.build, c.server, got, c.want)
		}
		if tidy := got.tidy(); tidy == nil || *tidy != c.want {
			t.Errorf("windowsOS(%d, %d, %d, %v) does not pass tidy: %+v", c.major, c.minor, c.build, c.server, tidy)
		}
	}
}

// What is sent about the system is three short values and nothing else: no
// build, no patch level, no codename, no fourth key.
func TestOSCarriesNoBuild(t *testing.T) {
	o := machineOS()
	switch runtime.GOOS {
	case "darwin", "windows", "android", "freebsd":
		if o == nil || o.ID == "" || o.Name == "" {
			t.Fatalf("no system named on %s: %+v", runtime.GOOS, o)
		}
	}
	if o == nil {
		return
	}
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range topLevelKeys(string(b)) {
		if k != "id" && k != "name" && k != "version" {
			t.Errorf("unexpected key %q in the system: %s", k, b)
		}
	}
	if o.Version != "" && !osVersionRe.MatchString(o.Version) {
		t.Errorf("version %q is not cut", o.Version)
	}
	if o.ID != "" && !osIDRe.MatchString(o.ID) {
		t.Errorf("identifier %q", o.ID)
	}
	if o.Name != osText(o.Name) {
		t.Errorf("name %q is not clean", o.Name)
	}
	if got := collectSystem().OS; got == nil || *got != *o {
		t.Errorf("the snapshot carries %+v, want %+v", got, o)
	}
}
