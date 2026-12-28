package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// The program's own name, on a Mac installed before it was subnsub.
//
// System Settings lists a program that answers for itself by its file's name,
// so such a Mac says subnsub-helper or subnsub-monitor there however the
// program calls itself. Its file is given the present name here, with the
// older ones left as links to it. The directory, the service and the app keep
// theirs: nobody is shown those.
//
// Not at every update: what the person allowed file by file (folders, Full
// Disk Access) is kept by macOS against the file's path, and would be gone
// without a word. So the name is taken
//   - on a new install, before the service is first started (runAppIcon);
//   - where the app answers for the folders, and nothing hangs on the path
//     (startAppIcon);
//   - when the person is about to be shown the Full Disk Access list without
//     being on in it (access.go): that one switch covers whatever was allowed
//     under the old name;
//   - by `subnsub take-name`, typed by an owner who wants it now.
//
// The service is not stopped. macOS knows a running program by its file, and
// follows the file to its new name at once (measured on 27.3.1, 2026-12-28);
// one started through an older name's link is known by the present name too.
// So the job launchd holds in memory, with the old path in it, stays good.

// macNameFile, in the config directory: this Mac's program has taken the
// name. An install.sh run later puts a newer one under the name it knows, and
// that one takes the name again (runAppIcon).
const macNameFile = "mac-name"

func macNameTaken() bool {
	dir := configDir()
	if dir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, macNameFile))
	return err == nil
}

// macSigned: the file is a release of this program. Replaced in tests.
var macSigned = func(path string) bool {
	app, err := macAppPath()
	if err != nil {
		return false
	}
	_, err = macTool(filepath.Join(app, macAppProgram), "-check", path)
	return err == nil
}

// macTakeName gives the program at self, which the job in plist starts, the
// present name, and says whether it had another. At every moment both the
// plist and the job in memory name a file that is there, but for the instant
// between two renames, which launchd's next try gets over.
func macTakeName(plist, self string) (bool, error) {
	self, err := filepath.EvalSymlinks(self)
	if err != nil {
		return false, err
	}
	dir, base := filepath.Dir(self), filepath.Base(self)
	if base == helperName {
		return false, nil
	}
	if !oldInstallName(base) {
		return false, errors.New("the program goes by a name of its own")
	}
	name := filepath.Join(dir, helperName)
	switch fi, err := os.Lstat(name); {
	case os.IsNotExist(err):
		if err := os.Symlink(base, name); err != nil {
			return false, err
		}
	case err != nil:
		return false, err
	case ownLink(name):
	case !fi.Mode().IsRegular() || !macNameTaken() || !macSigned(name):
		return false, fmt.Errorf("%s is somebody's own", name)
	}

	app, err := macAppPath()
	if err != nil {
		return false, err
	}
	job, err := macJob(plist)
	if err != nil {
		return false, err
	}
	was := macJobArgs(job)
	rest, _, ok := macHelperArgs(was, filepath.Join(app, macAppProgram), self, macSameFile)
	if !ok {
		return false, errors.New("the service is not the one install.sh writes; left as it is")
	}
	owner := ""
	if job["AssociatedBundleIdentifiers"] != nil {
		owner = macAppID
	}
	// The plist first: the present name leads to the program already.
	args := slices.Clone(was)
	args[len(was)-len(rest)] = name
	if err := macJobWrite(plist, job, args, owner); err != nil {
		return false, err
	}
	if err := os.Rename(self, name); err != nil {
		if now, jerr := macJob(plist); jerr == nil {
			macJobWrite(plist, now, was, owner)
		}
		return false, err
	}
	for _, n := range installNames {
		l := filepath.Join(dir, n)
		if n == helperName || n != base && !ownLink(l) {
			continue
		}
		if err := macNameLink(l); err != nil {
			warnf("take-name: %s: %v", l, err)
		}
	}
	syncDir(dir)
	// The version before this one goes along, for whoever puts it back.
	os.Rename(self+".prev", name+".prev")
	noteInstalledAt(name)

	conf := configDir()
	if err := macNameManifest(filepath.Join(conf, "manifest"), name); err != nil {
		warnf("take-name: the manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(conf, macNameFile), []byte(helperName+"\n"), 0o600); err != nil {
		warnf("take-name: %v", err)
	}
	return true, nil
}

// macNameLink has l lead to the present name, in place of whatever is there.
func macNameLink(l string) error {
	tmp := filepath.Join(filepath.Dir(l), fmt.Sprintf("%s%d", updateTmpPrefix, os.Getpid()))
	os.Remove(tmp)
	if err := os.Symlink(helperName, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, l); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// macNameManifest has install.sh's record name the program as it is now: its
// --uninstall removes the file named there. Without a record there is nothing
// to say.
func macNameManifest(path, name string) error {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "INSTALLED_BIN=") {
			lines[i] = "INSTALLED_BIN=" + name
		}
	}
	if err := writeFileAtomic(path, []byte(strings.Join(lines, "\n"))); err != nil {
		return err
	}
	return os.Chmod(path, 0o644)
}

// macTakeNameHere is the same for the service on this Mac, whoever asks: the
// service itself, or a command typed beside it. Never while an update is
// being put in place.
func macTakeNameHere() (bool, error) {
	label := os.Getenv("XPC_SERVICE_NAME")
	plist := launchPlist(label)
	if plist == "" {
		plist = launchPlist(readManifest(filepath.Join(configDir(), "manifest"))["INSTALLED_LABEL"])
	}
	if plist == "" {
		return false, errors.New("no service of this program's on this Mac")
	}
	self, err := os.Executable()
	if err != nil {
		return false, err
	}
	if !manageGate() {
		return false, errors.New("busy")
	}
	defer releaseCmd()
	return macTakeName(plist, self)
}

// accessNameSys is for the moment before the person is shown the Full Disk
// Access list (access.go). Where the app answers, the list has the app's name.
func accessNameSys() {
	if macAnswers() == "app" {
		return
	}
	if _, err := macTakeNameHere(); err != nil {
		warnf("take-name: %v", err)
	}
}

// runTakeName is `subnsub take-name`.
func runTakeName() int {
	changed, err := macTakeNameHere()
	switch {
	case err != nil:
		warnf("take-name: %v", err)
		return 1
	case changed:
		fmt.Println("this Mac's program is subnsub now; the older names lead to it")
		fmt.Println("folders and Full Disk Access allowed under the older name are to be allowed again")
	default:
		fmt.Println("this Mac's program is subnsub already")
	}
	return 0
}
