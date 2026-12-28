package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

// The helper's name and icon in System Settings, on a Mac.
//
// Login Items lists every program that runs in the background, and shows one
// that belongs to no app with a blank icon, under the name in its signing
// certificate. macOS takes a program for an app's where launchd's plist names
// the app and both are signed by one team, which the helper's certificate
// (sign-darwin.sh) is not from and must not change to: the folders and the
// local network a Mac allowed it are kept against that certificate.
//
// So the helper brings a small app along, subnsub (macapp/; SUB&SUB Helper
// until 2026-12-28, its files still under that name), signed
// with SUB&SUB LLC's Developer ID: launchd starts the program in it, and that
// becomes the helper. This file puts the app into the account's Application
// Support and has the plist install.sh wrote name it. macOS reads the plist
// again by itself within seconds, so the icon is there without the service
// stopping; the service goes through the app from its next start.
//
// Who answers for the folders (answers): a Mac that had the helper before goes
// on as it was, the helper answering for itself, and is asked nothing again; on
// a new one the app does, and those lists in Privacy & Security show its name
// and icon as well. The local network is the running program's own either way:
// macOS goes by its pid, and lists it by its file's name (macOS 26.6,
// 2026-12-14; name_darwin.go).
//
// Where any of this does not hold — another certificate (a build of one's
// own), an app that cannot be written, a plist that is not install.sh's — the
// plist starts the helper itself, as it always did.

// macapp.sh made it; launcher.c is its program.
//
//go:embed macapp/subnsub-helper.app.tgz
var macAppTgz []byte

const (
	macAppID      = "com.subnsub.helper-app"
	macAppName    = "subnsub"
	macAppFile    = "subnsub-helper.app"
	macAppProgram = "Contents/MacOS/subnsub-helper-app"

	// In the config directory: which of the two answers, "app" or "helper".
	macAnswersFile = "app-answers"

	// The version before this one watches over an update's handover for a
	// minute (update_watch_darwin.go), and may load the plist again.
	macAppWait = 90 * time.Second
)

func macAppPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "Application Support", macAppFolder, macAppFile), nil
}

// macAnswers is what was settled on this Mac, "" before anything was.
func macAnswers() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	b, _ := os.ReadFile(filepath.Join(dir, macAnswersFile))
	switch s := strings.TrimSpace(string(b)); s {
	case "app", "helper":
		return s
	}
	return ""
}

// appIconName is the name System Settings lists the helper under where that
// is not the program's own.
func appIconName() string {
	if macAnswers() == "app" {
		return macAppName
	}
	return ""
}

// macAppFiles is the app as it is packed: folders with no bytes, in order.
type macAppEntry struct {
	name string
	dir  bool
	mode os.FileMode
	data []byte
}

func macAppFiles(tgz []byte) ([]macAppEntry, error) {
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, err
	}
	var out []macAppEntry
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		name := strings.TrimSuffix(h.Name, "/")
		if !filepath.IsLocal(name) || (name != macAppFile && !strings.HasPrefix(name, macAppFile+"/")) {
			return nil, fmt.Errorf("the packed app holds %q", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			out = append(out, macAppEntry{name: name, dir: true, mode: 0o755})
		case tar.TypeReg:
			b, err := io.ReadAll(io.LimitReader(tr, 16<<20))
			if err != nil {
				return nil, err
			}
			out = append(out, macAppEntry{name: name, mode: 0o644 | os.FileMode(h.Mode)&0o111, data: b})
		default:
			return nil, fmt.Errorf("the packed app holds %q, which is neither a file nor a folder", h.Name)
		}
	}
}

// macAppPut has the app at app as it is packed, and leaves one that is.
func macAppPut(app string) error {
	files, err := macAppFiles(macAppTgz)
	if err != nil {
		return err
	}
	parent := filepath.Dir(app)
	same := true
	for _, f := range files {
		if f.dir {
			continue
		}
		have, err := os.ReadFile(filepath.Join(parent, f.name))
		if err != nil || !bytes.Equal(have, f.data) {
			same = false
			break
		}
	}
	if same {
		return nil
	}
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".new-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, f := range files {
		p := filepath.Join(tmp, f.name)
		if f.dir {
			if err := os.Mkdir(p, f.mode); err != nil {
				return err
			}
		} else if err := os.WriteFile(p, f.data, f.mode); err != nil {
			return err
		}
		// install.sh's umask is its own (077); the system reads the icon too.
		if err := os.Chmod(p, f.mode); err != nil {
			return err
		}
	}
	// What was there goes aside first: a folder is not renamed over another.
	if _, err := os.Lstat(app); err == nil {
		if err := os.Rename(app, filepath.Join(tmp, "old")); err != nil {
			return err
		}
	}
	return os.Rename(filepath.Join(tmp, macAppFile), app)
}

func macTool(bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if s := strings.TrimSpace(stderr.String()); s != "" {
			return nil, errors.New(s)
		}
		return nil, fmt.Errorf("%s: %w", filepath.Base(bin), err)
	}
	return stdout.Bytes(), nil
}

// macJob is a launchd plist, whole: the token is in it, so it is never
// printed, and what is written back is compared with what was read.
func macJob(plist string) (map[string]any, error) {
	b, err := macTool("/usr/bin/plutil", "-convert", "json", "-o", "-", "--", plist)
	if err != nil {
		return nil, err
	}
	var job map[string]any
	if json.Unmarshal(b, &job) != nil || job == nil {
		return nil, errors.New("the plist is not a dictionary")
	}
	return job, nil
}

func macJobArgs(job map[string]any) []string {
	list, _ := job["ProgramArguments"].([]any)
	var out []string
	for _, v := range list {
		s, ok := v.(string)
		if !ok {
			return nil
		}
		out = append(out, s)
	}
	return out
}

// macHelperArgs is the part of a job's arguments that is the helper's, and
// whether the app starts it. ok: the job is the one install.sh writes, for
// the program at self.
func macHelperArgs(args []string, program, self string, same func(a, b string) bool) (rest []string, via, ok bool) {
	rest = args
	if len(rest) > 0 && rest[0] == program {
		via, rest = true, rest[1:]
		if len(rest) > 0 && rest[0] == "-own" {
			rest = rest[1:]
		}
	}
	if len(rest) < 2 || !filepath.IsAbs(rest[0]) || rest[1] != "connect" || !same(rest[0], self) {
		return nil, via, false
	}
	return rest, via, true
}

func macSameFile(a, b string) bool {
	sa, ea := os.Stat(a)
	sb, eb := os.Stat(b)
	return ea == nil && eb == nil && os.SameFile(sa, sb)
}

// macJobWrite gives the job these arguments and this app ("" for none), and
// changes nothing else in it.
func macJobWrite(plist string, job map[string]any, args []string, app string) error {
	dir := configDir()
	if dir == "" {
		return errors.New("no config directory")
	}
	// Worked on in the config directory, which nobody else may enter: plutil
	// writes a file of its own, with a mode of its own, and the token is in it.
	work, err := os.MkdirTemp(dir, ".plist-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	src, err := os.ReadFile(plist)
	if err != nil {
		return err
	}
	tmp := filepath.Join(work, "job")
	if err := os.WriteFile(tmp, src, 0o600); err != nil {
		return err
	}
	list, err := json.Marshal(args)
	if err != nil {
		return err
	}
	if _, err := macTool("/usr/bin/plutil", "-replace", "ProgramArguments", "-json", string(list), "--", tmp); err != nil {
		return err
	}
	want := map[string]any{}
	for k, v := range job {
		want[k] = v
	}
	delete(want, "AssociatedBundleIdentifiers")
	want["ProgramArguments"] = make([]any, len(args))
	for i, a := range args {
		want["ProgramArguments"].([]any)[i] = a
	}
	if app != "" {
		want["AssociatedBundleIdentifiers"] = []any{app}
		list, _ := json.Marshal([]string{app})
		_, err = macTool("/usr/bin/plutil", "-replace", "AssociatedBundleIdentifiers", "-json", string(list), "--", tmp)
	} else if job["AssociatedBundleIdentifiers"] != nil {
		_, err = macTool("/usr/bin/plutil", "-remove", "AssociatedBundleIdentifiers", "--", tmp)
	}
	if err != nil {
		return err
	}
	got, err := macJob(tmp)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(got, want) {
		return errors.New("the plist did not come out as it should")
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, plist)
}

// macAppEnsure has the job in plist, which starts the program at self, belong
// to the app. fresh: the helper was never on this Mac before. It says whether
// the plist was changed.
func macAppEnsure(plist, self string, fresh bool) (bool, error) {
	app, err := macAppPath()
	if err != nil {
		return false, err
	}
	job, err := macJob(plist)
	if err != nil {
		return false, err
	}
	program := filepath.Join(app, macAppProgram)
	rest, via, ok := macHelperArgs(macJobArgs(job), program, self, macSameFile)
	if !ok {
		return false, errors.New("the service is not the one install.sh writes; left as it is")
	}
	ready := func() error {
		if err := macAppPut(app); err != nil {
			return err
		}
		// The app starts the helper SUB&SUB signed and nothing else.
		if _, err := macTool(program, "-check", rest[0]); err != nil {
			return err
		}
		_, err := macTool(program, "-register")
		return err
	}
	if err := ready(); err != nil {
		if via {
			// The next start would go through it, and fail.
			if werr := macJobWrite(plist, job, rest, ""); werr != nil {
				return false, errors.Join(err, werr)
			}
			return true, err
		}
		return false, err
	}

	answers := macAnswers()
	if answers == "" {
		if answers = "helper"; fresh {
			answers = "app"
		}
		p := filepath.Join(configDir(), macAnswersFile)
		if err := os.WriteFile(p, []byte(answers+"\n"), 0o600); err != nil {
			return false, err
		}
	}
	args := []string{program}
	if answers == "helper" {
		args = append(args, "-own")
	}
	args = append(args, rest...)
	if reflect.DeepEqual(macJobArgs(job), args) && reflect.DeepEqual(job["AssociatedBundleIdentifiers"], []any{macAppID}) {
		return false, nil
	}
	if err := macJobWrite(plist, job, args, macAppID); err != nil {
		return false, err
	}
	return true, nil
}

// startAppIcon is the daemon's call: a Mac that had the helper before is
// given the app by its update, some time after the start.
func startAppIcon() {
	plist := launchPlist(os.Getenv("XPC_SERVICE_NAME"))
	if plist == "" {
		return
	}
	time.AfterFunc(macAppWait, func() {
		self, err := os.Executable()
		if err != nil {
			return
		}
		changed, err := macAppEnsure(plist, self, false)
		switch {
		case err != nil:
			warnf("app-icon: %v", err)
		case changed:
			warnf("app-icon: System Settings lists subnsub as %s from now on", macAppName)
		}
		if err == nil && macAnswers() == "app" {
			if _, err := macTakeNameHere(); err != nil {
				warnf("take-name: %v", err)
			}
		}
	})
}

// runAppIcon is `app-icon -plist FILE [-new]`, which install.sh runs between
// writing the plist and loading it.
func runAppIcon(args []string) int {
	fs := flag.NewFlagSet("app-icon", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	plist := fs.String("plist", "", "")
	fresh := fs.Bool("new", false, "")
	if fs.Parse(args) != nil || !filepath.IsAbs(*plist) {
		return 2
	}
	self, err := os.Executable()
	if err == nil {
		_, err = macAppEnsure(*plist, self, *fresh)
	}
	// Before the service is started: nothing hangs on the path of a new one,
	// and one that had the name keeps it.
	if err == nil && (*fresh || macNameTaken()) {
		_, err = macTakeName(*plist, self)
	}
	if err != nil {
		warnf("app-icon: %v", err)
		return 1
	}
	return 0
}
