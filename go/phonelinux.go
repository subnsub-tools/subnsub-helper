//go:build linux

package main

// A Linux for the Terminal of an Android phone (`subnsub-helper linux`).
//
// WHY. What a phone gives a terminal is toybox: no bash, no git, no curl, no
// Node, and none of the agents' own installers runs there, because their
// programs are built for a Linux with a libc in /lib. So this puts one beside
// the helper: Alpine's own root file system, Alpine's own packages, the
// agents from npm. It is the same kernel and the same user, in another
// directory tree. No image, no virtual machine, nothing that runs by itself.
//
// TWO ROADS IN. With root it is a chroot in a mount namespace of its own: the
// binds exist for the processes in it and for nobody else, and go with them.
// Without root there is neither, and proot stands in (Alpine's static build):
// it follows the programs' system calls and puts the other tree's paths in
// them. Android's policy has refused that user link(2) since 6; what that
// breaks, and the few kilobytes that mend it, are in linkshim/.
//
// WHAT IS ASKED OF THE NETWORK, all over TLS. The root file system: one named
// release, held to the checksum written below. proot: whatever Alpine's
// release branch holds today, since the branch keeps no older build, held to
// Alpine's signature (apkVerify) with the keys that came in the root file
// system. Packages: apk, which checks the same signatures itself. The agents:
// npm, which checks the registry's integrity.
//
// WHERE. ~/.linux beside the helper's own files, so an uninstall takes it
// too. ~ is the same directory in both shells: what an agent signs in with and
// writes there is where this helper's collectors look, and `linux remove`
// leaves it alone. The phone's own tree is there under its own names
// (/system, /data, /sdcard), and `android` is its shell.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	plAlpine  = "3.25"
	plMirror  = "https://dl-cdn.alpinelinux.org/alpine/v" + plAlpine + "/"
	plRootfs  = plMirror + "releases/aarch64/alpine-minirootfs-3.25.0-aarch64.tar.gz"
	plRootSum = "d5b86450b26f7c28fd3a9384615e5b7054d1fb16addcabd8444478598dfb7672"
	plRepo    = plMirror + "community/aarch64/"
	// What an install needs free: what it takes, and as much again as npm
	// holds while it unpacks.
	plNeed = 1500 << 20
	// The largest answer read into memory: the root file system is 4 MB, the
	// index 3, proot a tenth of one.
	plFetchMax = 64 << 20
	// Set inside, so a command typed there knows where it is.
	plInside = "SUBNSUB_LINUX"
)

var plPackages = []string{"bash", "ca-certificates", "curl", "git", "less", "nodejs", "npm", "openssh-client-default", "ripgrep", "tzdata"}

// The agents, by the command each installs. Both ship a musl build, which
// their npm packages choose by themselves.
var plAgents = []struct{ name, cmd, npm string }{
	{"Claude Code", "claude", "@anthropic-ai/claude-code"},
	{"Codex", "codex", "@openai/codex"},
}

// The phone's directories that are there under their own names. /data first:
// this Linux is somewhere in it, and what is bound before it would be seen
// there a second time.
var plPhoneDirs = []string{"/data", "/system", "/system_ext", "/product", "/vendor", "/odm", "/apex", "/linkerconfig", "/storage", "/mnt", "/dev", "/proc", "/sys"}

type phoneLinux struct {
	home string   // the helper's home, /root inside
	base string   // ~/.linux
	root bool     // chroot rather than proot
	hold *os.File // the lock of an install under way, which its steps share
}

// phoneLinuxHere is this phone's, or nil where there is none to have.
func phoneLinuxHere() *phoneLinux {
	if runtime.GOARCH != "arm64" || !onAndroid() || androidPrefix() != "" {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) || home == "/" {
		return nil
	}
	return &phoneLinux{home: home, base: filepath.Join(home, ".linux"), root: os.Geteuid() == 0}
}

func (p *phoneLinux) at(names ...string) string {
	return filepath.Join(append([]string{p.base}, names...)...)
}
func (p *phoneLinux) tree(names ...string) string {
	return p.at(append([]string{"root"}, names...)...)
}

// ready: an install went through to its end.
func (p *phoneLinux) ready() bool {
	fi, err := os.Stat(p.at("ready"))
	return err == nil && fi.Mode().IsRegular()
}

// phoneLinuxState is what this machine's readings say: "" where there is no
// such thing, "none", "installing", or "ready".
func phoneLinuxState() string {
	p := phoneLinuxHere()
	if p == nil {
		return ""
	}
	if p.ready() {
		return "ready"
	}
	if f, err := p.lock(syscall.LOCK_SH|syscall.LOCK_NB, false); err == nil {
		f.Close()
	} else if errors.Is(err, syscall.EWOULDBLOCK) {
		return "installing"
	}
	return "none"
}

// lock: an install and a removal have it to themselves; every shell shares it
// for as long as anything started in it runs, since each inherits the
// descriptor.
func (p *phoneLinux) lock(how int, create bool) (*os.File, error) {
	flags := os.O_RDWR
	if create {
		flags |= os.O_CREATE
	}
	f, err := os.OpenFile(p.at("lock"), flags, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

/* ── the command ─────────────────────────────────────────────────────── */

const plUsage = `subnsub linux install    put Linux, Claude Code and Codex on this phone
subnsub linux shell      open a shell in it (new Terminal shells open there by themselves)
subnsub linux remove     take it off again; the files in ~ stay`

func runPhoneLinux(args []string) int {
	p := phoneLinuxHere()
	if p == nil {
		fmt.Fprintln(os.Stderr, "This is for a 64-bit Android phone with subnsub installed over USB.")
		return 2
	}
	if os.Getenv(plInside) != "" {
		fmt.Fprintln(os.Stderr, "This shell is already in Linux. Type android for the phone's own shell.")
		return 2
	}
	verb := ""
	if len(args) == 1 {
		verb = args[0]
	}
	var err error
	switch verb {
	case "install":
		if err = p.install(); err == nil {
			err = p.enter()
		}
	case "shell":
		if !p.ready() {
			err = errors.New("Linux is not installed on this phone. Run: subnsub linux install")
			break
		}
		err = p.enter()
	case "remove":
		err = p.remove()
	default:
		fmt.Println(plUsage)
		fmt.Println("\nOn this phone:", phoneLinuxState())
		if verb != "" || len(args) > 1 {
			return 2
		}
		return 0
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "\n"+err.Error())
		return 1
	}
	return 0
}

/* ── putting it there ────────────────────────────────────────────────── */

func (p *phoneLinux) install() error {
	if err := os.MkdirAll(p.base, 0o700); err != nil {
		return err
	}
	// A reading holds it for an instant to see whether an install is on.
	lock, err := p.lock(syscall.LOCK_EX|syscall.LOCK_NB, true)
	for try := 0; errors.Is(err, syscall.EWOULDBLOCK) && try < 10; try++ {
		time.Sleep(50 * time.Millisecond)
		lock, err = p.lock(syscall.LOCK_EX|syscall.LOCK_NB, true)
	}
	if errors.Is(err, syscall.EWOULDBLOCK) {
		if p.ready() {
			return nil
		}
		return errors.New("Linux is being installed in another shell of this phone.")
	}
	if err != nil {
		return err
	}
	// Released before the shell opens (enter takes its share).
	defer lock.Close()
	p.hold = lock
	if p.ready() {
		return nil
	}
	if free, ok := freeBytes(p.base); ok && free < plNeed && !p.treeThere() {
		return fmt.Errorf("This needs about %.1f GB free, and the phone has %.1f GB.", gb(plNeed), gb(free))
	}
	fmt.Println("Installing Linux, Node, git, Claude Code and Codex on this phone.")
	fmt.Println("It downloads about 300 MB. You can close the Dashboard meanwhile, and the install goes on.")

	step := func(n int, what string) { fmt.Printf("\n[%d/%d] %s\n", n, 2+len(plAgents), what) }
	step(1, "Alpine Linux "+plAlpine)
	if err := p.placeTree(); err != nil {
		return err
	}
	step(2, "Packages")
	if err := p.run("apk", append([]string{"add", "--no-cache"}, plPackages...)...); err != nil {
		return plAgain("The packages could not be installed", err)
	}
	for i, a := range plAgents {
		step(3+i, a.name)
		// npm leaves the command in place only once the package is whole.
		if p.run("sh", "-c", "command -v "+a.cmd+" >/dev/null && "+a.cmd+" --version 2>/dev/null") == nil {
			continue
		}
		if err := p.run("npm", "install", "--global", "--no-fund", "--no-audit", a.npm); err != nil {
			return plAgain(a.name+" could not be installed", err)
		}
		if !p.root {
			oneCopy(p.tree("usr", "local", "lib", "node_modules", filepath.FromSlash(a.npm)))
		}
		if err := p.run(a.cmd, "--version"); err != nil {
			return plAgain(a.name+" does not start on this phone", err)
		}
	}
	os.RemoveAll(p.tree(plNpmCache))
	if err := os.WriteFile(p.at("ready"), []byte(plAlpine+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Println("\nReady. Type claude or codex to start. New shells on this phone open here; type android for the phone's own.")
	return nil
}

// oneCopy leaves one of each large file a package holds twice, the one nearer
// its top, and a link to it for the other. Claude Code's install script links
// its program, 300 MB, to where the command is, and where links are refused
// that is a second copy.
func oneCopy(dir string) {
	type file struct {
		name string
		size int64
	}
	var big []file
	filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		if fi, err := d.Info(); err == nil && fi.Size() > 10<<20 {
			big = append(big, file{name, fi.Size()})
		}
		return nil
	})
	depth := func(f file) int { return strings.Count(f.name, "/") }
	sort.SliceStable(big, func(i, j int) bool { return depth(big[i]) < depth(big[j]) })
	for i, keep := range big {
		for j := i + 1; j < len(big); j++ {
			f := big[j]
			if f.size != keep.size || f.name == "" || keep.name == "" || !sameBytes(keep.name, f.name) {
				continue
			}
			to, err := filepath.Rel(filepath.Dir(f.name), keep.name)
			if err != nil || os.Symlink(to, f.name+".new") != nil {
				continue
			}
			if os.Rename(f.name+".new", f.name) == nil {
				big[j].name = ""
			}
		}
	}
}

func sameBytes(a, b string) bool {
	sum := func(name string) (s [sha256.Size]byte, ok bool) {
		f, err := os.Open(name)
		if err != nil {
			return s, false
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return s, false
		}
		copy(s[:], h.Sum(nil))
		return s, true
	}
	x, ok := sum(a)
	y, ok2 := sum(b)
	return ok && ok2 && x == y
}

// plSelf is how this program is run again on the phone: where it is.
func plSelf() string {
	if exe, err := os.Executable(); err == nil && exe != "" {
		return exe
	}
	return helperName
}

func plAgain(what string, err error) error {
	return fmt.Errorf("%s: %v.\nRun it again to go on from here: %s linux install", what, err, plSelf())
}

func gb(n uint64) float64 { return float64(n) / 1e9 }

func freeBytes(dir string) (uint64, bool) {
	var s syscall.Statfs_t
	if syscall.Statfs(dir, &s) != nil {
		return 0, false
	}
	return s.Bavail * uint64(s.Bsize), true
}

func (p *phoneLinux) treeThere() bool {
	_, err := os.Lstat(p.tree("etc", "alpine-release"))
	return err == nil
}

// placeTree lays the root file system down, with what this phone needs in it.
func (p *phoneLinux) placeTree() error {
	ctx := context.Background()
	if !p.treeThere() {
		raw, err := plFetch(ctx, plRootfs)
		if err != nil {
			return plAgain("Alpine Linux could not be downloaded", err)
		}
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != plRootSum {
			return errors.New("What was downloaded is not the Alpine Linux subnsub knows. Nothing was installed.")
		}
		part := p.at("root.part")
		if err := os.RemoveAll(part); err != nil {
			return err
		}
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return err
		}
		if err := unpackTree(zr, part, p.root); err != nil {
			return fmt.Errorf("Alpine Linux could not be unpacked: %v", err)
		}
		if err := os.Rename(part, p.tree()); err != nil {
			return err
		}
	}
	if !p.root {
		if !usableBinary(p.at("proot")) {
			bin, err := p.fetchProot(ctx)
			if err != nil {
				return plAgain("proot could not be downloaded", err)
			}
			if err := plWrite(p.at("proot"), bin, 0o755); err != nil {
				return err
			}
		}
	}
	for _, d := range append([]string{"/root"}, plPhoneDirs...) {
		if err := os.MkdirAll(p.tree(d), 0o755); err != nil {
			return err
		}
	}
	if to, err := os.Readlink("/sdcard"); err == nil {
		os.Remove(p.tree("sdcard"))
		os.Symlink(to, p.tree("sdcard"))
	}
	for name, body := range map[string]string{
		"etc/resolv.conf": "nameserver 1.1.1.1\nnameserver 8.8.8.8\n",
		"etc/npmrc":       plNpmrc,
	} {
		if err := plWrite(p.tree(filepath.FromSlash(name)), []byte(body), 0o644); err != nil {
			return err
		}
	}
	return p.ownFiles()
}

// ownFiles puts this helper's own files in, where they are not as it has
// them: with the install, and with every shell after, so that what a newer
// helper brings is there too.
func (p *phoneLinux) ownFiles() error {
	files := []struct {
		name string
		body []byte
		mode fs.FileMode
	}{
		{"etc/profile.d/zz-subnsub.sh", []byte(plProfile), 0o644},
		{"usr/local/bin/android", []byte(plAndroid), 0o755},
	}
	if !p.root {
		files = append(files, struct {
			name string
			body []byte
			mode fs.FileMode
		}{"usr/lib/" + plShimName, phoneLinkShim, 0o755})
	}
	for _, f := range files {
		name := p.tree(filepath.FromSlash(f.name))
		if b, err := os.ReadFile(name); err == nil && bytes.Equal(b, f.body) {
			continue
		}
		if err := plWrite(name, f.body, f.mode); err != nil {
			return err
		}
	}
	return nil
}

const plProfile = `# Written by subnsub linux install.
export PATH="$HOME/.local/bin:$PATH"
# The first part is the tab's name in the Dashboard.
PS1='\[\e]0;Linux \w\a\]${SUBNSUB_NAME:-phone}:\w\$ '
`

// What is loaded into every program here (linkshim) is built for this Linux's
// libc and stops one of the phone's from starting.
const plAndroid = `#!/bin/sh
# The phone's own shell: android, or android -c 'pm list packages'
unset LD_PRELOAD
PATH="$SUBNSUB_ANDROID_PATH"
export PATH
exec /system/bin/sh "$@"
`

// npm runs no package's install script unless told to, and Claude Code's puts
// its program in place. It gives a download five minutes, which a hundred
// megabytes on a phone can take longer than, and then leaves the part out
// without a word. Its cache is kept in here, out of ~.
const plNpmrc = `allow-scripts=@anthropic-ai/claude-code
fetch-timeout=3600000
fetch-retries=5
cache=` + plNpmCache + `
`

const plNpmCache = "/var/cache/npm"

const plLinkerConfig = "/linkerconfig/ld.config.txt"

const plShimName = "subnsub-link.so"

// plWrite puts a whole file in place, or nothing.
func plWrite(name string, body []byte, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		return err
	}
	tmp := name + ".new"
	os.Remove(tmp)
	if err := os.WriteFile(tmp, body, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, name)
}

var plClient = &http.Client{Timeout: 10 * time.Minute}

func plFetch(ctx context.Context, url string) ([]byte, error) {
	var last error
	for try := 0; try < 3; try++ {
		if try > 0 {
			time.Sleep(time.Duration(try) * 2 * time.Second)
		}
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "subnsub")
		resp, err := plClient.Do(req)
		if err != nil {
			last = err
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, plFetchMax+1))
		resp.Body.Close()
		switch {
		case resp.StatusCode != 200:
			last = fmt.Errorf("%s answered %d", req.URL.Host, resp.StatusCode)
		case err != nil:
			last = err
		case len(raw) > plFetchMax:
			return nil, errors.New("the answer is too large")
		default:
			return raw, nil
		}
	}
	return nil, last
}

// unpackTree unpacks a tar into dir, which must not be there yet. A name that
// would leave it is refused, and nothing is written through a link.
func unpackTree(r io.Reader, dir string, own bool) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	// Directories take their modes last: one that may not be written to still
	// has to be filled.
	modes := map[string]fs.FileMode{}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "/"))
		if name == "." {
			continue
		}
		if !filepath.IsLocal(name) {
			return fmt.Errorf("a name outside the tree: %q", h.Name)
		}
		mode := fs.FileMode(h.Mode).Perm()
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.Mkdir(name, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			modes[name] = mode
		case tar.TypeReg:
			f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, tr)
			if err == nil {
				err = f.Chmod(mode)
			}
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := root.Symlink(h.Linkname, name); err != nil {
				return err
			}
			continue
		case tar.TypeLink:
			// Copied: the phone's shell user may not link.
			b, err := root.ReadFile(path.Clean(strings.TrimPrefix(h.Linkname, "/")))
			if err != nil {
				return err
			}
			if err := root.WriteFile(name, b, mode); err != nil {
				return err
			}
		default:
			continue
		}
		if own {
			if err := root.Lchown(name, h.Uid, h.Gid); err != nil {
				return err
			}
		}
	}
	names := make([]string, 0, len(modes))
	for n := range modes {
		names = append(names, n)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	for _, n := range names {
		// Its own user keeps the way in: without root a directory shut to
		// its owner could be neither read here nor removed.
		if err := root.Chmod(n, modes[n]|0o700); err != nil {
			return err
		}
	}
	return nil
}

/* ── proot, from Alpine's branch ─────────────────────────────────────── */

func (p *phoneLinux) fetchProot(ctx context.Context) ([]byte, error) {
	keys, err := apkKeys(p.tree("etc", "apk", "keys"))
	if err != nil {
		return nil, err
	}
	raw, err := plFetch(ctx, plRepo+"APKINDEX.tar.gz")
	if err != nil {
		return nil, err
	}
	index, _, err := apkVerify(raw, keys)
	if err != nil {
		return nil, fmt.Errorf("Alpine's index: %w", err)
	}
	list, err := gzTarFile(index, "APKINDEX")
	if err != nil {
		return nil, err
	}
	version, sum := apkIndexFind(list, "proot-static")
	if version == "" {
		return nil, errors.New("Alpine has no proot-static any more")
	}
	raw, err = plFetch(ctx, plRepo+"proot-static-"+version+".apk")
	if err != nil {
		return nil, err
	}
	control, data, err := apkVerify(raw, keys)
	if err != nil {
		return nil, fmt.Errorf("proot-static: %w", err)
	}
	// The one the index names, not another that was once signed.
	if got := sha1.Sum(control); sum != "Q1"+base64.StdEncoding.EncodeToString(got[:]) {
		return nil, errors.New("proot-static is not the one Alpine's index names")
	}
	return gzTarFile(data, "usr/bin/proot.static")
}

func apkKeys(dir string) (map[string]*rsa.PublicKey, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.rsa.pub"))
	if err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			return nil, err
		}
		block, _ := pem.Decode(b)
		if block == nil {
			continue
		}
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		if rk, ok := k.(*rsa.PublicKey); err == nil && ok {
			keys[filepath.Base(n)] = rk
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("no Alpine keys")
	}
	return keys, nil
}

// apkVerify checks an Alpine package or index: gzip streams one after
// another, the first holding signatures over the second as it stands, the
// second (a package's) the checksum of the third. Answers the second and the
// third.
func apkVerify(raw []byte, keys map[string]*rsa.PublicKey) (control, data []byte, err error) {
	sig, rest, err := gzCut(raw)
	if err != nil {
		return nil, nil, err
	}
	control, data, err = gzCut(rest)
	if err != nil {
		return nil, nil, err
	}
	signed := false
	if err := gzTarEach(sig, func(h *tar.Header, r io.Reader) error {
		var hash crypto.Hash
		var digest []byte
		name := h.Name
		switch {
		case strings.HasPrefix(name, ".SIGN.RSA256."):
			d := sha256.Sum256(control)
			hash, digest, name = crypto.SHA256, d[:], strings.TrimPrefix(name, ".SIGN.RSA256.")
		case strings.HasPrefix(name, ".SIGN.RSA."):
			d := sha1.Sum(control)
			hash, digest, name = crypto.SHA1, d[:], strings.TrimPrefix(name, ".SIGN.RSA.")
		default:
			return nil
		}
		k := keys[name]
		if k == nil {
			return nil
		}
		s, err := io.ReadAll(io.LimitReader(r, 4096))
		if err != nil {
			return err
		}
		if err := rsa.VerifyPKCS1v15(k, hash, digest, s); err != nil {
			return errors.New("the signature is wrong")
		}
		signed = true
		return nil
	}); err != nil {
		return nil, nil, err
	}
	if !signed {
		return nil, nil, errors.New("not signed by a key of Alpine's")
	}
	if len(data) == 0 {
		return control, nil, nil
	}
	info, err := gzTarFile(control, ".PKGINFO")
	if err != nil {
		return nil, nil, err
	}
	want := ""
	for _, line := range strings.Split(string(info), "\n") {
		if v, ok := strings.CutPrefix(line, "datahash = "); ok {
			want = strings.TrimSpace(v)
		}
	}
	if d := sha256.Sum256(data); want == "" || hex.EncodeToString(d[:]) != want {
		return nil, nil, errors.New("the contents are not what was signed")
	}
	return control, data, nil
}

// gzCut parts the first gzip stream from what follows it.
func gzCut(raw []byte) (first, rest []byte, err error) {
	// A bytes.Reader is read a byte at a time by flate, so where it stands
	// afterwards is where the stream ended.
	r := bytes.NewReader(raw)
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, nil, err
	}
	zr.Multistream(false)
	if _, err := io.Copy(io.Discard, zr); err != nil {
		return nil, nil, err
	}
	n := len(raw) - r.Len()
	return raw[:n], raw[n:], nil
}

// gzTarEach walks a gzipped tar. The streams of a package are one tar cut in
// pieces, so the first ones have no end mark, which is no error here.
func gzTarEach(raw []byte, each func(*tar.Header, io.Reader) error) error {
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := each(h, tr); err != nil {
			return err
		}
	}
}

func gzTarFile(raw []byte, name string) ([]byte, error) {
	var out []byte
	err := gzTarEach(raw, func(h *tar.Header, r io.Reader) error {
		if h.Name != name || h.Typeflag != tar.TypeReg || out != nil {
			return nil
		}
		b, err := io.ReadAll(io.LimitReader(r, plFetchMax))
		out = b
		return err
	})
	if err == nil && out == nil {
		err = fmt.Errorf("no %s in it", name)
	}
	return out, err
}

// apkIndexFind reads one package's version and checksum off an index: blocks
// of KEY:value lines with an empty line between.
func apkIndexFind(index []byte, name string) (version, sum string) {
	sc := bufio.NewScanner(bytes.NewReader(index))
	sc.Buffer(nil, 1<<20)
	var p, v, c string
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if p == name {
				return v, c
			}
			p, v, c = "", "", ""
			continue
		}
		switch k, val, _ := strings.Cut(line, ":"); k {
		case "P":
			p = val
		case "V":
			v = val
		case "C":
			c = val
		}
	}
	if p == name {
		return v, c
	}
	return "", ""
}

/* ── going in ────────────────────────────────────────────────────────── */

// env is what a program inside is given: the phone's own variables, which its
// commands need, and this Linux's.
func (p *phoneLinux) env() []string {
	var out []string
	phonePath := "/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin"
	for _, kv := range os.Environ() {
		name, v, _ := strings.Cut(kv, "=")
		switch {
		case name == "PATH" && v != "":
			phonePath = v
		case strings.HasPrefix(name, "ANDROID_"), strings.HasSuffix(name, "CLASSPATH"),
			name == "TERM", name == "COLORTERM", name == "LANG", strings.HasPrefix(name, "LC_"),
			name == "EXTERNAL_STORAGE":
			out = append(out, kv)
		}
	}
	out = append(out, "HOME=/root", "USER=root", "LOGNAME=root", "SHELL=/bin/bash",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"CHARSET=UTF-8", plInside+"=1", "SUBNSUB_ANDROID_PATH="+phonePath)
	if tz := getprop("persist.sys.timezone"); tz != "" {
		out = append(out, "TZ="+tz)
	}
	name := agentLabel()
	if name == "" {
		name = getprop("ro.product.model")
	}
	if name != "" {
		out = append(out, "SUBNSUB_NAME="+name)
	}
	if !p.root {
		out = append(out, "LD_PRELOAD=/usr/lib/"+plShimName)
	}
	return out
}

// binds are the host's directories seen inside, the host's name then this
// Linux's.
func (p *phoneLinux) binds() [][2]string {
	var out [][2]string
	for _, d := range plPhoneDirs {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			out = append(out, [2]string{d, d})
		}
	}
	// Without root the directory cannot be looked at, but the file in it that
	// every program of the phone's starts with can be read.
	if f, err := os.Open(plLinkerConfig); err == nil && !p.root {
		f.Close()
		out = append(out, [2]string{plLinkerConfig, plLinkerConfig})
	}
	return append(out, [2]string{p.home, "/root"})
}

// prootArgs is proot's whole command line for argv.
func (p *phoneLinux) prootArgs(argv []string) []string {
	// -0: what runs there is told it is root, which apk asks for. It gives
	// nothing the shell user did not have.
	args := []string{"proot", "--kill-on-exit", "-0", "-r", p.tree()}
	for _, b := range p.binds() {
		args = append(args, "-b", b[0]+":"+b[1])
	}
	return append(append(args, "-w", "/root"), argv...)
}

func (p *phoneLinux) prootEnv() []string {
	return append(p.env(), "PROOT_TMP_DIR="+p.at("tmp"))
}

// enter replaces this process with a login shell inside.
func (p *phoneLinux) enter() error {
	lock, err := p.lock(syscall.LOCK_SH, true)
	if err != nil {
		return err
	}
	// Kept open across the exec, and so by everything started there.
	if _, _, e := syscall.Syscall(syscall.SYS_FCNTL, lock.Fd(), syscall.F_SETFD, 0); e != 0 {
		return e
	}
	defer lock.Close()
	if err := p.ownFiles(); err != nil {
		return err
	}
	return p.goIn([]string{"/bin/bash", "-l"})
}

// goIn replaces this process with a program inside.
func (p *phoneLinux) goIn(argv []string) error {
	if !p.root {
		if err := os.MkdirAll(p.at("tmp"), 0o700); err != nil {
			return err
		}
		return syscall.Exec(p.at("proot"), p.prootArgs(argv), p.prootEnv())
	}
	// The namespace and the root are this thread's; the exec leaves no other.
	runtime.LockOSThread()
	if err := syscall.Unshare(syscall.CLONE_NEWNS); err != nil {
		return fmt.Errorf("a mount namespace: %w", err)
	}
	// Before anything is bound, or the phone would see the binds. Slave
	// rather than private: the phone's own mounts still come through, and
	// /sdcard is one that is made when it is first unlocked.
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_SLAVE, ""); err != nil {
		return fmt.Errorf("a mount namespace of its own: %w", err)
	}
	for _, b := range p.binds() {
		if err := syscall.Mount(b[0], p.tree(b[1]), "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
			return fmt.Errorf("%s: %w", b[1], err)
		}
	}
	env := p.env()
	if err := syscall.Chroot(p.tree()); err != nil {
		return err
	}
	if err := syscall.Chdir("/root"); err != nil {
		return err
	}
	prog := argv[0]
	if !strings.HasPrefix(prog, "/") {
		for _, d := range []string{"/usr/local/bin/", "/usr/bin/", "/sbin/", "/bin/"} {
			if syscall.Access(d+prog, 1) == nil {
				prog = d + prog
				break
			}
		}
	}
	return syscall.Exec(prog, argv, env)
}

// run runs one program inside, on this terminal, and waits for it. Through a
// process of its own: going in cannot be undone by the one that did.
func (p *phoneLinux) run(prog string, args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, append([]string{"linux-in", prog}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if p.hold != nil {
		// A step that outlives the install (proot is deaf to every signal
		// that can be refused) keeps the next one out until it is through:
		// two of npm over one directory leave half a program there.
		cmd.ExtraFiles = []*os.File{p.hold}
	}
	return cmd.Run()
}

// runPhoneLinuxIn is `linux-in`, which nobody types: run's other half. It
// takes no lock, since the install that started it holds it alone.
func runPhoneLinuxIn(argv []string) int {
	p := phoneLinuxHere()
	if p == nil || len(argv) == 0 || !p.treeThere() {
		return 2
	}
	fmt.Fprintln(os.Stderr, p.goIn(argv))
	return 1
}

// phoneLinuxTerminal is what a Terminal session runs on a phone that has
// Linux: this program, going in. "" where the phone's own shell is the one.
func phoneLinuxTerminal() (string, []string) {
	p := phoneLinuxHere()
	if p == nil || !p.ready() {
		return "", nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", nil
	}
	return exe, []string{filepath.Base(exe), "linux", "shell"}
}

// phoneLinuxBin is where a command installed there is, seen from here, or "".
func phoneLinuxBin(name string) string {
	p := phoneLinuxHere()
	if p == nil || !p.ready() {
		return ""
	}
	return p.tree("usr", "local", "bin", name)
}

/* ── taking it off ───────────────────────────────────────────────────── */

func (p *phoneLinux) remove() error {
	if _, err := os.Lstat(p.base); err != nil {
		return errors.New("Linux is not installed on this phone.")
	}
	fmt.Println("This removes Linux, its packages, Claude Code and Codex from this phone, and ends what runs in them.")
	fmt.Print("The files in ~, with the agents' sign-ins, stay. Go on? [y/N] ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		fmt.Println("Nothing was removed.")
		return nil
	}
	if err := p.removeNow(); err != nil {
		return err
	}
	fmt.Println("Removed. New shells on this phone open in the phone's own shell.")
	return nil
}

// removeNow takes Linux off the phone without asking: `linux remove` once it
// has asked, and the helper's own uninstall (uninstall.go).
func (p *phoneLinux) removeNow() error {
	if _, err := os.Lstat(p.base); err != nil {
		return nil
	}
	lock, err := p.lock(syscall.LOCK_EX|syscall.LOCK_NB, true)
	for try := 0; errors.Is(err, syscall.EWOULDBLOCK) && try < 20; try++ {
		p.endAll()
		time.Sleep(250 * time.Millisecond)
		lock, err = p.lock(syscall.LOCK_EX|syscall.LOCK_NB, true)
	}
	if err != nil {
		return errors.New("Something in Linux is still running. Close its shells and run this again.")
	}
	defer lock.Close()
	// The binds live in the shells' own namespaces. One seen from here would
	// be the phone's own /data or /dev under what is about to go.
	if b, err := os.ReadFile("/proc/self/mountinfo"); err != nil || strings.Contains(string(b), " "+p.tree()+"/") {
		return errors.New("The phone's own directories are still mounted in Linux. Restart the phone and run this again.")
	}
	os.Remove(p.at("ready"))
	// Out of the way first: a removal cut short must not leave half a tree
	// where an install would take it for a whole one.
	if err := os.Rename(p.tree(), p.at("root.part")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.RemoveAll(p.base)
}

// phoneLinuxGone ends what runs in the phone's Linux and takes it off, for
// the helper's own uninstall (uninstall.go). nil where there is none.
func phoneLinuxGone() error {
	p := phoneLinuxHere()
	if p == nil {
		return nil
	}
	p.endAll()
	return p.removeNow()
}

// endAll ends every process that has the lock open: the shells of this Linux
// and whatever was started in them.
func (p *phoneLinux) endAll() {
	want, err := os.Stat(p.at("lock"))
	if err != nil {
		return
	}
	procs, _ := os.ReadDir("/proc")
	for _, e := range procs {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == os.Getpid() {
			continue
		}
		fds, err := os.ReadDir("/proc/" + e.Name() + "/fd")
		if err != nil {
			continue
		}
		for _, fd := range fds {
			if fi, err := os.Stat("/proc/" + e.Name() + "/fd/" + fd.Name()); err == nil && os.SameFile(fi, want) {
				syscall.Kill(pid, syscall.SIGKILL)
				break
			}
		}
	}
}
