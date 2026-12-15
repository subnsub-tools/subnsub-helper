//go:build linux

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type tarEntry struct {
	name, body, link string
	kind             byte
	mode             int64
}

func tarOf(t *testing.T, end bool, es ...tarEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range es {
		if e.kind == 0 {
			e.kind = tar.TypeReg
		}
		if e.mode == 0 {
			e.mode = 0o644
		}
		if err := w.WriteHeader(&tar.Header{Name: e.name, Typeflag: e.kind, Mode: e.mode, Size: int64(len(e.body)), Linkname: e.link}); err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(e.body))
	}
	if end {
		w.Close()
	} else {
		w.Flush()
	}
	return b.Bytes()
}

func gz(t *testing.T, raw []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write(raw)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestUnpackTree(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "root")
	raw := tarOf(t, true,
		tarEntry{name: "./", kind: tar.TypeDir, mode: 0o755},
		tarEntry{name: "./bin/", kind: tar.TypeDir, mode: 0o755},
		tarEntry{name: "./shut/", kind: tar.TypeDir, mode: 0o555},
		tarEntry{name: "./bin/busybox", body: "x", mode: 0o755},
		tarEntry{name: "./bin/sh", kind: tar.TypeSymlink, link: "/bin/busybox"},
		tarEntry{name: "./bin/twin", kind: tar.TypeLink, link: "./bin/busybox", mode: 0o755},
		tarEntry{name: "./shut/f", body: "y"},
		tarEntry{name: "./dev/null", kind: tar.TypeChar},
	)
	if err := unpackTree(bytes.NewReader(raw), dir, false); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "bin", "twin")); string(b) != "x" {
		t.Errorf("the hard link is %q, want a copy", b)
	}
	if to, _ := os.Readlink(filepath.Join(dir, "bin", "sh")); to != "/bin/busybox" {
		t.Errorf("link to %q", to)
	}
	if fi, err := os.Stat(filepath.Join(dir, "bin", "busybox")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("mode: %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "shut")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("a directory its owner cannot write to: %v %v", fi, err)
	}
}

func TestUnpackTreeStaysIn(t *testing.T) {
	for name, es := range map[string][]tarEntry{
		"dots":         {{name: "../out", body: "x"}},
		"through link": {{name: "l", kind: tar.TypeSymlink, link: ".."}, {name: "l/out", body: "x"}},
		"hard link":    {{name: "h", kind: tar.TypeLink, link: "../secret"}},
	} {
		top := t.TempDir()
		os.WriteFile(filepath.Join(top, "secret"), []byte("s"), 0o600)
		if err := unpackTree(bytes.NewReader(tarOf(t, true, es...)), filepath.Join(top, "root"), false); err == nil {
			t.Errorf("%s: unpacked", name)
		}
		if _, err := os.Lstat(filepath.Join(top, "out")); err == nil {
			t.Errorf("%s: written outside", name)
		}
	}
}

func TestApkVerify(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]*rsa.PublicKey{"a.rsa.pub": &key.PublicKey}
	data := gz(t, tarOf(t, true, tarEntry{name: "usr/bin/proot.static", body: "ELF", mode: 0o755}))
	sum := sha256.Sum256(data)
	control := gz(t, tarOf(t, false, tarEntry{name: ".PKGINFO", body: "pkgname = proot-static\ndatahash = " + hex.EncodeToString(sum[:]) + "\n"}))
	sign := func(over []byte, as string) []byte {
		d := sha1.Sum(over)
		s, err := rsa.SignPKCS1v15(nil, key, crypto.SHA1, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return gz(t, tarOf(t, false, tarEntry{name: ".SIGN.RSA." + as, body: string(s)}))
	}
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

	c, d, err := apkVerify(join(sign(control, "a.rsa.pub"), control, data), keys)
	if err != nil || !bytes.Equal(c, control) || !bytes.Equal(d, data) {
		t.Fatalf("a good package: %v", err)
	}
	if b, err := gzTarFile(d, "usr/bin/proot.static"); err != nil || string(b) != "ELF" {
		t.Errorf("its file: %q %v", b, err)
	}
	if c, _, err := apkVerify(join(sign(control, "a.rsa.pub"), control), keys); err != nil || !bytes.Equal(c, control) {
		t.Errorf("an index, which has no third part: %v", err)
	}
	other := gz(t, tarOf(t, true, tarEntry{name: "usr/bin/proot.static", body: "BAD", mode: 0o755}))
	for name, raw := range map[string][]byte{
		"other contents": join(sign(control, "a.rsa.pub"), control, other),
		"other control":  join(sign(data, "a.rsa.pub"), control, data),
		"unknown key":    join(sign(control, "b.rsa.pub"), control, data),
		"no signature":   join(control, data),
		"cut short":      join(sign(control, "a.rsa.pub"), control[:len(control)-4]),
		"empty":          {},
	} {
		if _, _, err := apkVerify(raw, keys); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestApkIndexFind(t *testing.T) {
	index := []byte("C:Q1aaa\nP:proot\nV:5.4.0-r2\nD:so:libc\n\nC:Q1bbb=\nP:proot-static\nV:5.4.0-r2\n\nC:Q1ccc\nP:zzz\nV:1\n")
	if v, c := apkIndexFind(index, "proot-static"); v != "5.4.0-r2" || c != "Q1bbb=" {
		t.Errorf("got %q %q", v, c)
	}
	if v, c := apkIndexFind(index, "zzz"); v != "1" || c != "Q1ccc" {
		t.Errorf("the last block: %q %q", v, c)
	}
	if v, _ := apkIndexFind(index, "pro"); v != "" {
		t.Errorf("a name it has not: %q", v)
	}
}

func TestPhoneLinuxGoingIn(t *testing.T) {
	p := &phoneLinux{home: "/data/local/tmp/h", base: "/data/local/tmp/h/.linux"}
	t.Setenv("PATH", "/system/bin")
	t.Setenv("ANDROID_ROOT", "/system")
	t.Setenv("SUBNSUB_MONITOR_TOKEN", "secret")
	args := p.prootArgs([]string{"/bin/bash", "-l"})
	if !slices.Contains(args, "/data/local/tmp/h:/root") || !slices.Equal(args[len(args)-4:], []string{"-w", "/root", "/bin/bash", "-l"}) {
		t.Errorf("args: %q", args)
	}
	env := strings.Join(p.prootEnv(), "\n")
	for _, want := range []string{"HOME=/root", "ANDROID_ROOT=/system", "SUBNSUB_ANDROID_PATH=/system/bin", "LD_PRELOAD=/usr/lib/" + plShimName, "PROOT_TMP_DIR=/data/local/tmp/h/.linux/tmp"} {
		if !strings.Contains(env, want) {
			t.Errorf("no %s in %s", want, env)
		}
	}
	if strings.Contains(env, "secret") {
		t.Error("the helper's token went in")
	}
	p.root = true
	if env := strings.Join(p.env(), "\n"); strings.Contains(env, "LD_PRELOAD") {
		t.Error("the link shim with root, where links work")
	}
}

func TestOneCopy(t *testing.T) {
	dir := t.TempDir()
	body := bytes.Repeat([]byte("claude"), 2<<20)
	other := append([]byte("x"), body[1:]...)
	for name, b := range map[string][]byte{"bin/claude.exe": body, "node_modules/a/claude": body, "node_modules/a/other": other, "small": []byte("claude")} {
		if err := plWrite(filepath.Join(dir, name), b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	oneCopy(dir)
	if to, _ := os.Readlink(filepath.Join(dir, "node_modules/a/claude")); to != "../../bin/claude.exe" {
		t.Errorf("the second copy links to %q", to)
	}
	for _, name := range []string{"bin/claude.exe", "node_modules/a/other", "small"} {
		if fi, err := os.Lstat(filepath.Join(dir, name)); err != nil || !fi.Mode().IsRegular() {
			t.Errorf("%s is no longer a file of its own", name)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "node_modules/a/claude")); !bytes.Equal(b, body) {
		t.Error("what it reads has changed")
	}
}

func TestPhoneLinuxLock(t *testing.T) {
	p := &phoneLinux{base: t.TempDir()}
	if _, err := p.lock(2|4, false); !os.IsNotExist(err) {
		t.Errorf("a lock made by looking: %v", err)
	}
	f, err := p.lock(2|4, true) // LOCK_EX|LOCK_NB
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.lock(1|4, false); err == nil {
		t.Error("shared while an install has it")
	}
	f.Close()
	if f, err := p.lock(1|4, false); err != nil {
		t.Error(err)
	} else {
		f.Close()
	}
	if err := plWrite(filepath.Join(p.base, "a", "b"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(p.base, "a", "b")); fi == nil || fi.Mode() != fs.FileMode(0o755) {
		t.Errorf("mode %v", fi)
	}
}
