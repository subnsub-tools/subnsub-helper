package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Photos and Music libraries (user, 2026-12-05: never open the photo library
// or the music library, ever): the helper never opens one,
// lists, reads, copies, moves, serves, counts or clears what is in it, on any
// system and whatever access the system gives it, Full Disk Access included;
// and one is never the reason Full Disk Access is offered (accessGate).
//
// The folder around one still names it, as a name in a listing. Anything that
// would go inside is refused with "private" (musicPathArg), and every walk
// passes it by: Files' search and copy, Music's, Storage's scan and emptying
// of the Trash, a served folder.
//
// Commands a person types in the terminal are theirs, and not seen here.

// privateExts: the packages Photos, iPhoto, Aperture and Music keep their
// libraries in.
var privateExts = map[string]bool{
	".itl":                  true, // iTunes, any version, wherever it is kept
	".itdb":                 true,
	".photoslibrary":        true,
	".photolibrary":         true,
	".migratedphotolibrary": true,
	".aplibrary":            true,
	".musiclibrary":         true,
}

// privateNames: libraries kept under a plain name — Photo Booth's — the
// files older iTunes kept its library in, and where iTunes put the ones it
// replaced.
var privateNames = map[string]bool{
	"photo booth library":        true,
	"itunes library":             true,
	"itunes 4 music library":     true,
	"previous itunes libraries":  true,
	"itunes library.itl":         true,
	"itunes library.xml":         true,
	"itunes music library.xml":   true,
	"itunes library extras.itdb": true,
	"itunes library genius.itdb": true,
}

// privateName: one entry's name is a library's.
func privateName(name string) bool {
	l := strings.ToLower(name)
	return privateNames[l] || privateExts[filepath.Ext(l)]
}

// privatePath: p is a library or inside one, by its names alone: nothing is
// looked at. Both separators count, so a Windows path reads the same here.
func privatePath(p string) bool {
	for _, part := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if privateName(part) {
			return true
		}
	}
	return false
}

// privateIn: p is a library or inside one, by its names or by where a link on
// the way leads. It looks at the disk (each folder on the way, with Lstat),
// so it runs where the read it guards would run.
func privateIn(p string) bool { return privateLinks(p, nil, 0) }

// privateBeforeGuard: privateIn, looking only where a look asks nobody: a
// folder macOS guards is not gone into (accessGate decides before one may be
// read), and what lies inside one is told by its names alone.
func privateBeforeGuard(p string) bool { return privateLinks(p, filesGuarded, 0) }

// privateLinks follows the links on p's way, as the system would. A chain too
// long to follow, or a link that cannot be read, counts as a library: what
// cannot be told is not opened.
func privateLinks(p string, stop func(string) bool, depth int) bool {
	if p == "" || !filepath.IsAbs(p) {
		return false
	}
	p = filepath.Clean(p)
	if privatePath(p) || depth >= 40 {
		return true
	}
	sep := string(filepath.Separator)
	vol := filepath.VolumeName(p)
	parts := strings.Split(strings.TrimPrefix(p[len(vol):], sep), sep)
	cur := vol + sep
	for i, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		if stop != nil && stop(cur) {
			return false
		}
		fi, err := os.Lstat(cur)
		if err != nil {
			return false
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			continue
		}
		to, err := os.Readlink(cur)
		if err != nil {
			return true
		}
		if !filepath.IsAbs(to) {
			to = filepath.Join(filepath.Dir(cur), to)
		}
		return privateLinks(filepath.Join(append([]string{to}, parts[i+1:]...)...), stop, depth+1)
	}
	// Windows also reaches a folder by its short name and through a
	// junction: the name the system resolves it to is checked as well.
	if runtime.GOOS == "windows" && stop == nil {
		if r, err := filepath.EvalSymlinks(p); err == nil && privatePath(r) {
			return true
		}
	}
	return false
}
