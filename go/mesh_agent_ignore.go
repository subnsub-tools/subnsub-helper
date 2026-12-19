//go:build linux || darwin || freebsd || windows

package main

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

// What a search leaves out because the repository says so (mesh_agent.go,
// agentWalk): the entries its .gitignore files name, and another repository
// kept inside the one searched.
//
// WHY. A search that reads everything under a project's folder reads its
// build output and every other checkout kept beside the source. On a real
// project (2026-12-20: 1,849 tracked files, 16,553 on the disk, 3 GB, most of
// it in other work trees under one folder and in dist) a search of the whole
// folder ran its 30 seconds out and answered nothing, and one that did answer
// gave each hit once for every copy. What the repository ignores is, to a
// first reading, what a person searching it does not mean.
//
// WHAT IS READ: the .gitignore in each folder gone through, those in the
// folders above the start up to the repository's top, and the top's
// .git/info/exclude. Not the user's global excludes file, and not the index:
// a tracked file that a rule names is left out here though git would search
// it. The rules are git's: a line is a pattern, # a comment, ! takes an entry
// back, a trailing / means folders only, a / elsewhere ties the pattern to
// the folder its file is in, ** is any number of folders, and the last rule
// that speaks of an entry decides. An ignored folder is not gone into, so
// nothing in it is taken back.
//
// ANOTHER REPOSITORY (a folder with its own .git, a work tree or a submodule
// alike) is not gone into from inside a repository. From a folder that is in
// none, each repository below is searched with its own rules.
//
// ASKED FOR: a search that begins in an ignored folder is the caller naming
// it, and takes no rule from above. all turns the whole of this off.

const (
	// One ignore file, and the rules kept from it.
	agentIgnoreFile  = 1 << 20
	agentIgnoreRules = 4000
	// How many folders up a repository's top is looked for.
	agentRepoUp = 64
	// A pattern with more ** than this is not kept: each one is a place to
	// try every split of the path.
	agentIgnoreStars = 4
)

type agentIgnoreRule struct {
	neg, dirOnly, anchored bool
	segs                   []string
}

// agentIgnoreSet is the rules read in one folder, for what is under it.
type agentIgnoreSet struct {
	base  string
	repo  bool // the folder is a repository's top
	rules []agentIgnoreRule
}

// agentIgnore is the sets that hold where a walk is, outermost first.
type agentIgnore struct {
	sets []agentIgnoreSet
}

func agentIgnoreParse(b []byte) []agentIgnoreRule {
	var out []agentIgnoreRule
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSuffix(line, "\r")
		for strings.HasSuffix(line, " ") && !strings.HasSuffix(line, `\ `) {
			line = line[:len(line)-1]
		}
		if line == "" || line[0] == '#' {
			continue
		}
		var r agentIgnoreRule
		if line[0] == '!' {
			r.neg, line = true, line[1:]
		}
		if strings.HasSuffix(line, "/") {
			r.dirOnly, line = true, strings.TrimRight(line, "/")
		}
		if strings.HasPrefix(line, "/") {
			r.anchored, line = true, strings.TrimLeft(line, "/")
		}
		if line == "" {
			continue
		}
		if strings.Contains(line, "/") {
			r.anchored = true
		}
		r.segs = strings.Split(line, "/")
		ok, stars := true, 0
		for _, s := range r.segs {
			if s == "**" {
				stars++
				continue
			}
			if s == "" {
				ok = false
				break
			}
			if _, err := path.Match(s, ""); err != nil {
				ok = false
				break
			}
		}
		if !ok || stars > agentIgnoreStars {
			continue
		}
		if out = append(out, r); len(out) >= agentIgnoreRules {
			break
		}
	}
	return out
}

// agentIgnoreSegs: the pattern's names fit the path's, name for name; ** is
// any number of folders, and at the end at least one name.
func agentIgnoreSegs(pat, name []string) bool {
	if len(pat) == 0 {
		return len(name) == 0
	}
	if pat[0] == "**" {
		if len(pat) == 1 {
			return len(name) > 0
		}
		for i := 0; i <= len(name); i++ {
			if agentIgnoreSegs(pat[1:], name[i:]) {
				return true
			}
		}
		return false
	}
	if len(name) == 0 {
		return false
	}
	if ok, _ := path.Match(pat[0], name[0]); !ok {
		return false
	}
	return agentIgnoreSegs(pat[1:], name[1:])
}

// says: 1 when the set's last rule that speaks of the entry leaves it out,
// -1 when it takes it back, 0 when none speaks.
func (s *agentIgnoreSet) says(rel []string, dir bool) int {
	v := 0
	for i := range s.rules {
		r := &s.rules[i]
		if r.dirOnly && !dir {
			continue
		}
		hit := false
		if r.anchored {
			hit = agentIgnoreSegs(r.segs, rel)
		} else {
			hit, _ = path.Match(r.segs[0], rel[len(rel)-1])
		}
		if hit {
			if v = 1; r.neg {
				v = -1
			}
		}
	}
	return v
}

// under: p is inside base, and where.
func agentIgnoreUnder(base, p string) ([]string, bool) {
	rel, err := filepath.Rel(base, p)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, false
	}
	return strings.Split(filepath.ToSlash(rel), "/"), true
}

// leave drops the sets of the folders the walk has come out of.
func (g *agentIgnore) leave(p string) {
	for n := len(g.sets); n > 0; n = len(g.sets) {
		if _, in := agentIgnoreUnder(g.sets[n-1].base, p); in {
			return
		}
		g.sets = g.sets[:n-1]
	}
}

func (g *agentIgnore) inRepo() bool {
	for i := range g.sets {
		if g.sets[i].repo {
			return true
		}
	}
	return false
}

// ignored: the rules that hold here leave p out. A nearer file's rule
// decides over a farther one's.
func (g *agentIgnore) ignored(p string, dir bool) bool {
	out := false
	for i := range g.sets {
		rel, in := agentIgnoreUnder(g.sets[i].base, p)
		if !in {
			continue
		}
		switch g.sets[i].says(rel, dir) {
		case 1:
			out = true
		case -1:
			out = false
		}
	}
	return out
}

// agentIgnoreRead is the rules in one file: an ordinary file of a sane size,
// not a link and not a pipe.
func agentIgnoreRead(p string) []agentIgnoreRule {
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > agentIgnoreFile {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	return agentIgnoreParse(b)
}

func agentIsRepo(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, ".git"))
	return err == nil
}

// enter takes up the rules a folder holds, as the walk goes into it.
func (g *agentIgnore) enter(dir string, repo bool) {
	var rules []agentIgnoreRule
	if repo {
		rules = agentIgnoreRead(filepath.Join(dir, ".git", "info", "exclude"))
	}
	rules = append(rules, agentIgnoreRead(filepath.Join(dir, ".gitignore"))...)
	if repo || len(rules) > 0 {
		g.sets = append(g.sets, agentIgnoreSet{base: dir, repo: repo, rules: rules})
	}
}

// agentIgnoreFor is the rules that hold at the folder a walk starts in.
func agentIgnoreFor(start string) *agentIgnore {
	top := ""
	for d, n := start, 0; n < agentRepoUp; n++ {
		if agentIsRepo(d) {
			top = d
			break
		}
		up := filepath.Dir(d)
		if up == d {
			break
		}
		d = up
	}
	g := &agentIgnore{}
	if top == "" {
		g.enter(start, false)
		return g
	}
	g.enter(top, true)
	if names, in := agentIgnoreUnder(top, start); in {
		d := top
		for _, name := range names {
			d = filepath.Join(d, name)
			if g.ignored(d, true) {
				// The caller named an ignored folder: what is above says nothing here.
				asked := &agentIgnore{}
				asked.enter(start, true)
				return asked
			}
			g.enter(d, false)
		}
	}
	return g
}
