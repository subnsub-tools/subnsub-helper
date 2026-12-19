//go:build linux || darwin || freebsd

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentIgnoreRules(t *testing.T) {
	set := agentIgnoreSet{rules: agentIgnoreParse([]byte(strings.Join([]string{
		"# a comment", "", "*.log", "!keep.log", "dist/", "/top.txt", "docs/*.pdf",
		"a/**/z", "**/gen", "cache/**", "odd[", "x//y", "trailing   ", `\#hash`, "**/a/**/b/**/c/**/d/**/e",
	}, "\r\n")))}
	if len(set.rules) != 10 {
		t.Fatalf("rules kept: %d %+v", len(set.rules), set.rules)
	}
	for _, tc := range []struct {
		p    string
		dir  bool
		want int
	}{
		{"x.log", false, 1}, {"deep/er/x.log", false, 1}, {"keep.log", false, -1}, {"deep/keep.log", false, -1},
		{"dist", true, 1}, {"src/dist", true, 1}, {"dist", false, 0},
		{"top.txt", false, 1}, {"sub/top.txt", false, 0},
		{"docs/a.pdf", false, 1}, {"docs/sub/a.pdf", false, 0}, {"other/docs/a.pdf", false, 0},
		{"a/z", false, 1}, {"a/b/c/z", true, 1}, {"b/a/z", false, 0},
		{"gen", true, 1}, {"p/q/gen", false, 1},
		{"cache/x", false, 1}, {"cache/x/y", true, 1}, {"cache", true, 0},
		{"trailing", false, 1}, {"#hash", false, 1},
		{"main.go", false, 0},
	} {
		if got := set.says(strings.Split(tc.p, "/"), tc.dir); got != tc.want {
			t.Errorf("%s (folder %v): %d, want %d", tc.p, tc.dir, got, tc.want)
		}
	}
}

// ignoreTree is a repository with what one ignores, a second repository
// inside it, and a folder beside it that is in no repository.
func ignoreTree(t *testing.T) (home, proj string) {
	t.Helper()
	home = scratchHome(t)
	real, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	proj = filepath.Join(real, "proj")
	for name, body := range map[string]string{
		"proj/.git/config":          "NEEDLE in git\n",
		"proj/.git/info/exclude":    "local-only/\n",
		"proj/.gitignore":           "dist/\n*.log\n!important.log\n/secret.txt\n",
		"proj/main.go":              "NEEDLE main\n",
		"proj/secret.txt":           "NEEDLE secret\n",
		"proj/run.log":              "NEEDLE log\n",
		"proj/important.log":        "NEEDLE kept log\n",
		"proj/dist/out.js":          "NEEDLE built\n",
		"proj/local-only/note.txt":  "NEEDLE local\n",
		"proj/src/a.go":             "NEEDLE a\n",
		"proj/src/.gitignore":       "gen/\n!run.log\n",
		"proj/src/gen/g.go":         "NEEDLE generated\n",
		"proj/src/run.log":          "NEEDLE src log\n",
		"proj/src/secret.txt":       "NEEDLE not the top one\n",
		"proj/copies/other/.git":    "gitdir: elsewhere\n",
		"proj/copies/other/main.go": "NEEDLE copy\n",
		"loose/.gitignore":          "tmp/\n",
		"loose/tmp/t.txt":           "NEEDLE tmp\n",
		"loose/repo/.git/HEAD":      "ref\n",
		"loose/repo/.gitignore":     "out/\n",
		"loose/repo/r.go":           "NEEDLE r\n",
		"loose/repo/out/o.txt":      "NEEDLE o\n",
		"loose/repo/sub/.git":       "gitdir: elsewhere\n",
		"loose/repo/sub/s.go":       "NEEDLE s\n",
		"loose/plain.txt":           "NEEDLE plain\n",
	} {
		p := filepath.Join(real, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return real, proj
}

func TestAgentSearchLeavesOutWhatTheRepositoryIgnores(t *testing.T) {
	home, proj := ignoreTree(t)
	c := newAgentCaller(t)
	if h := c.ask(agentAsk{Op: "hello", Root: proj}); !h.OK {
		t.Fatal(h)
	}
	files := func(a agentAsk) string {
		t.Helper()
		a.Op, a.Pattern = "grep", "NEEDLE"
		ans := c.ask(a)
		if !ans.OK || ans.More {
			t.Fatalf("grep %+v: %+v", a, ans)
		}
		var out []string
		for _, h := range ans.Hits {
			out = append(out, h.Path)
		}
		return strings.Join(out, " ")
	}
	// The repository's own rules, a nearer file's over a farther one's; the
	// repository kept inside it is not gone into.
	if got, want := files(agentAsk{}), "important.log main.go src/a.go src/run.log src/secret.txt"; got != want {
		t.Fatalf("the repository: %q, want %q", got, want)
	}
	// A search that begins below the top still holds the top's rules.
	if got, want := files(agentAsk{Path: "src"}), "src/a.go src/run.log src/secret.txt"; got != want {
		t.Fatalf("from a folder in it: %q, want %q", got, want)
	}
	// An ignored folder, named, is searched: the caller asked for it.
	if got, want := files(agentAsk{Path: "dist"}), "dist/out.js"; got != want {
		t.Fatalf("an ignored folder named: %q, want %q", got, want)
	}
	if got, want := files(agentAsk{Path: "src/gen"}), "src/gen/g.go"; got != want {
		t.Fatalf("an ignored folder below, named: %q, want %q", got, want)
	}
	// One file, named, is searched whatever the rules say.
	if got, want := files(agentAsk{Path: "secret.txt"}), "secret.txt"; got != want {
		t.Fatalf("an ignored file named: %q, want %q", got, want)
	}
	// The other repository, named, is searched as itself.
	if got, want := files(agentAsk{Path: "copies/other"}), "copies/other/main.go"; got != want {
		t.Fatalf("the repository inside, named: %q, want %q", got, want)
	}
	// all: everything but .git.
	if got, want := files(agentAsk{All: true}), "copies/other/main.go dist/out.js important.log local-only/note.txt main.go run.log secret.txt src/a.go src/gen/g.go src/run.log src/secret.txt"; got != want {
		t.Fatalf("all: %q, want %q", got, want)
	}
	// glob leaves out the same.
	g := c.ask(agentAsk{Op: "glob", Pattern: "**/*.{go,js,log}"})
	if got, want := strings.Join(g.Paths, " "), "important.log main.go src/a.go src/run.log"; !g.OK || got != want {
		t.Fatalf("glob: %q, want %q (%+v)", got, want, g)
	}
	// From a folder in no repository: its own .gitignore holds, and each
	// repository below is searched by its own rules, the one inside it not.
	loose := filepath.Join(home, "loose")
	if got, want := files(agentAsk{Path: loose}), strings.Join([]string{filepath.Join(loose, "plain.txt"), filepath.Join(loose, "repo", "r.go")}, " "); got != want {
		t.Fatalf("outside a repository: %q, want %q", got, want)
	}
}
