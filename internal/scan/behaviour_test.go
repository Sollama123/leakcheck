package scan

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"
)

func key(n int) string { return testSecret("sk-or-v1-", n) }

func line(n int) string { return "const k = \"" + key(n) + "\";\n" }

func paths(r *Report) (out []string) {
	for _, f := range r.Findings {
		out = append(out, f.Path)
	}
	return out
}

func TestKeyAddedWhileResolvingAMerge(t *testing.T) {
	repo := initRepo(t)
	writeFile(t, repo, "sub/a.js", "base\n")
	commitAll(t, repo, "base")
	gitTest(t, repo, "checkout", "-q", "-b", "side")
	writeFile(t, repo, "sub/a.js", "side\n")
	commitAll(t, repo, "side")
	gitTest(t, repo, "checkout", "-q", "-")
	writeFile(t, repo, "sub/a.js", "main\n")
	commitAll(t, repo, "main")
	_ = gitCmd(repo, "merge", "side").Run() // conflicts
	writeFile(t, repo, "sub/a.js", "main\n"+line(40))
	merge := commitAll(t, repo, "merge")
	writeFile(t, repo, "sub/a.js", "clean\n")
	commitAll(t, repo, "remove")

	for root, want := range map[string]string{repo: "sub/a.js", filepath.Join(repo, "sub"): "a.js"} {
		r := mustScan(t, Options{Path: root})
		if len(r.Findings) != 1 || r.Findings[0].Commit != merge || r.Findings[0].Path != want || r.Findings[0].Line != 2 {
			t.Errorf("merge finding under %s = %+v", root, r.Findings)
		}
	}
}

func TestStagedThenRemovedFromWorktree(t *testing.T) {
	repo := initRepo(t)
	writeFile(t, repo, "a.js", line(40))
	gitTest(t, repo, "add", "a.js")
	writeFile(t, repo, "a.js", "clean\n")
	r := mustScan(t, Options{Path: repo})
	if len(r.Findings) != 1 || r.Findings[0].Source != "staged" {
		t.Fatalf("findings = %+v", r.Findings)
	}
}

func TestGitAttributesAndConfigCannotHideKeys(t *testing.T) {
	repo := initRepo(t)
	gitTest(t, repo, "config", "diff.noprefix", "true")
	writeFile(t, repo, ".gitattributes", "*.js -diff\n")
	writeFile(t, repo, "b/a.js", line(40))
	commitAll(t, repo, "add")
	writeFile(t, repo, "b/a.js", "clean\n")
	commitAll(t, repo, "remove")
	if got := paths(mustScan(t, Options{Path: repo})); len(got) != 1 || got[0] != "b/a.js" {
		t.Fatalf("paths = %v", got)
	}
}

func TestSymlinksUTF16AndIgnoredFolder(t *testing.T) {
	outside := t.TempDir()
	writeFile(t, outside, "secret.js", line(40))
	repo := initRepo(t)
	if err := os.Symlink(filepath.Join(outside, "secret.js"), filepath.Join(repo, "link.js")); err != nil {
		t.Skip("no symlinks here")
	}
	wide := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(line(41))) {
		wide = binary.LittleEndian.AppendUint16(wide, u)
	}
	writeFile(t, repo, "wide.ps1", string(wide))
	writeFile(t, repo, ".gitignore", "dist/\n")
	writeFile(t, repo, "dist/out.js", line(42))
	if got := paths(mustScan(t, Options{Path: repo})); len(got) != 1 || got[0] != "wide.ps1" {
		t.Fatalf("paths = %v, want only wide.ps1", got)
	}
	// Asking for an ignored folder by name must scan it, not report it clean.
	if got := paths(mustScan(t, Options{Path: filepath.Join(repo, "dist")})); len(got) != 1 {
		t.Fatalf("ignored folder scan = %v", got)
	}
}

func TestShallowSubmoduleAndUnreadableRepo(t *testing.T) {
	src := initRepo(t)
	writeFile(t, src, "a.js", "1\n")
	commitAll(t, src, "one")
	writeFile(t, src, "a.js", "2\n")
	commitAll(t, src, "two")
	dst := filepath.Join(t.TempDir(), "shallow")
	url := "file://" + filepath.ToSlash(src)
	if runtime.GOOS == "windows" {
		url = "file:///" + filepath.ToSlash(src)
	}
	gitTest(t, src, "clone", "-q", "--depth=1", url, dst)
	writeFile(t, dst, "nested/f", "x")
	gitTest(t, filepath.Join(dst, "nested"), "init", "-q")
	r := mustScan(t, Options{Path: dst})
	if !r.Shallow || r.Skipped.Submodules != 1 {
		t.Fatalf("shallow=%v skipped=%+v", r.Shallow, r.Skipped)
	}
	// A repository git cannot read must be an error, never "clean".
	writeFile(t, dst, ".git/config", "[broken\n")
	if _, err := Run(Options{Path: dst}); err == nil {
		t.Fatal("want an error for an unreadable repository")
	}
}

func TestWorktreeAndEmptyRepo(t *testing.T) {
	if r := mustScan(t, Options{Path: initRepo(t)}); len(r.Findings) != 0 {
		t.Fatalf("empty repo = %+v", r.Findings)
	}
	repo := initRepo(t)
	writeFile(t, repo, "a.js", line(40))
	commitAll(t, repo, "one")
	wt := filepath.Join(t.TempDir(), "wt")
	gitTest(t, repo, "worktree", "add", "-q", wt)
	if r := mustScan(t, Options{Path: wt}); len(r.Findings) != 1 || r.Findings[0].Commit == "" {
		t.Fatalf("worktree = %+v", r.Findings)
	}
}

func TestBaselineAndNoSecretInOutput(t *testing.T) {
	dir := t.TempDir()
	// The key is also part of a file name.
	writeFile(t, dir, key(40)+".txt", line(40))
	r := mustScan(t, Options{Path: dir})
	data, _ := json.Marshal(r)
	if len(r.Findings) != 1 || strings.Contains(string(data), key(40)) {
		t.Fatalf("report leaks or misses the key: %s", data)
	}
	base := filepath.Join(t.TempDir(), "base.json")
	os.WriteFile(base, data, 0o600)
	writeFile(t, dir, "new.js", line(41))
	got := mustScan(t, Options{Path: dir, Baseline: base})
	if p := paths(got); len(p) != 1 || p[0] != "new.js" || got.Baselined != 1 {
		t.Fatalf("baseline: paths=%v baselined=%d", p, got.Baselined)
	}
	os.WriteFile(base, []byte("{}"), 0o600)
	if _, err := Run(Options{Path: dir, Baseline: base}); err == nil {
		t.Fatal("want an error for a file that is not a report")
	}
}

func TestBareRepoIsAnErrorAndBigAddsKeepLineNumbers(t *testing.T) {
	bare := t.TempDir()
	gitTest(t, bare, "init", "-q", "--bare")
	if _, err := Run(Options{Path: bare}); err == nil {
		t.Fatal("want an error for a bare repository")
	}
	repo := initRepo(t)
	writeFile(t, repo, "big.txt", strings.Repeat("0123456789012345678\n", 120000)+line(40))
	commitAll(t, repo, "big")
	writeFile(t, repo, "big.txt", "x\n")
	r := mustScan(t, Options{Path: repo})
	if len(r.Findings) != 1 || r.Findings[0].Line != 120001 {
		t.Fatalf("findings = %+v", r.Findings)
	}
}

// Naming a symlink must scan what it points to, not report it clean.
func TestNamedSymlinkIsFollowed(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	key := "ghp_" + "aB3dE6gH9jK2mN5pQ8rS" + "1tU4vW7xY0zA3cD6"
	if err := os.WriteFile(filepath.Join(real, ".env"), []byte("k="+key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"dirlink": real, "filelink": filepath.Join(real, ".env")} {
		p := filepath.Join(dir, link)
		if err := os.Symlink(target, p); err != nil {
			t.Skip("no symlinks here:", err)
		}
		r, err := Run(Options{Path: p})
		if err != nil || len(r.Findings) != 1 {
			t.Fatalf("%s: want 1 finding, got %v %+v", link, err, r)
		}
	}
}

// Short secrets mask alike; the report must still keep them apart.
func TestSameKeyIgnoresMaskCollisions(t *testing.T) {
	a := Finding{Pattern: "generic-secret", Masked: "ab…", secret: "ab1"}
	b := Finding{Pattern: "generic-secret", Masked: "ab…", secret: "ab2"}
	if a.SameKey(b) || !a.SameKey(a) {
		t.Fatal("SameKey must compare the secrets")
	}
}

// Suppressed files were not scanned, so they must not be counted.
func TestStagedCountLeavesOutIgnoredFiles(t *testing.T) {
	repo := initRepo(t)
	writeFile(t, repo, ".leakcheckignore", "skip/\n")
	writeFile(t, repo, "skip/a.js", line(40))
	writeFile(t, repo, "b.js", "clean\n")
	gitTest(t, repo, "add", "-A")
	if r := mustScan(t, Options{Path: repo, Staged: true}); r.FilesScanned != 2 || len(r.Findings) != 0 {
		t.Fatalf("files = %d findings = %+v, want 2 and none", r.FilesScanned, r.Findings)
	}
}

// Git before 2.31 rejects --diff-merges and rev-parse --path-format.
func TestHistoryWorksWithoutNewGitOptions(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs git and a POSIX shell")
	}
	repo := initRepo(t)
	writeFile(t, repo, "a.js", line(40))
	commitAll(t, repo, "add")
	writeFile(t, repo, "a.js", "clean\n")
	commitAll(t, repo, "remove")
	bin := t.TempDir()
	wrapper := "#!/bin/sh\nfor a in \"$@\"; do case $a in --diff-merges*|--path-format*) echo \"unrecognized argument: $a\" >&2; exit 128;; esac; done\nexec '" + git + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if r := mustScan(t, Options{Path: repo}); len(r.Findings) != 1 || r.CommitsScanned != 2 {
		t.Fatalf("commits = %d findings = %+v", r.CommitsScanned, r.Findings)
	}
}

// patchLines runs a diff through the parser and lists "path:line text".
func patchLines(diff string, max int) (got, dropped []string) {
	h := &patchHandler{
		onChunk: func(_, _, path string, first int, text string) {
			for i, l := range strings.Split(text, "\n") {
				got = append(got, fmt.Sprintf("%s:%d %s", path, first+i, l))
			}
		},
		onDrop: func(path string) { dropped = append(dropped, path) },
	}
	_ = h.read(strings.NewReader(diff), max)
	return got, dropped
}

func TestOverlongDiffLinesKeepLineNumbers(t *testing.T) {
	huge := strings.Repeat("x", 300)
	got, dropped := patchLines("diff --git a/a b/a\n+++ b/a\n@@ -1,2 +1,3 @@\n-"+huge+"\n-old\n+one\n+"+huge+"\n+three\n", 100)
	if want := []string{"a:1 one", "a:3 three"}; !reflect.DeepEqual(got, want) {
		t.Errorf("lines = %q, want %q", got, want)
	}
	if len(dropped) != 1 { // the removed line is not in the new file
		t.Errorf("dropped = %q, want one", dropped)
	}
}

func TestMalformedHunkHeaderDoesNotHideLaterHunks(t *testing.T) {
	got, _ := patchLines("diff --git a/a b/a\n+++ b/a\n@@ -1 +1 @@\n+one\n@@ nonsense @@\n+lost\n@@ -5 +7 @@\n+seven\n", 100)
	if want := []string{"a:1 one", "a:7 seven"}; !reflect.DeepEqual(got, want) {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestLargeFileIsCountedOnce(t *testing.T) {
	repo := initRepo(t)
	big := strings.Repeat("x", defaultMaxFileBytes+1)
	writeFile(t, repo, "big.txt", big)
	commitAll(t, repo, "one")
	writeFile(t, repo, "big.txt", big+"y")
	commitAll(t, repo, "two")
	if r := mustScan(t, Options{Path: repo}); r.Skipped.Large != 1 {
		t.Fatalf("large = %d, want 1 file", r.Skipped.Large)
	}
}

func TestIgnoreGrammar(t *testing.T) {
	for _, tc := range []struct {
		glob, path string
		want       bool
	}{
		{"üni/", "üni/a.js", true}, // non-ASCII names
		{"caf?.js", "café.js", true},
		{"\\#a.js", "#a.js", true},
		{"\\!a.js", "!a.js", true},
		{"\\*.js", "*.js", true},
		{"\\*.js", "a.js", false},
		{"*.js  ", "a.js", true},
		{"[!a].js", "b.js", true},
		{"[!a].js", "a.js", false},
		{"[z-a].js", "[z-a].js", true}, // an invalid class is literal
		{"[!]", "[!]", true},
		{"a/**/b", "a/x/y/b", true},
		{"a/**/b", "a/b", true},
		{"dir/\n!dir/keep.js", "dir/keep.js", false}, // unlike git
		{"\ufeffa.js", "a.js", true},                 // Windows byte order mark
	} {
		il, err := loadIgnore(writeTemp(t, ignoreFileName, tc.glob+"\n"))
		if err != nil {
			t.Errorf("%q: %v", tc.glob, err)
		} else if got := il.Match(tc.path); got != tc.want {
			t.Errorf("%q on %q = %v, want %v", tc.glob, tc.path, got, tc.want)
		}
	}
}

func FuzzCompileGlob(f *testing.F) {
	for _, s := range []string{"*.env", "a/**/b", "[!a-z]?", "[z-a]", "[]", "[!]", "\\", "\\[", "/top/", "ü[ä]", "\xff[\xff]"} {
		f.Add(s, "a/b.env")
	}
	f.Fuzz(func(t *testing.T, glob, path string) {
		re, err := compileGlob(glob)
		if err != nil {
			if strings.Trim(glob, "/") != "" {
				t.Fatalf("compileGlob(%q): %v", glob, err)
			}
			return
		}
		re.MatchString(path)
	})
}

func FuzzPatchHandler(f *testing.F) {
	f.Add("\x1eabc\x1f2026-01-02\ndiff --git a/a b/a\n+++ b/a\n@@ -1 +1,2 @@\n-x\n+y\n+"+strings.Repeat("z", 200)+"\n", uint8(100))
	f.Add("diff --cc a\n+++ b/a\n@@@ -1,1 -1,1 +1,2 @@@\n++x\n -y\n+ z\n\\ No newline at end of file\n", uint8(100))
	f.Add("@@@@@@@@ +1 @@@@@@@@\n+++++++\n", uint8(3))
	f.Fuzz(func(t *testing.T, diff string, max uint8) {
		h := &patchHandler{
			onChunk: func(_, _, path string, _ int, text string) {
				if path == "" || strings.Contains(text, "\x00") {
					t.Fatalf("chunk %q of file %q should not be checked", text, path)
				}
			},
			onDrop: func(path string) {
				if path == "" {
					t.Fatal("dropped a line of no file")
				}
			},
		}
		if err := h.read(strings.NewReader(diff), int(max)); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSinceChecksOnlyNewCommits(t *testing.T) {
	repo := initRepo(t)
	writeFile(t, repo, "old.js", line(40))
	base := commitAll(t, repo, "old key")
	writeFile(t, repo, "new.js", line(41))
	added := commitAll(t, repo, "new key")
	writeFile(t, repo, "new.js", "clean\n")
	commitAll(t, repo, "remove it")
	writeFile(t, repo, "untracked.js", line(42))

	r := mustScan(t, Options{Path: repo, Since: base})
	if p := paths(r); len(p) != 1 || p[0] != "new.js" || r.Findings[0].Commit != added || r.CommitsScanned != 2 || r.Mode != "since" {
		t.Fatalf("mode = %s commits = %d findings = %+v", r.Mode, r.CommitsScanned, r.Findings)
	}
	if r := mustScan(t, Options{Path: repo, Since: "HEAD"}); len(r.Findings) != 0 || r.CommitsScanned != 0 {
		t.Fatalf("nothing is new: %+v", r)
	}
	for _, o := range []Options{
		{Path: repo, Since: "no-such-branch"},
		{Path: repo, Since: "--output=" + filepath.Join(repo, "pwned")},
		{Path: repo, Since: base, Staged: true},
		{Path: t.TempDir(), Since: base},
	} {
		if _, err := Run(o); err == nil {
			t.Errorf("Run(%+v) should fail", o)
		}
	}
}

// Git would quietly download the missing files of a partial clone.
func TestPartialCloneNeverFetches(t *testing.T) {
	src := initRepo(t)
	writeFile(t, src, "a.js", line(40))
	commitAll(t, src, "one")
	writeFile(t, src, "a.js", "clean\n")
	commitAll(t, src, "two")
	gitTest(t, src, "config", "uploadpack.allowFilter", "true")
	gitTest(t, src, "config", "uploadpack.allowAnySHA1InWant", "true") // older git needs it
	dst := filepath.Join(t.TempDir(), "partial")
	url := "file://" + filepath.ToSlash(src)
	if runtime.GOOS == "windows" {
		url = "file:///" + filepath.ToSlash(src)
	}
	gitTest(t, src, "clone", "-q", "--filter=blob:none", url, dst)
	if r, err := Run(Options{Path: dst}); err == nil {
		t.Fatalf("history is not here, so this must not pass: %+v", r)
	} else if !strings.Contains(err.Error(), "partial clone") {
		t.Fatalf("err = %v", err)
	}
	mustScan(t, Options{Path: dst, NoHistory: true})
}

// fakeGitHub serves repositories from a folder instead of github.com.
func fakeGitHub(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	old := gitHubURL
	gitHubURL = "file://" + filepath.ToSlash(dir) + "/"
	if runtime.GOOS == "windows" {
		gitHubURL = "file:///" + filepath.ToSlash(dir) + "/"
	}
	t.Cleanup(func() { gitHubURL = old })
	t.Setenv("TMPDIR", t.TempDir()) // to see what is left behind
	t.Setenv("TMP", os.Getenv("TMPDIR"))
	return dir
}

func publish(t *testing.T, hub, name, repo string) {
	t.Helper()
	gitTest(t, repo, "clone", "-q", "--bare", repo, filepath.Join(hub, filepath.FromSlash(name)+".git"))
}

func TestGitHubScansHistoryAndCleansUp(t *testing.T) {
	hub, repo := fakeGitHub(t), initRepo(t)
	writeFile(t, repo, "my dir/a.js", line(40))
	first := commitAll(t, repo, "one")
	writeFile(t, repo, "my dir/a.js", "clean\n")
	writeFile(t, repo, "b.js", line(41))
	commitAll(t, repo, "two")
	publish(t, hub, "sam/app", repo)

	for _, target := range []string{"sam/app", "https://github.com/sam/app", "https://github.com/sam/app/tree/main", "git@github.com:sam/app.git"} {
		r, err := GitHub(target, Options{}, func(string) {})
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		urls := map[string]string{}
		for _, f := range r.Findings {
			urls[f.Path] = f.URL
		}
		if r.Mode != "github" || r.ScannedPath != "github.com/sam/app" || len(urls) != 2 || r.CommitsScanned != 2 ||
			urls["b.js"] != "https://github.com/sam/app/blob/HEAD/b.js#L1" ||
			urls["my dir/a.js"] != "https://github.com/sam/app/blob/"+first+"/my%20dir/a.js#L1" {
			t.Fatalf("%s: %+v", target, r)
		}
	}
	if r, err := GitHub("sam/app", Options{NoHistory: true}, func(string) {}); err != nil || len(r.Findings) != 1 || r.CommitsScanned != 0 {
		t.Fatalf("no history: %+v %v", r, err)
	}
	if left, _ := filepath.Glob(filepath.Join(os.TempDir(), "leakcheck-*")); len(left) != 0 {
		t.Fatalf("clones left behind: %v", left)
	}
}

func TestGitHubTargets(t *testing.T) {
	fakeGitHub(t)
	for _, bad := range []string{"", "--upload-pack=x/y", "sam/--x", "sam/..", "a b/c", "@me/x", "sam/app;id"} {
		if _, err := GitHub(bad, Options{}, func(string) {}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if _, err := GitHub("sam/none", Options{}, func(string) {}); err == nil {
		t.Error("a missing repository must be an error, not clean")
	}
}

func TestGitHubAccountReportsWhatItCouldNotScan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in gh is a shell script")
	}
	hub, repo := fakeGitHub(t), initRepo(t)
	writeFile(t, repo, "a.js", line(40))
	commitAll(t, repo, "one")
	publish(t, hub, "sam/one", repo)
	publish(t, hub, "sam/two", repo)
	bin := t.TempDir()
	gh := "#!/bin/sh\n[ \"$1\" = repo ] || exit 1\necho '[{\"nameWithOwner\":\"sam/one\"},{\"nameWithOwner\":\"sam/gone\"},{\"nameWithOwner\":\"sam/two\"}]'\n"
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(gh), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	r, err := GitHub("@me", Options{}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	// One key in two repositories is one key.
	if p := paths(r); len(p) != 2 || p[0] != "sam/one/a.js" || p[1] != "sam/two/a.js" || r.Summary.Keys != 1 || r.Summary.Files != 2 {
		t.Errorf("paths = %v summary = %+v", p, r.Summary)
	}
	if len(r.Repositories) != 2 || len(r.RepoErrors) != 1 || !strings.HasPrefix(r.RepoErrors[0], "sam/gone: ") {
		t.Errorf("repositories = %v errors = %v", r.Repositories, r.RepoErrors)
	}
}
