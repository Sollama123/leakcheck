package scan

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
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
	gitTest(t, src, "clone", "-q", "--depth=1", "file://"+src, dst)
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
