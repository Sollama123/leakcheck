package scan

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// testSecret builds a deterministic fake secret. Tests never contain a full
// key literal, so the repository itself stays clean under secret scanners.
func testSecret(prefix string, n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	x := uint32(0x1234567) ^ uint32(len(prefix))*2654435761 ^ uint32(n)*40503
	if x == 0 {
		x = 1
	}
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = alphabet[x%uint32(len(alphabet))]
	}
	return prefix + string(b)
}

const testEnvValue = "v7kNf92Aq3mZp8Lx4Rt6Wy2Bc"

func initRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	// Isolate tests from the machine's git configuration (hooks, signing, ...).
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	gitTest(t, dir, "init", "-q")
	gitTest(t, dir, "config", "user.email", "leakcheck@example.invalid")
	gitTest(t, dir, "config", "user.name", "leakcheck test")
	gitTest(t, dir, "config", "commit.gpgsign", "false")
	return dir
}

func gitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func commitAll(t *testing.T, dir, msg string) string {
	t.Helper()
	gitTest(t, dir, "add", "-A")
	gitTest(t, dir, "commit", "-q", "--no-verify", "-m", msg)
	return gitTest(t, dir, "rev-parse", "HEAD")
}

func mustScan(t *testing.T, opts Options) *Report {
	t.Helper()
	r, err := Run(opts)
	if err != nil {
		t.Fatalf("Run(%+v): %v", opts, err)
	}
	return r
}

func bySource(findings []Finding, source string) []Finding {
	var out []Finding
	for _, f := range findings {
		if f.Source == source {
			out = append(out, f)
		}
	}
	return out
}

func TestTreeScanTempDirNotGit(t *testing.T) {
	dir := t.TempDir()
	orKey := testSecret("sk-or-v1-", 40)
	writeFile(t, dir, "a.js", "const key = \""+orKey+"\";\n")
	writeFile(t, dir, "clean.txt", "just some text\n")
	writeFile(t, dir, "sub/clean.py", "print('hello')\n")
	writeFile(t, dir, ".env", "JWT_SECRET="+testEnvValue+"\n")
	writeFile(t, dir, "binary.bin", "\x00\x01\x02"+orKey+"\n")
	writeFile(t, dir, "big.txt", strings.Repeat("a", (2<<20)+10))

	r := mustScan(t, Options{Path: dir})

	if r.Repository {
		t.Fatal("temp dir should not be reported as a git repository")
	}
	if r.Mode != "tree" {
		t.Fatalf("mode = %q, want tree", r.Mode)
	}
	if r.FilesScanned != 4 {
		t.Fatalf("FilesScanned = %d, want 4 (a.js, clean.txt, sub/clean.py, .env)", r.FilesScanned)
	}
	if r.Skipped.Binary != 1 || r.Skipped.Large != 1 {
		t.Fatalf("skipped = %+v, want 1 binary and 1 large", r.Skipped)
	}
	if len(r.Findings) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(r.Findings), r.Findings)
	}
	found := map[string]Finding{}
	for _, f := range r.Findings {
		found[f.Pattern] = f
		if strings.Contains(f.Masked+f.Context, orKey) {
			t.Fatalf("finding leaks the raw key: %+v", f)
		}
	}
	or, ok := found["openrouter"]
	if !ok {
		t.Fatalf("missing openrouter finding: %+v", r.Findings)
	}
	if or.Source != "tree" || or.Path != "a.js" || or.Line != 1 {
		t.Fatalf("openrouter location = %s %s:%d", or.Source, or.Path, or.Line)
	}
	if or.RevokeURL != "https://openrouter.ai/settings/keys" {
		t.Fatalf("revoke URL = %q", or.RevokeURL)
	}
	if !strings.HasPrefix(or.Masked, "sk-or-v1") || !strings.HasSuffix(or.Masked, orKey[len(orKey)-4:]) {
		t.Fatalf("masked = %q", or.Masked)
	}
	if or.Context != "const key = \""+or.Masked+"\";" {
		t.Fatalf("context = %q", or.Context)
	}
	envFinding, ok := found["env-high-entropy"]
	if !ok {
		t.Fatalf("missing env-high-entropy finding: %+v", r.Findings)
	}
	if envFinding.Path != ".env" || envFinding.Line != 1 || envFinding.Severity != "possible" {
		t.Fatalf("env finding = %+v", envFinding)
	}
	if r.Summary.Keys != 2 || r.Summary.Files != 2 {
		t.Fatalf("summary = %+v", r.Summary)
	}
	wantPrefix := "2 keys in 2 files. If any of these was ever pushed or shared, treat it as leaked: revoke it, then rotate."
	if r.Summary.Verdict != wantPrefix {
		t.Fatalf("verdict = %q", r.Summary.Verdict)
	}
}

func TestTreeScanGitRepoSkipsIgnoredUntracked(t *testing.T) {
	repo := initRepo(t)
	writeFile(t, repo, ".gitignore", "ignored.js\n")
	commitAll(t, repo, "ignore list")
	writeFile(t, repo, "ignored.js", "const k = \""+testSecret("sk-or-v1-", 40)+"\";\n")
	writeFile(t, repo, "untracked.js", "const k = \""+testSecret("sk-or-v1-", 41)+"\";\n")
	writeFile(t, repo, "tracked.js", "const k = \""+testSecret("sk-or-v1-", 42)+"\";\n")
	gitTest(t, repo, "add", "tracked.js")
	gitTest(t, repo, "commit", "-q", "--no-verify", "-m", "tracked key")

	r := mustScan(t, Options{Path: repo, NoHistory: true})
	if !r.Repository || r.Mode != "tree" {
		t.Fatalf("repo=%v mode=%q", r.Repository, r.Mode)
	}
	paths := map[string]bool{}
	for _, f := range r.Findings {
		paths[f.Path] = true
	}
	if len(paths) != 2 || !paths["tracked.js"] || !paths["untracked.js"] {
		t.Fatalf("tree findings paths = %v, want tracked.js and untracked.js (ignored.js must be excluded)", paths)
	}
}

func TestStagedScanSeesOnlyAddedStagedLines(t *testing.T) {
	repo := initRepo(t)
	writeFile(t, repo, "app.js", "line1\nline2\nline3\n")
	writeFile(t, repo, "ignored.js", "clean\n")
	commitAll(t, repo, "base")

	// Staged modification: a key added on new line 4 (with no context lines).
	stagedKey := testSecret("sk-ant-", 40)
	writeFile(t, repo, "app.js", "line1\nline2\nline3\nconst k = \""+stagedKey+"\";\n")
	// Staged new file with a key.
	writeFile(t, repo, "newfile.js", "export const t = \""+testSecret("AIza", 35)+"\";\n")
	// Staged deletion of a secret line must NOT be a finding.
	writeFile(t, repo, "removed.js", "ok\n")
	gitTest(t, repo, "add", "app.js", "newfile.js", "removed.js")
	writeFile(t, repo, "removed.js", "const old = \""+testSecret("sk-or-v1-", 44)+"\";\nok\n")
	gitTest(t, repo, "add", "removed.js")
	writeFile(t, repo, "removed.js", "ok\n")
	gitTest(t, repo, "add", "removed.js")
	// Unstaged working-tree change must be ignored in --staged mode.
	writeFile(t, repo, "unstaged.js", "const k = \""+testSecret("sk-or-v1-", 45)+"\";\n")

	r := mustScan(t, Options{Path: repo, Staged: true})
	if r.Mode != "staged" {
		t.Fatalf("mode = %q, want staged", r.Mode)
	}
	if len(r.Findings) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(r.Findings), r.Findings)
	}
	for _, f := range r.Findings {
		if f.Source != "staged" {
			t.Fatalf("source = %q, want staged", f.Source)
		}
		if f.Commit != "" || f.Date != "" {
			t.Fatalf("staged finding should have no commit/date: %+v", f)
		}
		switch f.Path {
		case "app.js":
			if f.Line != 4 || f.Pattern != "anthropic" {
				t.Fatalf("app.js finding = line %d %s, want line 4 anthropic", f.Line, f.Pattern)
			}
		case "newfile.js":
			if f.Line != 1 || f.Pattern != "google" {
				t.Fatalf("newfile.js finding = line %d %s, want line 1 google", f.Line, f.Pattern)
			}
		default:
			t.Fatalf("unexpected staged path %q", f.Path)
		}
	}
	if r.FilesScanned != 3 {
		t.Fatalf("FilesScanned = %d, want 3 staged files touched", r.FilesScanned)
	}

	// Staging only the deletion of a key must leave nothing to block.
	repo2 := initRepo(t)
	writeFile(t, repo2, "x.js", "const k = \""+testSecret("sk-or-v1-", 40)+"\";\n")
	commitAll(t, repo2, "with key")
	writeFile(t, repo2, "x.js", "clean\n")
	gitTest(t, repo2, "add", "x.js")
	clean := mustScan(t, Options{Path: repo2, Staged: true})
	if len(clean.Findings) != 0 {
		t.Fatalf("staged deletion produced findings: %+v", clean.Findings)
	}
	if clean.Summary.Verdict != "0 keys in 0 files. Nothing to revoke." {
		t.Fatalf("verdict = %q", clean.Summary.Verdict)
	}
}

func TestStagedOutsideGitIsAnError(t *testing.T) {
	dir := t.TempDir()
	if _, err := Run(Options{Path: dir, Staged: true}); err == nil {
		t.Fatal("want an error for --staged outside a git repository")
	} else if !strings.Contains(err.Error(), "not a git repository") {
		t.Fatalf("error = %v, want 'not a git repository'", err)
	}
}

func TestHistoryFindsKeyDeletedInLaterCommit(t *testing.T) {
	repo := initRepo(t)
	writeFile(t, repo, "config.js", "export default {};\n")
	commitAll(t, repo, "initial")

	oldKey := testSecret("sk-proj-", 48)
	writeFile(t, repo, "config.js", "// settings\nexport const key = \""+oldKey+"\";\n")
	keyCommit := commitAll(t, repo, "add key")

	writeFile(t, repo, "config.js", "export default { apiKey: process.env.OPENAI_API_KEY };\n")
	cleanCommit := commitAll(t, repo, "remove key")

	r := mustScan(t, Options{Path: repo})

	if r.Mode != "tree+history" {
		t.Fatalf("mode = %q", r.Mode)
	}
	if r.CommitsScanned != 3 || r.HistoryTruncated {
		t.Fatalf("commits scanned = %d truncated = %v, want 3 and false", r.CommitsScanned, r.HistoryTruncated)
	}
	if tree := bySource(r.Findings, "tree"); len(tree) != 0 {
		t.Fatalf("working tree should be clean, got %+v", tree)
	}
	hist := bySource(r.Findings, "history")
	if len(hist) != 1 {
		t.Fatalf("history findings = %d, want 1: %+v", len(hist), r.Findings)
	}
	f := hist[0]
	if f.Commit != keyCommit {
		t.Fatalf("commit = %q, want the commit that added the key %q (not %q)", f.Commit, keyCommit, cleanCommit)
	}
	if f.Path != "config.js" || f.Line != 2 {
		t.Fatalf("location = %s:%d, want config.js:2", f.Path, f.Line)
	}
	if f.Pattern != "openai" || f.Severity != "critical" {
		t.Fatalf("pattern = %s severity = %s", f.Pattern, f.Severity)
	}
	if f.Date == "" {
		t.Fatal("history finding has no date")
	}
	if strings.Contains(f.Masked+f.Context, oldKey) {
		t.Fatalf("history finding leaks raw key: %+v", f)
	}
	if f.Context != "export const key = \""+f.Masked+"\";" {
		t.Fatalf("context = %q", f.Context)
	}
	if r.Summary.Keys != 1 || r.Summary.Files != 1 {
		t.Fatalf("summary = %+v, want 1 key in 1 file (even though only in history)", r.Summary)
	}
	want := "1 key in 1 file. If any of these was ever pushed or shared, treat it as leaked: revoke it, then rotate."
	if r.Summary.Verdict != want {
		t.Fatalf("verdict = %q, want %q", r.Summary.Verdict, want)
	}

	noHist := mustScan(t, Options{Path: repo, NoHistory: true})
	if len(noHist.Findings) != 0 {
		t.Fatalf("--no-history still found %+v", noHist.Findings)
	}
}

func TestHistoryAddedLineStartingWithPlusPlusIsContent(t *testing.T) {
	repo := initRepo(t)
	key := testSecret("sk-or-v1-", 44)
	writeFile(t, repo, "weird.txt", "first line\n+++ not a diff header "+key+"\nlast line\n")
	sha := commitAll(t, repo, "line starting with plus plus")

	r := mustScan(t, Options{Path: repo, NoHistory: true})
	if len(r.Findings) != 1 {
		t.Fatalf("tree findings = %d, want 1", len(r.Findings))
	}

	hist := bySource(mustScan(t, Options{Path: repo}).Findings, "history")
	if len(hist) != 1 {
		t.Fatalf("history findings = %d, want 1: %+v", len(hist), hist)
	}
	if hist[0].Path != "weird.txt" || hist[0].Line != 2 || hist[0].Commit != sha {
		t.Fatalf("history finding = %s:%d @ %s", hist[0].Path, hist[0].Line, hist[0].Commit)
	}
}

func TestHistoryPathWithSpacesAndUnicode(t *testing.T) {
	repo := initRepo(t)
	writeFile(t, repo, "my dir/my key.js", "const k = \""+testSecret("sk-or-v1-", 46)+"\";\n")
	writeFile(t, repo, "üni/config.js", "const k = \""+testSecret("sk-or-v1-", 47)+"\";\n")
	commitAll(t, repo, "odd paths")

	hist := bySource(mustScan(t, Options{Path: repo}).Findings, "history")
	got := map[string]bool{}
	for _, f := range hist {
		got[f.Path] = true
	}
	for _, want := range []string{"my dir/my key.js", "üni/config.js"} {
		if !got[want] {
			t.Errorf("history paths %v missing %q", got, want)
		}
	}
	tree := bySource(mustScan(t, Options{Path: repo, NoHistory: true}).Findings, "tree")
	if len(tree) != 2 {
		t.Fatalf("tree findings = %d, want 2", len(tree))
	}
}

func TestSubdirScanReportsRelativePaths(t *testing.T) {
	repo := initRepo(t)
	writeFile(t, repo, "outside.js", "const k = \""+testSecret("sk-or-v1-", 48)+"\";\n")
	writeFile(t, repo, "sub/config.js", "const k = \""+testSecret("sk-or-v1-", 49)+"\";\n")
	commitAll(t, repo, "two files")

	r := mustScan(t, Options{Path: filepath.Join(repo, "sub")})
	if len(r.Findings) != 2 {
		t.Fatalf("findings = %d, want 2 (tree + history): %+v", len(r.Findings), r.Findings)
	}
	for _, f := range r.Findings {
		if f.Path != "config.js" {
			t.Errorf("source %s: path = %q, want config.js relative to scan root", f.Source, f.Path)
		}
	}
	if r.FilesScanned != 1 || r.CommitsScanned != 1 {
		t.Fatalf("files=%d commits=%d, want 1 and 1", r.FilesScanned, r.CommitsScanned)
	}
}

func TestIgnoreFileAndInlineAllow(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".leakcheckignore", "# comment\n\nignored.js\nbuild/\nlogs/**\n!logs/keep.js\n")
	key := testSecret("sk-or-v1-", 50)
	writeFile(t, dir, "ignored.js", "const k = \""+key+"\";\n")
	writeFile(t, dir, "build/out.js", "const k = \""+key+"\";\n")
	writeFile(t, dir, "logs/a.js", "const k = \""+key+"\";\n")
	writeFile(t, dir, "logs/keep.js", "const k = \""+key+"\";\n")
	writeFile(t, dir, "allowed.js", "const k = \""+key+"\"; // leakcheck:allow\n")
	writeFile(t, dir, "allowed2.js", "const k = \""+key+"\"; // leakcheck: allow\n")
	writeFile(t, dir, "real.js", "const k = \""+key+"\";\n")

	r := mustScan(t, Options{Path: dir})
	if len(r.Findings) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(r.Findings), r.Findings)
	}
	for _, f := range r.Findings {
		if f.Path != "logs/keep.js" && f.Path != "real.js" {
			t.Errorf("unexpected finding path %q (ignore/allow failed)", f.Path)
		}
	}
}

func TestIgnoreAndAllowApplyToHistory(t *testing.T) {
	repo := initRepo(t)
	writeFile(t, repo, ".leakcheckignore", "generated/\n")
	commitAll(t, repo, "ignore list")
	key := testSecret("sk-or-v1-", 51)
	writeFile(t, repo, "generated/bundle.js", "const k = \""+key+"\";\n")
	writeFile(t, repo, "allowed.js", "const k = \""+key+"\"; // leakcheck:allow\n")
	commitAll(t, repo, "generated + allowed")

	r := mustScan(t, Options{Path: repo})
	if len(r.Findings) != 0 {
		t.Fatalf("ignored/allowed history should be clean, got %+v", r.Findings)
	}
	// Without the ignore file the same history would be caught.
	if err := os.Remove(filepath.Join(repo, ".leakcheckignore")); err != nil {
		t.Fatal(err)
	}
	r = mustScan(t, Options{Path: repo})
	if got := bySource(r.Findings, "history"); len(got) != 1 || got[0].Path != "generated/bundle.js" {
		t.Fatalf("history findings without ignore = %+v, want 1 for generated/bundle.js", got)
	}
}

func TestEnvRuleStaysQuietOutsideEnvFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "config.js", "const OPENAI_API_KEY = \""+testEnvValue+"\";\n")
	writeFile(t, dir, "notes.md", "API_KEY="+testEnvValue+"\n")
	r := mustScan(t, Options{Path: dir})
	if len(r.Findings) != 0 {
		t.Fatalf("env-style rule flagged non-env files: %+v", r.Findings)
	}
}

func TestContextRedactsNeighbouringSecretsAndWindowsLongLines(t *testing.T) {
	dir := t.TempDir()
	first := testSecret("sk-or-v1-", 40)
	second := testSecret("ghp_", 36)
	long := strings.Repeat("x", 200)
	line := long + " a=\"" + first + "\" b=\"" + second + "\" " + long
	writeFile(t, dir, "both.js", line+"\n")

	r := mustScan(t, Options{Path: dir})
	if len(r.Findings) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(r.Findings), r.Findings)
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Context, first) || strings.Contains(f.Context, second) {
			t.Fatalf("context leaks a raw secret: %q", f.Context)
		}
		if !strings.Contains(f.Context, first[:8]+"…") || !strings.Contains(f.Context, second[:8]+"…") {
			t.Fatalf("context should show both masked secrets: %q", f.Context)
		}
		if !strings.HasPrefix(f.Context, "…") || !strings.HasSuffix(f.Context, "…") {
			t.Fatalf("long line context should be windowed with ellipses: %q", f.Context)
		}
		if n := len([]rune(f.Context)); n > 150 {
			t.Fatalf("context too long (%d runes): %q", n, f.Context)
		}
	}
	// Each finding's window is centred on its own masked secret, so the two
	// contexts may differ, but both must keep every secret redacted.
	if r.Findings[0].Path != "both.js" || r.Findings[1].Path != "both.js" {
		t.Fatalf("unexpected paths: %s, %s", r.Findings[0].Path, r.Findings[1].Path)
	}
}

func TestHistoryTruncationCaps(t *testing.T) {
	repo := initRepo(t)
	for i, name := range []string{"a.js", "b.js", "c.js"} {
		writeFile(t, repo, name, "const k = \""+testSecret("sk-or-v1-", 52+i)+"\";\n")
		commitAll(t, repo, "key "+name)
	}

	r := mustScan(t, Options{Path: repo, MaxHistoryCommits: 1})
	if !r.HistoryTruncated {
		t.Fatal("HistoryTruncated = false with MaxHistoryCommits=1")
	}
	if r.CommitsScanned != 1 {
		t.Fatalf("CommitsScanned = %d, want 1", r.CommitsScanned)
	}
	hist := bySource(r.Findings, "history")
	if len(hist) != 1 || hist[0].Path != "c.js" {
		t.Fatalf("history findings with cap 1 = %+v, want only newest c.js", hist)
	}

	small := mustScan(t, Options{Path: repo, MaxHistoryBytes: 512})
	if !small.HistoryTruncated {
		t.Fatal("HistoryTruncated = false with MaxHistoryBytes=512")
	}
}

func TestRunRejectsMissingAndNonDirectoryPaths(t *testing.T) {
	dir := t.TempDir()
	if _, err := Run(Options{Path: filepath.Join(dir, "nope")}); err == nil {
		t.Fatal("want error for missing path")
	}
	writeFile(t, dir, "file.txt", "hi")
	if _, err := Run(Options{Path: filepath.Join(dir, "file.txt")}); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("error = %v, want not a directory", err)
	}
}

func TestCleanRepoSummary(t *testing.T) {
	repo := initRepo(t)
	writeFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
	commitAll(t, repo, "clean")
	r := mustScan(t, Options{Path: repo})
	if r.Findings == nil || len(r.Findings) != 0 {
		t.Fatalf("findings = %#v, want non-nil empty slice", r.Findings)
	}
	if r.Summary.Keys != 0 || r.Summary.Files != 0 {
		t.Fatalf("summary = %+v", r.Summary)
	}
	if r.Summary.Verdict != "0 keys in 0 files. Nothing to revoke." {
		t.Fatalf("verdict = %q", r.Summary.Verdict)
	}
	if r.Mode != "tree+history" || r.CommitsScanned != 1 {
		t.Fatalf("mode=%q commits=%d", r.Mode, r.CommitsScanned)
	}
}

func TestIgnoreMatcherGlobs(t *testing.T) {
	il, err := loadIgnore(writeTemp(t, ".leakcheckignore", strings.Join([]string{
		"# comment",
		"",
		"node_modules/",
		"*.env",
		"secrets/**",
		"/top.txt",
		"a?c.txt",
		"[ab].js",
		"logs/",
		"!logs/keep.js",
	}, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		path string
		want bool
	}{
		{"node_modules/pkg/index.js", true},
		{"deep/node_modules/x.js", true},
		{"a/.env", true},
		{"x.env", true},
		{"x.env.bak", false},
		{"env.txt", false},
		{"secrets/a.txt", true},
		{"secrets/deep/b.txt", true},
		{"notsecrets/a.txt", false},
		{"top.txt", true},
		{"sub/top.txt", false},
		{"abc.txt", true},
		{"abbc.txt", false},
		{"a.js", true},
		{"b.js", true},
		{"c.js", false},
		{"logs/a.js", true},
		{"logs/keep.js", false},
		{"src/logs/a.js", true},
	}
	for _, tc := range cases {
		if got := il.Match(tc.path); got != tc.want {
			t.Errorf("Match(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestIgnoreFileToleratesOddLines(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".leakcheckignore", "! \n[unterminated\n")
	// "!" alone is skipped; an unterminated class is treated literally by our
	// glob compiler, so the load itself must not fail.
	if _, err := Run(Options{Path: dir}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseDiffPathAndHunkStart(t *testing.T) {
	pathCases := map[string]string{
		"b/simple.txt":          "simple.txt",
		"b/my dir/sp ace.txt\t": "my dir/sp ace.txt",
		`"b/quo\"te.txt"`:       `quo"te.txt`,
		`"b/tab\tname.txt"`:     "tab\tname.txt",
		`"b/üni.txt"`:           "üni.txt",
		"b/üni.txt":             "üni.txt",
		"/dev/null":             "",
		`"a/dev/null"`:          "a/dev/null",
	}
	for in, want := range pathCases {
		if got := parseDiffPath(in); got != want {
			t.Errorf("parseDiffPath(%q) = %q, want %q", in, got, want)
		}
	}

	hunks := []struct {
		in   string
		want int
		ok   bool
	}{
		{"@@ -1 +1 @@", 1, true},
		{"@@ -1,2 +1,3 @@", 1, true},
		{"@@ -10,0 +11,2 @@ function main()", 11, true},
		{"@@ -0,0 +1,57 @@", 1, true},
		{"@@ bad @@", 0, false},
		{"not a hunk", 0, false},
		{"@@ -1,2 +0,0 @@", 0, true},
	}
	for _, tc := range hunks {
		got, ok := parseHunkStart(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseHunkStart(%q) = (%d, %v), want (%d, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestPatchHandlerTracksStateAcrossHunks(t *testing.T) {
	type emitted struct {
		commit, date, path string
		line               int
		text               string
	}
	var got []emitted
	h := &patchHandler{}
	h.onLine = func(commit, date, path string, lineNo int, text string) {
		got = append(got, emitted{commit, date, path, lineNo, text})
	}
	stream := "\x1eabc123\x1f2026-01-02T03:04:05Z\n" +
		"\n" +
		"diff --git a/one.js b/one.js\n" +
		"index 111..222 100644\n" +
		"--- a/one.js\n" +
		"+++ b/one.js\n" +
		"@@ -3,0 +4,2 @@\n" +
		"+added line four\n" +
		"++++ content that looks like a header\n" +
		"@@ -9 +11 @@\n" +
		"-removed\n" +
		"+added at eleven\n" +
		"\\ No newline at end of file\n" +
		"diff --git a/two.txt b/two.txt\n" +
		"new file mode 100644\n" +
		"--- /dev/null\n" +
		"+++ b/two.txt\n" +
		"@@ -0,0 +1 @@\n" +
		"+hello\n" +
		"diff --git a/gone.txt b/gone.txt\n" +
		"deleted file mode 100644\n" +
		"--- a/gone.txt\n" +
		"+++ /dev/null\n" +
		"@@ -1 +0,0 @@\n" +
		"-gone\n"
	for _, line := range strings.Split(strings.TrimSuffix(stream, "\n"), "\n") {
		h.feed([]byte(line + "\n"))
	}
	want := []emitted{
		{"abc123", "2026-01-02T03:04:05Z", "one.js", 4, "added line four"},
		{"abc123", "2026-01-02T03:04:05Z", "one.js", 5, "+++ content that looks like a header"},
		{"abc123", "2026-01-02T03:04:05Z", "one.js", 11, "added at eleven"},
		{"abc123", "2026-01-02T03:04:05Z", "two.txt", 1, "hello"},
	}
	if len(got) != len(want) {
		t.Fatalf("emitted %d lines, want %d:\n%+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestLongLineReaderHandlesLongAndUnterminatedLines(t *testing.T) {
	input := "short\n" + strings.Repeat("x", 300) + "\nlast-without-newline"
	lr := newLongLineReader(strings.NewReader(input), 100)
	var got []string
	for {
		line, complete, err := lr.next()
		if err != nil {
			break
		}
		if complete {
			got = append(got, strings.TrimSuffix(string(line), "\n"))
		} else {
			got = append(got, "<too long>")
		}
	}
	want := []string{"short", "<too long>", "last-without-newline"}
	if len(got) != len(want) {
		t.Fatalf("got %d lines %v, want %d", len(got), got, len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d = %q, want %q", i, got[i], want[i])
		}
	}
}
