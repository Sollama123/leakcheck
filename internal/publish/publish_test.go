package publish

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// publishTestSecret builds a deterministic fake key at run time, so the test
// source itself never contains a complete secret literal.
func publishTestSecret(prefix string, n int) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	x := uint32(0x51ed270b) ^ uint32(len(prefix))*40503 ^ uint32(n)*2654435761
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

func initPublishRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	publishGit(t, dir, "init", "-q")
	publishGit(t, dir, "config", "user.email", "12345+dev@users.noreply.github.com")
	publishGit(t, dir, "config", "user.name", "publish test")
	publishGit(t, dir, "config", "commit.gpgsign", "false")
	return dir
}

func publishGitEnv(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func publishGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return publishGitEnv(t, dir, nil, args...)
}

func writeTestFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func addCleanProject(t *testing.T, dir string) {
	t.Helper()
	writeTestFile(t, dir, "README.md", "# demo\n\nA demo project.\n")
	writeTestFile(t, dir, "LICENSE", "MIT\n")
	writeTestFile(t, dir, ".gitignore", ".build/\n")
	writeTestFile(t, dir, "Sources/app.swift", "print(\"hello\")\n")
	publishGit(t, dir, "add", "-A")
	publishGit(t, dir, "commit", "-q", "-m", "initial")
}

func checkByTitle(t *testing.T, res *Result, title string) Check {
	t.Helper()
	for _, c := range res.Checks {
		if c.Title == title {
			return c
		}
	}
	t.Fatalf("no check titled %q", title)
	return Check{}
}

func TestCleanRepoIsReady(t *testing.T) {
	dir := initPublishRepo(t)
	addCleanProject(t, dir)

	res, err := Run(dir)
	if err != nil {
		t.Fatal(err)
	}
	if res.Failed() != 0 {
		t.Fatalf("Failed() = %d\n%+v", res.Failed(), res.Checks)
	}
	if res.Commits != 1 {
		t.Errorf("Commits = %d, want 1", res.Commits)
	}
	want := []string{"secrets", "author emails", "home paths", "large files", "junk files", "project files"}
	if len(res.Checks) != len(want) {
		t.Fatalf("got %d checks, want %d", len(res.Checks), len(want))
	}
	for i, title := range want {
		if res.Checks[i].Title != title || !res.Checks[i].Passed || res.Checks[i].Summary == "" {
			t.Errorf("check %d = %+v, want pass titled %q", i, res.Checks[i], title)
		}
	}
	if c := checkByTitle(t, res, "author emails"); !strings.Contains(c.Summary, "noreply") {
		t.Errorf("author emails summary = %q", c.Summary)
	}
}

func TestPersonalEmailsFlagged(t *testing.T) {
	dir := initPublishRepo(t)
	addCleanProject(t, dir)

	publishGit(t, dir, "config", "user.email", "dev@example.com")
	writeTestFile(t, dir, "notes.txt", "more\n")
	publishGit(t, dir, "add", "-A")
	publishGit(t, dir, "commit", "-q", "-m", "second")

	// Author stays noreply; only the committer address is personal.
	publishGit(t, dir, "config", "user.email", "12345+dev@users.noreply.github.com")
	publishGitEnv(t, dir, []string{"GIT_COMMITTER_EMAIL=other@example.org"}, "commit", "-q", "--allow-empty", "-m", "third")

	res, err := Run(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := checkByTitle(t, res, "author emails")
	if c.Passed {
		t.Fatalf("personal emails passed: %+v", c)
	}
	if c.Summary != "2 personal addresses in history" {
		t.Errorf("summary = %q", c.Summary)
	}
	joined := strings.Join(c.Items, "\n")
	for _, want := range []string{"dev@example.com  (1 commit)", "other@example.org  (1 commit)"} {
		if !strings.Contains(joined, want) {
			t.Errorf("items missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "noreply") {
		t.Errorf("noreply address was reported:\n%s", joined)
	}
}

func TestHomePathsFlaggedButPlaceholdersIgnored(t *testing.T) {
	dir := initPublishRepo(t)
	addCleanProject(t, dir)
	home := "/Users/" + "ci-builder-xyz"
	writeTestFile(t, dir, "docs/setup.md", "stored in "+home+"/Library/App\n"+
		"/Users/runner/work is a placeholder\n/home/user/project is a placeholder\n")
	writeTestFile(t, dir, "src/config.go", "package cfg\n\nconst dir = \""+home+"/data\"\n")
	publishGit(t, dir, "add", "-A")
	publishGit(t, dir, "commit", "-q", "-m", "docs")

	res, err := Run(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := checkByTitle(t, res, "home paths")
	if c.Passed {
		t.Fatalf("home paths passed: %+v", c)
	}
	want := []string{"docs/setup.md:1  " + home, "src/config.go:3  " + home}
	if strings.Join(c.Items, "\n") != strings.Join(want, "\n") {
		t.Fatalf("items = %q, want %q", c.Items, want)
	}
	if c.Summary != "2 home-folder paths" {
		t.Errorf("summary = %q", c.Summary)
	}
}

func TestLargeBlobReportedEvenAfterDeletion(t *testing.T) {
	dir := initPublishRepo(t)
	addCleanProject(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "data.bin"), make([]byte, 11<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	publishGit(t, dir, "add", "data.bin")
	publishGit(t, dir, "commit", "-q", "-m", "add big file")
	publishGit(t, dir, "rm", "-q", "data.bin")
	publishGit(t, dir, "commit", "-q", "-m", "remove big file")

	res, err := Run(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := checkByTitle(t, res, "large files")
	if c.Passed {
		t.Fatalf("large files passed: %+v", c)
	}
	if len(c.Items) != 1 || c.Items[0] != "data.bin  (11.0 MB)" {
		t.Fatalf("items = %q", c.Items)
	}
}

func TestJunkTrackedAndMissingProjectFiles(t *testing.T) {
	dir := initPublishRepo(t)
	writeTestFile(t, dir, ".DS_Store", "junk")
	writeTestFile(t, dir, "draft.md~", "backup")
	writeTestFile(t, dir, "main.go", "package main\n\nfunc main() {}\n")
	publishGit(t, dir, "add", "-A")
	publishGit(t, dir, "commit", "-q", "-m", "initial")

	res, err := Run(dir)
	if err != nil {
		t.Fatal(err)
	}
	junk := checkByTitle(t, res, "junk files")
	if junk.Passed {
		t.Fatalf("junk files passed: %+v", junk)
	}
	if want := []string{".DS_Store", "draft.md~"}; strings.Join(junk.Items, "\n") != strings.Join(want, "\n") {
		t.Errorf("junk items = %q, want %q", junk.Items, want)
	}
	proj := checkByTitle(t, res, "project files")
	if proj.Passed {
		t.Fatalf("project files passed: %+v", proj)
	}
	joined := strings.Join(proj.Items, "\n")
	for _, want := range []string{"No README", "No LICENSE", "No .gitignore"} {
		if !strings.Contains(joined, want) {
			t.Errorf("project items missing %q:\n%s", want, joined)
		}
	}
}

func TestLeakedSecretFlaggedAndMasked(t *testing.T) {
	dir := initPublishRepo(t)
	addCleanProject(t, dir)
	key := publishTestSecret("AKIA", 16)
	writeTestFile(t, dir, "src/upload.go", "package upload\n\nconst key = \""+key+"\"\n")
	publishGit(t, dir, "add", "-A")
	publishGit(t, dir, "commit", "-q", "-m", "add uploader")

	res, err := Run(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := checkByTitle(t, res, "secrets")
	if c.Passed {
		t.Fatalf("secrets passed: %+v", c)
	}
	joined := strings.Join(c.Items, "\n")
	if !strings.Contains(joined, "src/upload.go:3") {
		t.Errorf("secret finding missing path:\n%s", joined)
	}
	if strings.Contains(joined, key) {
		t.Fatalf("raw secret was printed:\n%s", joined)
	}
}

func TestNonRepoIsAnError(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	dir := t.TempDir()
	if _, err := Run(dir); err == nil {
		t.Fatal("Run succeeded outside a git repository")
	}
	file := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(file); err == nil {
		t.Fatal("Run succeeded on a file")
	}
}
