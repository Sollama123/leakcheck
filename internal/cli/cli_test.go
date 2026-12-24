package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/macshed/leakcheck/internal/patterns"
	"github.com/macshed/leakcheck/internal/scan"
)

func cliTestSecret(prefix string, n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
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

func runCLI(args ...string) (code int, stdout, stderr string) { return runCLIWith("", args...) }

func runCLIWith(stdin string, args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = Run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func initRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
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

func commitAll(t *testing.T, dir, msg string) {
	t.Helper()
	gitTest(t, dir, "add", "-A")
	gitTest(t, dir, "commit", "-q", "--no-verify", "-m", msg)
}

func TestPatternsFlagListsTable(t *testing.T) {
	code, out, errOut := runCLI("--patterns")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	for _, p := range patterns.Table {
		if !strings.Contains(out, p.ID) {
			t.Errorf("--patterns missing %q", p.ID)
		}
	}
	if !strings.Contains(out, "openrouter") || !strings.Contains(out, "https://openrouter.ai/settings/keys") {
		t.Errorf("--patterns missing openrouter entry:\n%s", out)
	}
	if errOut != "" {
		t.Errorf("unexpected stderr: %q", errOut)
	}
}

func TestHelpFlag(t *testing.T) {
	for _, flag := range []string{"-h", "--help"} {
		code, out, _ := runCLI(flag)
		if code != 0 {
			t.Fatalf("%s exit = %d, want 0", flag, code)
		}
		for _, want := range []string{"Usage:", "--staged", "--install-hook", "--sarif", "--html", "--no-color", "--plain", "--interactive", "Exit codes: 0 clean"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s output missing %q", flag, want)
			}
		}
	}
}

func TestBadFlagCombinationsExit2(t *testing.T) {
	dir := t.TempDir()
	cases := [][]string{
		{"--bogus"},
		{"--json", "--sarif", dir},
		{"--json", "--html", dir},
		{dir, "--html", "--sarif"},
		{dir, "--bogus"},
		{"-o", filepath.Join(dir, "r.txt"), dir},
		{"--install-hook", "--uninstall-hook", dir},
		{dir, dir},
		{"--github", "sam/app", dir},
		{"--github", "sam/app", "--staged"},
		{"--github", "sam/app", "--redact"},
		{"--github", "not a repo"},
		{"--interactive", "--json", dir},
		{"--interactive", "--html", dir},
		{"--interactive", "--quiet", dir},
		{"--interactive", "-o", filepath.Join(dir, "r.txt"), dir},
	}
	for _, args := range cases {
		code, _, errOut := runCLI(args...)
		if code != 2 {
			t.Errorf("Run(%q) = %d, want 2 (stderr: %s)", args, code, errOut)
		}
		if errOut == "" {
			t.Errorf("Run(%q) produced no stderr explanation", args)
		}
	}
}

func TestJSONReportExitCodeAndMasking(t *testing.T) {
	dir := t.TempDir()
	rawKey := cliTestSecret("sk-or-v1-", 44)
	writeFile(t, dir, "config.js", "const key = \""+rawKey+"\";\n")

	code, out, errOut := runCLI("--json", dir)
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (stderr: %s)", code, errOut)
	}
	if errOut != "" {
		t.Fatalf("unexpected stderr: %q", errOut)
	}
	if strings.Contains(out, rawKey) {
		t.Fatal("JSON output leaked the raw key")
	}
	var report scan.Report
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\n%s", err, out)
	}
	if report.SchemaVersion != scan.SchemaVersion || report.Tool != "leakcheck" {
		t.Fatalf("report header = %+v", report)
	}
	if report.Mode != "tree" || report.Repository {
		t.Fatalf("mode=%q repository=%v, want tree/false for a plain dir", report.Mode, report.Repository)
	}
	if len(report.Findings) != 1 || report.Findings[0].Pattern != "openrouter" {
		t.Fatalf("findings = %+v", report.Findings)
	}
	if report.Findings[0].Source != "tree" || report.Findings[0].Path != "config.js" || report.Findings[0].Line != 1 {
		t.Fatalf("finding location = %+v", report.Findings[0])
	}
	if report.Summary.Keys != 1 || report.Summary.Files != 1 {
		t.Fatalf("summary = %+v", report.Summary)
	}
	if report.Summary.Verdict != "1 key in 1 file. If any of these was ever pushed or shared, treat it as leaked: revoke it, then rotate." {
		t.Fatalf("verdict = %q", report.Summary.Verdict)
	}

	cleanDir := t.TempDir()
	writeFile(t, cleanDir, "main.go", "package main\n\nfunc main() {}\n")
	code, out, errOut = runCLI("--json", cleanDir)
	if code != 0 {
		t.Fatalf("clean dir exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, `"findings": []`) {
		t.Fatalf("clean JSON should have an empty findings array:\n%s", out)
	}
	if !strings.Contains(out, "0 keys in 0 files. Nothing to revoke.") {
		t.Fatalf("clean JSON missing verdict:\n%s", out)
	}
}

func TestQuietModePrintsNothing(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "config.js", "const key = \""+cliTestSecret("sk-or-v1-", 45)+"\";\n")
	code, out, errOut := runCLI("--quiet", dir)
	if code != 1 || out != "" || errOut != "" {
		t.Fatalf("quiet with findings: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	clean := t.TempDir()
	code, out, errOut = runCLI("--quiet", clean)
	if code != 0 || out != "" || errOut != "" {
		t.Fatalf("quiet clean: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
}

func TestMissingPathIsExit2(t *testing.T) {
	code, out, errOut := runCLI(filepath.Join(t.TempDir(), "does-not-exist"))
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if out != "" {
		t.Errorf("stdout should be empty on error, got %q", out)
	}
	if !strings.Contains(errOut, "leakcheck:") {
		t.Errorf("stderr should be prefixed with leakcheck:, got %q", errOut)
	}
}

func TestStagedOutsideRepoIsExit2(t *testing.T) {
	code, _, errOut := runCLI("--staged", t.TempDir())
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "not a git repository") {
		t.Fatalf("stderr = %q", errOut)
	}
}

func TestInstallHookOutsideRepoIsExit2(t *testing.T) {
	code, _, errOut := runCLI("--install-hook", t.TempDir())
	if code != 2 || errOut == "" {
		t.Fatalf("exit=%d stderr=%q, want 2 and an explanation", code, errOut)
	}
}

func TestHTMLWrittenToFileWhenQuiet(t *testing.T) {
	dir := t.TempDir()
	rawKey := cliTestSecret("sk-or-v1-", 46)
	writeFile(t, dir, "x.js", "const key = \""+rawKey+"\";\n")
	outPath := filepath.Join(t.TempDir(), "report.html")
	code, out, errOut := runCLI("--quiet", dir, "-o", outPath, "--html")
	data, err := os.ReadFile(outPath)
	if code != 1 || out != "" || err != nil {
		t.Fatalf("exit = %d, stdout = %q, stderr = %s, file: %v", code, out, errOut, err)
	}
	if strings.Contains(string(data), rawKey) || !strings.Contains(string(data), "1 leaked key found") {
		t.Fatalf("bad HTML: %s", data)
	}
}

func TestSARIFWrittenToFileWithFlagsAfterPath(t *testing.T) {
	dir := t.TempDir()
	rawKey := cliTestSecret("sk-or-v1-", 46)
	writeFile(t, dir, "x.js", "const key = \""+rawKey+"\";\n")
	outPath := filepath.Join(t.TempDir(), "report.sarif")

	code, out, errOut := runCLI(dir, "--sarif", "--quiet", "-o", outPath)
	if code != 1 || out != "" {
		t.Fatalf("exit = %d, stdout = %q, stderr = %s", code, out, errOut)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("report file not written: %v", err)
	}
	if strings.Contains(string(data), rawKey) || !strings.Contains(string(data), `"ruleId": "openrouter"`) {
		t.Fatalf("bad SARIF: %s", data)
	}
}

func TestVersionFlag(t *testing.T) {
	code, out, _ := runCLI("--version")
	if code != 0 || out != "leakcheck "+scan.Version+"\n" {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestTextOutputDefault(t *testing.T) {
	dir := t.TempDir()
	rawKey := cliTestSecret("ghp_", 36)
	writeFile(t, dir, "deploy.sh", "export GITHUB_TOKEN="+rawKey+"\n")
	code, out, errOut := runCLI(dir)
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (stderr: %s)", code, errOut)
	}
	if strings.Contains(out, rawKey) || strings.Contains(out, "\x1b[") {
		t.Fatalf("text output leaked the key or emitted color to a buffer:\n%s", out)
	}
	for _, want := range []string{
		"CRITICAL  GitHub token", "deploy.sh:1", "ghp_",
		"revoke: https://github.com/settings/tokens", "1 key in 1 file. If any",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q\n%s", want, out)
		}
	}
}

func TestPlainIsAnAliasForNoColor(t *testing.T) {
	dir := t.TempDir()
	rawKey := cliTestSecret("ghp_", 36)
	writeFile(t, dir, "deploy.sh", "export GITHUB_TOKEN="+rawKey+"\n")
	code, plain, errOut := runCLI("--plain", dir)
	if code != 1 {
		t.Fatalf("--plain exit = %d, want 1 (stderr: %s)", code, errOut)
	}
	if strings.Contains(plain, "\x1b") {
		t.Errorf("--plain emitted escape codes:\n%q", plain)
	}
	for _, want := range []string{"CRITICAL  GitHub token", "deploy.sh:1", "revoke: https://github.com/settings/tokens"} {
		if !strings.Contains(plain, want) {
			t.Errorf("--plain output missing %q\n%s", want, plain)
		}
	}
}

func TestInteractiveNeedsTerminal(t *testing.T) {
	dir := t.TempDir()
	rawKey := cliTestSecret("ghp_", 36)
	writeFile(t, dir, "deploy.sh", "export GITHUB_TOKEN="+rawKey+"\n")
	for _, flag := range []string{"--interactive", "-i"} {
		code, _, errOut := runCLI(flag, dir)
		if code != 2 || !strings.Contains(errOut, "needs a terminal") {
			t.Errorf("%s without a terminal: code=%d stderr=%q", flag, code, errOut)
		}
	}
}

func TestInteractiveCleanScanPrintsNormalReport(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.go", "package main\n\nfunc main() {}\n")
	code, out, errOut := runCLI("--interactive", dir)
	if code != 0 {
		t.Fatalf("clean --interactive exit = %d, stderr: %s", code, errOut)
	}
	if !strings.Contains(out, "0 keys in 0 files. Nothing to revoke.") {
		t.Errorf("clean --interactive output = %q", out)
	}
}

// TestHookBlocksCommitEndToEnd builds the real binary and drives a real git
// commit through the installed pre-commit hook.
func TestHookBlocksCommitEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}
	repo := initRepo(t)
	writeFile(t, repo, "clean.txt", "hello\n")
	commitAll(t, repo, "base")

	moduleRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	bin := filepath.Join(binDir, "leakcheck")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	goTool := filepath.Join(runtime.GOROOT(), "bin", "go")
	build := exec.Command(goTool, "build", "-buildvcs=false", "-o", bin, ".")
	build.Dir = moduleRoot
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	runBin := func(dir string, args ...string) (int, string, string) {
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatalf("running %s %v: %v", bin, args, err)
		}
		return code, out.String(), errb.String()
	}

	// Install the hook through the built binary.
	code, out, errOut := runBin(repo, "--install-hook", repo)
	if code != 0 || !strings.Contains(out, "installed pre-commit hook") {
		t.Fatalf("--install-hook: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	hookPath := filepath.Join(repo, ".git", "hooks", "pre-commit")
	if _, err := os.Stat(hookPath); err != nil {
		t.Fatalf("hook not written: %v", err)
	}

	// A staged key must block the commit.
	writeFile(t, repo, "secret.js", "const key = \""+cliTestSecret("sk-or-v1-", 47)+"\";\n")
	gitTest(t, repo, "add", "secret.js")
	commit := exec.Command("git", "-C", repo, "commit", "-m", "should be blocked")
	commit.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	outBytes, err := commit.CombinedOutput()
	if err == nil {
		t.Fatalf("git commit with a staged key succeeded; hook did not block it:\n%s", outBytes)
	}
	if !strings.Contains(string(outBytes), "leakcheck: commit blocked") {
		t.Fatalf("commit failed but not because of leakcheck:\n%s", outBytes)
	}
	if count := gitTest(t, repo, "rev-list", "--count", "HEAD"); count != "1" {
		t.Fatalf("HEAD advanced to %s commits despite the blocked commit", count)
	}

	// Unstage the key, commit something clean: the hook must allow it.
	gitTest(t, repo, "reset", "-q")
	writeFile(t, repo, "clean2.txt", "still clean\n")
	gitTest(t, repo, "add", "clean2.txt")
	commit = exec.Command("git", "-C", repo, "commit", "-m", "clean commit")
	commit.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, err := commit.CombinedOutput(); err != nil {
		t.Fatalf("clean commit was blocked: %v\n%s", err, out)
	}
	if count := gitTest(t, repo, "rev-list", "--count", "HEAD"); count != "2" {
		t.Fatalf("commit count = %s, want 2", count)
	}

	// Uninstall removes the block; the same staged key now commits.
	code, out, errOut = runBin(repo, "--uninstall-hook", repo)
	if code != 0 || !strings.Contains(out, "removed leakcheck block") {
		t.Fatalf("--uninstall-hook: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if _, err := os.Stat(hookPath); !os.IsNotExist(err) {
		t.Fatalf("hook file still exists after --uninstall-hook")
	}
	gitTest(t, repo, "add", "secret.js")
	commit = exec.Command("git", "-C", repo, "commit", "-m", "now it lands")
	commit.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, err := commit.CombinedOutput(); err != nil {
		t.Fatalf("commit after uninstall failed: %v\n%s", err, out)
	}

	// The history is now dirty: the built binary finds the key in history.
	code, out, errOut = runBin(repo, "--json", "--quiet")
	if code != 1 {
		t.Fatalf("quiet --json in dirty dir: code=%d stderr=%q", code, errOut)
	}
	if out != "" {
		t.Fatalf("--quiet printed to stdout: %q", out)
	}
}

func TestStdinIsCheckedLikeAnEnvFile(t *testing.T) {
	value := cliTestSecret("", 28)
	code, out, errOut := runCLIWith("PORT=1\nSESSION_SECRET="+value+"\n", "-")
	if code != 1 || strings.Contains(out, value) || !strings.Contains(out, "stdin:2") {
		t.Fatalf("code = %d stderr = %s\n%s", code, errOut, out)
	}
	if code, out, _ := runCLIWith("hello\n", "-", "--json"); code != 0 || !strings.Contains(out, `"mode": "text"`) {
		t.Fatalf("clean: code = %d\n%s", code, out)
	}
	if code, _, _ := runCLIWith("", "-", "--staged"); code != 2 {
		t.Fatalf("- with --staged = %d, want 2", code)
	}
}

func TestRedactNeverTouchesTheInput(t *testing.T) {
	dir := t.TempDir()
	rawKey := cliTestSecret("sk-or-v1-", 40)
	writeFile(t, dir, ".env", "A="+rawKey+"\nB=1\n")
	env := filepath.Join(dir, ".env")
	code, out, errOut := runCLI(env, "--redact")
	if code != 0 || strings.Contains(out, rawKey) || !strings.HasSuffix(out, "\nB=1\n") {
		t.Fatalf("code = %d stderr = %s\n%s", code, errOut, out)
	}
	if code, out, _ := runCLIWith("A="+rawKey, "--redact", "-"); code != 0 || strings.Contains(out, rawKey) {
		t.Fatalf("stdin: code = %d %s", code, out)
	}
	for _, args := range [][]string{{"--redact", env, "-o", env}, {"--redact", dir}, {"--redact", env, "--json"}} {
		if code, _, errOut := runCLI(args...); code != 2 || errOut == "" {
			t.Errorf("Run(%q) = %d, want 2", args, code)
		}
	}
	if data, _ := os.ReadFile(env); !strings.Contains(string(data), rawKey) {
		t.Fatal("the input file was changed")
	}
}

func TestPublishSubcommand(t *testing.T) {
	dir := initRepo(t)
	gitTest(t, dir, "config", "user.email", "12345+dev@users.noreply.github.com")
	for rel, content := range map[string]string{
		"README.md": "# demo\n", "LICENSE": "MIT\n", ".gitignore": ".build/\n", "main.go": "package main\n\nfunc main() {}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gitTest(t, dir, "add", "-A")
	gitTest(t, dir, "commit", "-q", "-m", "initial")

	code, out, errOut := runCLI("publish", dir)
	if code != 0 || errOut != "" {
		t.Fatalf("clean repo: code = %d stderr = %q\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "Ready to publish: all 6 checks passed.") || !strings.Contains(out, "PASS  secrets") {
		t.Errorf("clean output:\n%s", out)
	}

	gitTest(t, dir, "config", "user.email", "me@example.com")
	if err := os.WriteFile(filepath.Join(dir, ".DS_Store"), []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitTest(t, dir, "add", "-A")
	gitTest(t, dir, "commit", "-q", "-m", "second")
	code, out, errOut = runCLI("publish", dir)
	if code != 1 || errOut != "" {
		t.Fatalf("dirty repo: code = %d stderr = %q\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "Not ready to publish: 2 of 6 checks need attention.") ||
		!strings.Contains(out, "FAIL  author emails") || !strings.Contains(out, "me@example.com") ||
		!strings.Contains(out, "FAIL  junk files") || !strings.Contains(out, ".DS_Store") {
		t.Errorf("dirty output:\n%s", out)
	}

	if code, out, _ := runCLI("publish", "--help"); code != 0 || !strings.Contains(out, "leakcheck publish [folder]") {
		t.Errorf("publish --help: code = %d\n%s", code, out)
	}
	for _, args := range [][]string{
		{"publish", dir, dir},
		{"publish", "--json", dir},
		{"publish", t.TempDir()},
	} {
		if code, _, errOut := runCLI(args...); code != 2 || errOut == "" {
			t.Errorf("Run(%q) = %d, want 2", args, code)
		}
	}
}

func TestMCPFlagServes(t *testing.T) {
	code, out, errOut := runCLIWith(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n", "--mcp")
	if code != 0 || out != `{"jsonrpc":"2.0","id":1,"result":{}}`+"\n" || errOut != "" {
		t.Fatalf("code = %d out = %q stderr = %q", code, out, errOut)
	}
}

// The changelog and the plugin must match the version being built.
func TestReleaseFilesMatchVersion(t *testing.T) {
	plugin, err := os.ReadFile(filepath.Join("..", "..", ".claude-plugin", "plugin.json"))
	if err != nil || !strings.Contains(string(plugin), `"version": "`+scan.Version+`"`) {
		t.Errorf("plugin.json is not at %s (%v)", scan.Version, err)
	}
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil || strings.Count(string(readme), "v"+scan.Version) != 2 {
		t.Errorf("the pre-commit and Action examples in README.md are not at v%s (%v)", scan.Version, err)
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "CHANGELOG.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "\n## ["+scan.Version+"] - ") {
		t.Fatalf("CHANGELOG.md has no section for %s", scan.Version)
	}
}
