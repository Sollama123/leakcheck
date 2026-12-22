package hook

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func initRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	run(t, dir, "init", "-q")
	return dir
}

func run(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func hookFile(t *testing.T, repo string) string {
	t.Helper()
	return filepath.Join(repo, ".git", "hooks", "pre-commit")
}

func TestInstallIsIdempotentAndExecutable(t *testing.T) {
	repo := initRepo(t)
	msg, err := Install(repo)
	if err != nil {
		t.Fatalf("first Install: %v", err)
	}
	if !strings.Contains(msg, "installed pre-commit hook") {
		t.Fatalf("message = %q", msg)
	}
	hp := hookFile(t, repo)
	first, err := os.ReadFile(hp)
	if err != nil {
		t.Fatalf("hook not written: %v", err)
	}
	fi, err := os.Stat(hp)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o111 == 0 {
		t.Fatalf("hook is not executable: mode %v", fi.Mode().Perm())
	}
	content := string(first)
	for _, want := range []string{
		"#!/bin/sh\n",
		beginMarker,
		endMarker,
		`--staged "$(git rev-parse --show-toplevel)" >&2`,
		"leakcheck: commit blocked.",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("hook is missing %q\n%s", want, content)
		}
	}
	if strings.Count(content, beginMarker) != 1 || strings.Count(content, endMarker) != 1 {
		t.Fatalf("markers must appear exactly once:\n%s", content)
	}
	// POSIX shell must parse the generated hook.
	if out, err := exec.Command("sh", "-n", hp).CombinedOutput(); err != nil {
		t.Fatalf("sh -n rejected the hook: %v\n%s\n%s", err, out, content)
	}

	msg2, err := Install(repo)
	if err != nil {
		t.Fatalf("second Install: %v", err)
	}
	if !strings.Contains(msg2, "already installed") {
		t.Fatalf("second message = %q", msg2)
	}
	second, err := os.ReadFile(hp)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatalf("install is not idempotent:\n--- first ---\n%s\n--- second ---\n%s", first, second)
	}
}

func TestUninstallRemovesOurHook(t *testing.T) {
	repo := initRepo(t)
	if _, err := Install(repo); err != nil {
		t.Fatal(err)
	}
	msg, err := Uninstall(repo)
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if !strings.Contains(msg, "removed leakcheck block") {
		t.Fatalf("message = %q", msg)
	}
	if _, err := os.Stat(hookFile(t, repo)); !os.IsNotExist(err) {
		t.Fatalf("hook file still exists after uninstall (err=%v)", err)
	}
	msg, err = Uninstall(repo)
	if err != nil {
		t.Fatalf("second Uninstall: %v", err)
	}
	if !strings.Contains(msg, "no pre-commit hook") {
		t.Fatalf("second message = %q", msg)
	}
}

func TestForeignHookIsNeverClobbered(t *testing.T) {
	repo := initRepo(t)
	hp := hookFile(t, repo)
	if err := os.MkdirAll(filepath.Dir(hp), 0o755); err != nil {
		t.Fatal(err)
	}
	foreign := "#!/bin/sh\necho custom hook\n"
	if err := os.WriteFile(hp, []byte(foreign), 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := Install(repo); err == nil {
		t.Fatal("Install should refuse to modify a foreign hook")
	} else if !strings.Contains(err.Error(), "Refusing") || !strings.Contains(err.Error(), beginMarker) {
		t.Fatalf("error should explain and show the block: %v", err)
	}
	after, err := os.ReadFile(hp)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != foreign {
		t.Fatalf("foreign hook was modified:\n%s", after)
	}

	if msg, err := Uninstall(repo); err != nil || !strings.Contains(msg, "no leakcheck block") {
		t.Fatalf("Uninstall on foreign hook = (%q, %v)", msg, err)
	}
	after, _ = os.ReadFile(hp)
	if string(after) != foreign {
		t.Fatalf("Uninstall modified a foreign hook:\n%s", after)
	}
}

func TestUninstallKeepsUserLinesAddedAroundBlock(t *testing.T) {
	repo := initRepo(t)
	if _, err := Install(repo); err != nil {
		t.Fatal(err)
	}
	hp := hookFile(t, repo)
	orig, _ := os.ReadFile(hp)
	withExtra := string(orig) + "echo after-leakcheck\n"
	if err := os.WriteFile(hp, []byte(withExtra), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Uninstall(repo); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(hp)
	if err != nil {
		t.Fatalf("hook file should remain because user lines exist: %v", err)
	}
	got := string(after)
	if strings.Contains(got, beginMarker) || strings.Contains(got, endMarker) {
		t.Fatalf("markers survived uninstall:\n%s", got)
	}
	if !strings.Contains(got, "#!/bin/sh") || !strings.Contains(got, "echo after-leakcheck") {
		t.Fatalf("user/shebang lines lost:\n%s", got)
	}
}

func TestHookPathResolvesToRepoRootFromSubdir(t *testing.T) {
	repo := initRepo(t)
	sub := filepath.Join(repo, "nested", "dir")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(sub); err != nil {
		t.Fatalf("Install from subdir: %v", err)
	}
	if _, err := os.Stat(hookFile(t, repo)); err != nil {
		t.Fatalf("hook should live at the repo root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sub, ".git")); !os.IsNotExist(err) {
		t.Fatalf("a stray .git dir was created under the subdir")
	}
}

func TestHookCommandsOutsideRepoFail(t *testing.T) {
	dir := t.TempDir()
	if _, err := Install(dir); err == nil {
		t.Fatal("Install outside a repo should fail")
	}
	if _, err := Uninstall(dir); err == nil {
		t.Fatal("Uninstall outside a repo should fail")
	}
}

func TestIncompleteBlockIsReported(t *testing.T) {
	repo := initRepo(t)
	hp := hookFile(t, repo)
	if err := os.MkdirAll(filepath.Dir(hp), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hp, []byte("#!/bin/sh\n"+beginMarker+"\necho half\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(repo); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("Install on incomplete block = %v, want incomplete error", err)
	}
	if _, err := Uninstall(repo); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("Uninstall on incomplete block = %v, want incomplete error", err)
	}
}

func TestShellQuoteHandlesSingleQuotes(t *testing.T) {
	if got := shellQuote("/Users/o'brien/bin/leakcheck"); got != `'/Users/o'\''brien/bin/leakcheck'` {
		t.Fatalf("shellQuote = %q", got)
	}
	out, err := exec.Command("sh", "-c", "x="+shellQuote("a'b c")+`; printf %s "$x"`).CombinedOutput()
	if err != nil || string(out) != "a'b c" {
		t.Fatalf("quoted value did not round-trip through sh: %q, %v", out, err)
	}
}

func TestSharedHooksPathIsRespectedAndAnnounced(t *testing.T) {
	repo, shared := initRepo(t), t.TempDir()
	if out, err := exec.Command("git", "-C", repo, "config", "core.hooksPath", shared).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	msg, err := Install(repo)
	if err != nil || !strings.Contains(msg, "outside this repository") {
		t.Fatalf("msg=%q err=%v", msg, err)
	}
	if _, err := os.Stat(filepath.Join(shared, "pre-commit")); err != nil {
		t.Fatal(err)
	}
}

func writeHook(t *testing.T, binary string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pre-commit")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+block(binary)), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// A "go run" build is deleted right away, so its path must not be embedded.
func TestTemporaryBuildIsNotEmbedded(t *testing.T) {
	temp := filepath.Join(t.TempDir(), "leakcheck")
	if err := os.WriteFile(temp, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if !throwaway(temp) || !throwaway("/x/go-build12/b001/exe/leakcheck") {
		t.Error("temporary builds not recognised")
	}
	if home := filepath.Join(string(filepath.Separator)+"home", "sam", "go", "bin", "leakcheck"); throwaway(home) {
		t.Errorf("%s is not temporary", home)
	}
	repo := initRepo(t)
	msg, err := Install(repo) // the test binary is itself a temporary build
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(hookFile(t, repo))
	if !strings.Contains(msg, "temporary build") || !strings.Contains(msg, "--uninstall-hook") || strings.Contains(string(data), "elif [ -x") {
		t.Fatalf("msg = %q\n%s", msg, data)
	}
	if !strings.Contains(block("/opt/bin/leakcheck"), "elif [ -x '/opt/bin/leakcheck' ]") {
		t.Fatal("a permanent path should be embedded")
	}
}

func TestMissingScannerWarnsAndLetsTheCommitThrough(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	for _, binary := range []string{"", "/nowhere/leakcheck"} {
		hp := writeHook(t, binary)
		if out, err := exec.Command(sh, "-n", hp).CombinedOutput(); err != nil {
			t.Fatalf("sh -n: %v\n%s", err, out)
		}
		cmd := exec.Command(sh, hp)
		cmd.Env = []string{"PATH=" + t.TempDir()}
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "NOT checked") {
			t.Fatalf("binary %q: err = %v, output = %q", binary, err, out)
		}
	}
}

func TestReinstallMakesTheHookExecutable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no executable bit")
	}
	repo := initRepo(t)
	for i := 0; i < 2; i++ {
		if _, err := Install(repo); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(hookFile(t, repo))
		if err != nil || fi.Mode().Perm()&0o111 == 0 {
			t.Fatalf("install %d: mode %v, err %v", i+1, fi.Mode(), err)
		}
		if err := os.Chmod(hookFile(t, repo), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The hook has to land in the file git runs, also from a linked worktree or
// with a hooks folder inside the repository.
func TestHookLandsWhereGitRunsIt(t *testing.T) {
	for _, tc := range []struct{ name, hooksPath string }{{"worktree", ""}, {"relative hooksPath", ".githooks"}} {
		t.Run(tc.name, func(t *testing.T) {
			repo := initRepo(t)
			run(t, repo, "config", "user.email", "leakcheck@example.invalid")
			run(t, repo, "config", "user.name", "leakcheck test")
			run(t, repo, "config", "commit.gpgsign", "false")
			run(t, repo, "commit", "-q", "--allow-empty", "-m", "base")
			dir := repo
			if tc.hooksPath != "" {
				run(t, repo, "config", "core.hooksPath", tc.hooksPath)
			} else {
				dir = filepath.Join(t.TempDir(), "wt")
				run(t, repo, "worktree", "add", "-q", dir)
			}
			sub := filepath.Join(dir, "sub")
			if err := os.Mkdir(sub, 0o755); err != nil {
				t.Fatal(err)
			}
			if msg, err := Install(sub); err != nil || strings.Contains(msg, "outside this repository") {
				t.Fatalf("msg = %q, err = %v", msg, err)
			}
			// A stand-in scanner that always finds something.
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "leakcheck"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := exec.Command("git", "-C", dir, "commit", "--allow-empty", "-m", "x").CombinedOutput()
			if err == nil || !strings.Contains(string(out), "leakcheck: commit blocked") {
				t.Fatalf("commit was not blocked: %v\n%s", err, out)
			}
			if _, err := Uninstall(sub); err != nil {
				t.Fatal(err)
			}
			run(t, dir, "commit", "-q", "--allow-empty", "-m", "x")
		})
	}
}
