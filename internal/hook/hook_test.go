package hook

import (
	"os"
	"os/exec"
	"path/filepath"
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
	if fi.Mode().Perm()&0o111 == 0 {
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
