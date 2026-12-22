// Package hook installs and removes leakcheck's marked block in the git
// pre-commit hook. It never overwrites a hook it did not write.
package hook

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	beginMarker = "# >>> leakcheck pre-commit >>>"
	endMarker   = "# <<< leakcheck pre-commit <<<"
)

// block is the POSIX-sh snippet the hook runs. It prefers `leakcheck` on PATH
// and falls back to binary, the path of the leakcheck that installed the hook
// ("" for none).
func block(binary string) string {
	fallback := ""
	if binary != "" {
		q := shellQuote(filepath.ToSlash(binary))
		fallback = "elif [ -x " + q + " ]; then\n  _leakcheck_bin=" + q + "\n"
	}
	return strings.Join([]string{
		beginMarker,
		"# Installed by leakcheck. Blocks a commit when staged changes contain a likely secret.",
		"# Remove this block with: leakcheck --uninstall-hook",
		`_leakcheck_bin=""`,
		`if command -v leakcheck >/dev/null 2>&1; then`,
		`  _leakcheck_bin="leakcheck"`,
		fallback + `fi`,
		`if [ -n "$_leakcheck_bin" ]; then`,
		`  "$_leakcheck_bin" --staged "$(git rev-parse --show-toplevel)" >&2`,
		`  _leakcheck_status=$?`,
		`  if [ "$_leakcheck_status" -eq 1 ]; then`,
		`    echo "leakcheck: commit blocked. To commit anyway: git commit --no-verify" >&2`,
		`    exit 1`,
		`  elif [ "$_leakcheck_status" -ne 0 ]; then`,
		`    echo "leakcheck: scanner error (exit $_leakcheck_status) - commit blocked." >&2`,
		`    exit "$_leakcheck_status"`,
		`  fi`,
		`else`,
		`  echo "leakcheck: not found, staged changes were NOT checked." >&2`,
		`fi`,
		endMarker,
	}, "\n") + "\n"
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// hookPath asks git where hooks live (respecting worktrees and core.hooksPath).
// The answer may be relative to target.
func hookPath(target string) (string, error) {
	cmd := exec.Command("git", "-C", target, "rev-parse", "--git-path", "hooks/pre-commit")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("%s", msg)
	}
	p := strings.TrimSpace(stdout.String())
	if p == "" {
		return "", fmt.Errorf("git did not report a hooks path")
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(target, p)
	}
	return filepath.Clean(p), nil
}

// Install writes the marked block into hooks/pre-commit. It is idempotent:
// if the block is already there it refreshes it in place. A pre-commit hook
// without our markers is left untouched and an error explains why.
func Install(target string) (string, error) {
	hp, err := hookPath(target)
	if err != nil {
		return "", err
	}
	bin, err := os.Executable()
	note := ""
	if err != nil || throwaway(bin) {
		bin = ""
		note = "\nnote: this leakcheck is a temporary build, so the hook runs the leakcheck on your PATH."
		if _, err := exec.LookPath("leakcheck"); err != nil {
			note += "\nThere is none yet, so commits are NOT checked. Run: go install github.com/Sollama123/leakcheck@latest"
		}
	}
	note = "\nEvery commit now runs leakcheck --staged and stops if it finds a key." +
		"\nUndo with: leakcheck --uninstall-hook" + note
	blk := block(bin)
	blockLines := splitBlock(blk)

	data, err := os.ReadFile(hp)
	if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("read %s: %w", hp, err)
	}
	if os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(hp), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(hp, []byte("#!/bin/sh\n"+blk), 0o755); err != nil {
			return "", err
		}
		return "installed pre-commit hook: " + hp + note + sharedNote(target, hp), nil
	}

	lines := splitLines(string(data))
	begin, end := findBlock(lines)
	switch {
	case begin >= 0 && end >= 0:
		merged := make([]string, 0, len(lines)-(end-begin+1)+len(blockLines))
		merged = append(merged, lines[:begin]...)
		merged = append(merged, blockLines...)
		merged = append(merged, lines[end+1:]...)
		if err := os.WriteFile(hp, []byte(joinLines(merged)), 0o755); err != nil {
			return "", err
		}
		// Git skips a hook that is not executable, and WriteFile keeps the old mode.
		if err := os.Chmod(hp, 0o755); err != nil {
			return "", err
		}
		return "leakcheck pre-commit hook already installed: " + hp + note, nil
	case begin >= 0 || end >= 0:
		return "", fmt.Errorf("pre-commit hook %s has an incomplete leakcheck block; fix or remove it, then run --install-hook again", hp)
	default:
		return "", fmt.Errorf("pre-commit hook already exists and was not written by leakcheck: %s\nRefusing to modify it. To wire leakcheck in yourself, add this block to it:\n\n%s", hp, blk)
	}
}

// throwaway reports whether bin is a "go run" or temp-folder build that will be
// gone when the hook runs.
func throwaway(bin string) bool {
	return strings.Contains(filepath.ToSlash(bin), "/go-build") || within(bin, os.TempDir())
}

// within reports whether path is dir or inside it, following symlinks.
func within(path, dir string) bool {
	sep := string(filepath.Separator)
	return strings.HasPrefix(resolve(path)+sep, resolve(dir)+sep)
}

// sharedNote warns when core.hooksPath puts the hook outside this repository.
func sharedNote(target, hp string) string {
	out, err := exec.Command("git", "-C", target, "rev-parse", "--show-toplevel", "--git-common-dir").Output()
	if err != nil {
		return ""
	}
	for _, root := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if !filepath.IsAbs(root) {
			root = filepath.Join(target, root)
		}
		if within(filepath.Dir(hp), root) {
			return ""
		}
	}
	return "\nnote: core.hooksPath points outside this repository, so every repository using that folder now runs leakcheck."
}

func resolve(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// Uninstall removes only leakcheck's marked block. If the hook file was ours
// and nothing but the shebang is left, the file is deleted.
func Uninstall(target string) (string, error) {
	hp, err := hookPath(target)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(hp)
	if err != nil {
		if os.IsNotExist(err) {
			return "no pre-commit hook to uninstall: " + hp, nil
		}
		return "", fmt.Errorf("read %s: %w", hp, err)
	}
	lines := splitLines(string(data))
	begin, end := findBlock(lines)
	if begin < 0 {
		return "pre-commit hook has no leakcheck block; left untouched: " + hp, nil
	}
	if end < 0 {
		return "", fmt.Errorf("pre-commit hook %s has an incomplete leakcheck block; remove the lines from %q onward by hand", hp, beginMarker)
	}
	remaining := make([]string, 0, len(lines)-(end-begin+1))
	remaining = append(remaining, lines[:begin]...)
	remaining = append(remaining, lines[end+1:]...)
	if onlyShebang(remaining) {
		if err := os.Remove(hp); err != nil {
			return "", err
		}
		return "removed leakcheck block and empty hook: " + hp, nil
	}
	mode := os.FileMode(0o755)
	if fi, err := os.Stat(hp); err == nil {
		mode = fi.Mode().Perm()
	}
	if err := os.WriteFile(hp, []byte(joinLines(remaining)), mode); err != nil {
		return "", err
	}
	return "removed leakcheck block from: " + hp, nil
}

func splitLines(text string) []string {
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func splitBlock(blk string) []string {
	return splitLines(blk)
}

func joinLines(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// findBlock returns the line indexes of the begin and end markers (-1 if absent).
func findBlock(lines []string) (int, int) {
	begin, end := -1, -1
	for i, l := range lines {
		if l == beginMarker && begin < 0 {
			begin = i
		} else if l == endMarker && begin >= 0 {
			end = i
			break
		}
	}
	return begin, end
}

func onlyShebang(lines []string) bool {
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#!") {
			continue
		}
		return false
	}
	return true
}
