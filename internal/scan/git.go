package scan

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// gitCmd builds a read-only, non-interactive git command rooted at target.
// The -c settings pin the diff format against the user's configuration, and
// protocol.allow stops git from downloading what a partial clone left out.
//
// The oldest supported git is 2.25 and CI runs the tests on it, so check newer
// options before using them. Relied on: ls-files -co --exclude-standard, log and
// diff with --cc, --text, --relative, --no-textconv and --submodule=short,
// check-ignore, and rev-parse with --git-path and --is-shallow-repository.
func gitCmd(target string, args ...string) *exec.Cmd {
	full := []string{"-C", target}
	for _, c := range []string{
		"core.quotepath=false", "core.fsmonitor=false", "diff.noprefix=false",
		"diff.mnemonicprefix=false", "log.showroot=true", "log.showsignature=false",
		"protocol.allow=never",
	} {
		full = append(full, "-c", c)
	}
	cmd := exec.Command("git", append(full, args...)...)
	cmd.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0", "GIT_PAGER=cat", "LC_ALL=C")
	return cmd
}

func gitOut(target string, args ...string) (string, error) {
	cmd := gitCmd(target, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", gitError(args[0], stderr.String(), err)
	}
	return stdout.String(), nil
}

func gitError(command, stderr string, err error) error {
	msg := strings.TrimSpace(stderr)
	if msg == "" {
		return fmt.Errorf("git %s: %w", command, err)
	}
	// The second wording is what older git says when protocol.allow stops it.
	if strings.Contains(msg, "promisor") || strings.Contains(msg, "' not allowed") {
		return errors.New("this is a partial clone, and leakcheck never downloads the missing history. Run git fetch --refetch --no-filter first, or use --no-history")
	}
	return fmt.Errorf("git %s: %s", command, msg)
}

// isRepo reports whether target should be scanned through git. A repository
// that git refuses to read is an error: reporting it clean would be a lie.
func isRepo(target string) (bool, error) {
	out, err := gitOut(target, "rev-parse", "--is-inside-work-tree")
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			if _, statErr := os.Stat(filepath.Join(target, ".git")); statErr != nil {
				return false, nil
			}
		} else if strings.Contains(err.Error(), "not a git repository") {
			return false, nil
		}
		return false, err
	}
	if strings.TrimSpace(out) != "true" {
		return false, fmt.Errorf("%s is a bare repository or a .git folder: scan a checkout of it", target)
	}
	// Pointed straight at an ignored folder (dist/, say), git would list nothing.
	ignored := gitCmd(target, "check-ignore", "-q", ".").Run() == nil
	return !ignored, nil
}
