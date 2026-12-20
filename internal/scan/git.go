package scan

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// gitCmd builds a git command rooted at target. GIT_OPTIONAL_LOCKS and
// GIT_TERMINAL_PROMPT keep it non-interactive and read-only; git never talks
// to the network for the subcommands leakcheck runs.
func gitCmd(target string, args ...string) *exec.Cmd {
	full := append([]string{"-C", target, "-c", "core.quotepath=false"}, args...)
	cmd := exec.Command("git", full...)
	cmd.Env = append(os.Environ(),
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_PAGER=cat",
	)
	return cmd
}

func gitOut(target string, args ...string) (string, error) {
	cmd := gitCmd(target, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("git %s: %s", args[0], msg)
	}
	return stdout.String(), nil
}

// isRepo reports whether target is inside a git working tree.
func isRepo(target string) bool {
	out, err := gitOut(target, "rev-parse", "--is-inside-work-tree")
	return err == nil && strings.TrimSpace(out) == "true"
}
