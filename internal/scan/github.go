package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// gitHubURL is where repositories are cloned from; tests point it at a folder.
var gitHubURL = "https://github.com/"

const maxRepos = 1000

var gitHubName = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_.-]*$`)

// GitHub scans repositories that are already on GitHub. target is owner/repo, a
// repository URL, an owner, or @me. This is the only scan that uses the network,
// and git and gh do that part: each repository is cloned into a private temporary
// folder, scanned there and deleted. progress is told each name.
func GitHub(target string, opts Options, progress func(string)) (*Report, error) {
	baseline, err := loadBaseline(opts.Baseline)
	if err != nil {
		return nil, err
	}
	repos, err := gitHubRepos(target)
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "leakcheck-") // readable by this user only
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	ctx, stop := removeOnInterrupt(tmp)
	defer stop()

	scanned := "github.com/" + target
	if len(repos) == 1 {
		scanned = "github.com/" + repos[0]
	}
	r := newReport("github", scanned)
	r.Repository = true
	if len(repos) == maxRepos {
		r.RepoErrors = append(r.RepoErrors, fmt.Sprintf("only the first %d repositories were listed", maxRepos))
	}
	var found []Finding
	for i, repo := range repos {
		progress(fmt.Sprintf("[%d/%d] %s", i+1, len(repos), repo))
		dir := filepath.Join(tmp, fmt.Sprint(i))
		one, err := cloneAndScan(ctx, repo, dir, opts)
		os.RemoveAll(dir)
		if err != nil {
			r.RepoErrors = append(r.RepoErrors, repo+": "+err.Error())
			continue
		}
		r.Repositories = append(r.Repositories, repo)
		r.FilesScanned += one.FilesScanned
		r.CommitsScanned += one.CommitsScanned
		r.Skipped.Binary += one.Skipped.Binary
		r.Skipped.Large += one.Skipped.Large
		r.Skipped.Unreadable += one.Skipped.Unreadable
		r.Skipped.Submodules += one.Skipped.Submodules
		for _, f := range one.Findings {
			f.URL = gitHubLink(repo, f)
			if len(repos) > 1 {
				f.Path = repo + "/" + f.Path
			}
			found = append(found, f)
		}
	}
	if len(r.Repositories) == 0 {
		return nil, errors.New(strings.Join(r.RepoErrors, "\n"))
	}
	r.finish(found, baseline)
	return r, nil
}

func cloneAndScan(ctx context.Context, repo, dir string, opts Options) (*Report, error) {
	// No templates, hooks or LFS downloads: only the repository itself is wanted.
	args := []string{"-c", "core.hooksPath=" + os.DevNull}
	if _, err := exec.LookPath("gh"); err == nil { // for private repositories
		args = append(args, "-c", "credential.https://github.com.helper=!gh auth git-credential")
	}
	args = append(args, "clone", "--quiet", "--template=")
	if opts.NoHistory {
		args = append(args, "--depth=1")
	}
	cmd := exec.CommandContext(ctx, "git", append(args, gitHubURL+repo+".git", dir)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "SSH_ASKPASS=", "GCM_INTERACTIVE=never", "GIT_LFS_SKIP_SMUDGE=1", "LC_ALL=C")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if strings.Contains(msg, "not found") || strings.Contains(msg, "could not read Username") {
			return nil, errors.New("not found, or private and you are not signed in (gh auth login)")
		}
		return nil, gitError("clone", msg, err)
	}
	return Run(Options{Path: dir, NoHistory: opts.NoHistory, MaxFileBytes: opts.MaxFileBytes})
}

// gitHubRepos turns a target into owner/repo names.
func gitHubRepos(target string) ([]string, error) {
	name := target
	for _, prefix := range []string{"https://", "http://", "www.", "github.com/", "git@github.com:"} {
		name = strings.TrimPrefix(name, prefix)
	}
	parts := strings.Split(strings.Trim(name, "/"), "/") // a URL may go on: /tree/main
	owner := parts[0]
	if owner != "@me" && !gitHubName.MatchString(owner) {
		return nil, fmt.Errorf("not a GitHub repository or account: %s (use owner/repo, owner or @me)", target)
	}
	if len(parts) > 1 {
		repo := strings.TrimSuffix(parts[1], ".git")
		if owner == "@me" || !gitHubName.MatchString(repo) || strings.Trim(repo, ".") == "" {
			return nil, fmt.Errorf("not a GitHub repository: %s (use owner/repo)", target)
		}
		return []string{owner + "/" + repo}, nil
	}

	args := []string{"repo", "list"}
	if owner != "@me" {
		args = append(args, owner)
	}
	cmd := exec.Command("gh", append(args, "--source", "--limit", fmt.Sprint(maxRepos), "--json", "nameWithOwner")...)
	cmd.Env = append(os.Environ(), "GH_HOST=github.com", "GH_PROMPT_DISABLED=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, errors.New("listing an account's repositories needs the GitHub CLI (https://cli.github.com). Without it, name one: --github owner/repo")
		}
		return nil, fmt.Errorf("gh repo list: %s", strings.TrimSpace(stderr.String()+" "+err.Error()))
	}
	var list []struct{ NameWithOwner string }
	if err := json.Unmarshal(stdout.Bytes(), &list); err != nil {
		return nil, fmt.Errorf("gh repo list: %w", err)
	}
	var repos []string
	for _, r := range list {
		repos = append(repos, r.NameWithOwner)
	}
	if len(repos) == 0 {
		return nil, fmt.Errorf("no repositories found for %s (forks are left out; name one to scan it)", target)
	}
	return repos, nil
}

// gitHubLink points at the line of a finding. A path that held a key is masked,
// so it has no link.
func gitHubLink(repo string, f Finding) string {
	if strings.Contains(f.Path, "…") {
		return ""
	}
	rev := "HEAD"
	if f.Source == "history" {
		rev = f.Commit
	}
	return "https://github.com/" + repo + "/blob/" + rev + (&url.URL{Path: "/" + f.Path}).EscapedPath() + fmt.Sprintf("#L%d", f.Line)
}

// removeOnInterrupt deletes dir when the user stops the program, because it holds
// a copy of their code and maybe keys. The context stops git: a signal sent to
// this process alone would leave it downloading.
func removeOnInterrupt(dir string) (ctx context.Context, stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan os.Signal, 1)
	signal.Notify(stopped, os.Interrupt, syscall.SIGTERM)
	go func() {
		if _, ok := <-stopped; ok {
			cancel()
			time.Sleep(200 * time.Millisecond) // let git's own children end
			os.RemoveAll(dir)
			os.Exit(2)
		}
	}()
	return ctx, func() { signal.Stop(stopped); close(stopped); cancel() }
}
