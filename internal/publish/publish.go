// Package publish checks whether a git repository is ready to be made public:
// leaked keys, personal email addresses in history, home paths, huge blobs,
// junk files and the project files every public repository should have.
package publish

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/macshed/leakcheck/internal/scan"
)

const (
	// maxBlobBytes is the size above which a committed file is reported.
	maxBlobBytes = 10 << 20
	// maxListed caps the examples printed for one check.
	maxListed = 8
	// maxReadBytes keeps the home-path walk from reading build outputs.
	maxReadBytes = 2 << 20
)

// Check is one readiness check and what it found.
type Check struct {
	Title   string
	Passed  bool
	Summary string
	Items   []string // examples of what to fix; empty when Passed
	Fix     string   // how to fix it, shown when failed
}

// Result is every check's outcome for one repository.
type Result struct {
	Root    string
	Commits int
	Checks  []Check
}

// Failed counts the checks that still need attention.
func (r *Result) Failed() int {
	n := 0
	for _, c := range r.Checks {
		if !c.Passed {
			n++
		}
	}
	return n
}

// Run checks the repository containing dir.
func Run(dir string) (*Result, error) {
	if dir == "" {
		dir = "."
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a folder: publish checks a whole repository", dir)
	}
	root, err := gitTop(abs)
	if err != nil {
		return nil, err
	}
	commits, err := commitCount(root)
	if err != nil {
		return nil, err
	}
	res := &Result{Root: root, Commits: commits}

	secrets, err := checkSecrets(root)
	if err != nil {
		return nil, err
	}
	res.Checks = append(res.Checks, secrets)

	all, tracked, err := listFiles(root)
	if err != nil {
		return nil, err
	}
	res.Checks = append(res.Checks,
		checkEmails(root, commits),
		checkHomePaths(root, all),
	)
	large, err := checkLargeBlobs(root, commits)
	if err != nil {
		return nil, err
	}
	res.Checks = append(res.Checks,
		large,
		checkJunk(tracked),
		checkProjectFiles(tracked),
	)
	return res, nil
}

// MARK: - checks

func checkSecrets(root string) (Check, error) {
	c := Check{Title: "secrets"}
	report, err := scan.Run(scan.Options{Path: root})
	if err != nil {
		return c, err
	}
	if len(report.Findings) == 0 {
		c.Passed = true
		c.Summary = "no leaked keys in files, staged changes or history"
		return c, nil
	}
	c.Summary = fmt.Sprintf("%d %s in %d %s",
		report.Summary.Keys, plural("key", "keys", report.Summary.Keys),
		report.Summary.Files, plural("file", "files", report.Summary.Files))
	listFindings(&c, len(report.Findings), func(i int) string {
		f := report.Findings[i]
		return fmt.Sprintf("%s:%d  %s  %s  (%s)", f.Path, f.Line, f.Description, f.Masked, f.Source)
	})
	c.Fix = "Revoke each key and remove it from the code. If it is in git history, rewrite the history with git filter-repo; if it is a false alarm, add a leakcheck:allow comment or accept it in a leakcheck baseline."
	return c, nil
}

func checkEmails(root string, commits int) Check {
	c := Check{Title: "author emails"}
	if commits == 0 {
		c.Passed = true
		c.Summary = "no commits yet"
		return c
	}
	out, err := gitOut(root, "log", "--all", "--format=%aE%x00%cE")
	if err != nil {
		c.Summary = "could not read git history"
		c.Items = []string{err.Error()}
		return c
	}
	counts := map[string]int{}
	for _, line := range strings.Split(out, "\n") {
		seen := map[string]bool{}
		for _, raw := range strings.Split(line, "\x00") {
			email := strings.ToLower(strings.TrimSpace(raw))
			if email != "" && !seen[email] {
				seen[email] = true
				counts[email]++
			}
		}
	}

	var personal []string
	for email := range counts {
		if !isNoreply(email) {
			personal = append(personal, email)
		}
	}
	if len(personal) == 0 {
		c.Passed = true
		if commits == 1 {
			c.Summary = "the commit uses noreply addresses"
		} else {
			c.Summary = fmt.Sprintf("all %d commits use noreply addresses", commits)
		}
		return c
	}
	sort.Slice(personal, func(i, j int) bool {
		if counts[personal[i]] != counts[personal[j]] {
			return counts[personal[i]] > counts[personal[j]]
		}
		return personal[i] < personal[j]
	})
	c.Summary = fmt.Sprintf("%d personal %s in history", len(personal), plural("address", "addresses", len(personal)))
	listFindings(&c, len(personal), func(i int) string {
		email := personal[i]
		return fmt.Sprintf("%s  (%d %s)", email, counts[email], plural("commit", "commits", counts[email]))
	})
	c.Fix = "Commit with a noreply address (git config user.email \"you@users.noreply.github.com\"), and rewrite existing authors and committers with git filter-repo --mailmap."
	return c
}

// isNoreply reports whether email is an address that is safe to publish.
func isNoreply(email string) bool {
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 {
		return false
	}
	local, domain := email[:at], email[at+1:]
	switch domain {
	case "users.noreply.github.com", "noreply.github.com", "noreply.gitlab.com", "localhost":
		return true
	}
	for _, prefix := range []string{"noreply", "no-reply"} {
		if local == prefix || strings.HasPrefix(local, prefix+"+") {
			return true
		}
	}
	return false
}

// homePathPattern matches a user's home folder on macOS, Linux or Windows.
var homePathPattern = regexp.MustCompile(`(?i)(?:/Users/|/home/|[A-Za-z]:\\Users\\)([A-Za-z0-9][A-Za-z0-9._-]*)`)

// placeholderUsers are generic names used in docs and CI that say nothing
// about a real person.
var placeholderUsers = map[string]bool{
	"shared": true, "public": true, "runner": true, "runneradmin": true,
	"ubuntu": true, "user": true, "username": true, "yourname": true,
	"your-name": true, "your_name": true, "your-username": true,
	"your_username": true, "you": true, "me": true, "example": true,
	"name": true, "vsts": true, "circleci": true, "travis": true,
	"jenkins": true, "root": true,
}

func checkHomePaths(root string, files []string) Check {
	c := Check{Title: "home paths"}
	scanned := 0
	found := 0
	for _, rel := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		fi, err := os.Lstat(full)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxReadBytes {
			continue
		}
		data, err := os.ReadFile(full)
		if err != nil || isBinary(data) {
			continue
		}
		scanned++
		for i, line := range strings.Split(string(data), "\n") {
			match := homePathPattern.FindStringSubmatch(line)
			if match == nil || placeholderUsers[strings.ToLower(match[1])] {
				continue
			}
			found++
			if len(c.Items) < maxListed {
				c.Items = append(c.Items, fmt.Sprintf("%s:%d  %s", rel, i+1, match[0]))
			}
		}
	}
	if found == 0 {
		c.Passed = true
		c.Summary = fmt.Sprintf("no home-folder paths in %d %s", scanned, plural("file", "files", scanned))
		return c
	}
	if found > len(c.Items) {
		c.Items = append(c.Items, fmt.Sprintf("+%d more", found-len(c.Items)))
	}
	c.Summary = fmt.Sprintf("%d home-folder %s", found, plural("path", "paths", found))
	c.Fix = "Replace /Users/name (or /home/name) with ~, $HOME or a relative path, and check git history too: git log -S '/Users/name' --all."
	return c
}

// blob is one object in git's database.
type bigBlob struct {
	path string
	size int64
}

func checkLargeBlobs(root string, commits int) (Check, error) {
	c := Check{Title: "large files"}
	if commits == 0 {
		c.Passed = true
		c.Summary = "no commits yet"
		return c, nil
	}
	objects, err := gitOut(root, "rev-list", "--objects", "--all")
	if err != nil {
		return c, err
	}
	cmd := gitCmd(root, "cat-file", "--batch-check=%(objecttype) %(objectname) %(objectsize) %(rest)")
	cmd.Stdin = strings.NewReader(objects)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return c, fmt.Errorf("git cat-file: %s", strings.TrimSpace(stderr.String()))
	}

	largest := map[string]int64{}
	for _, line := range strings.Split(stdout.String(), "\n") {
		parts := strings.SplitN(line, " ", 4)
		if len(parts) < 3 || parts[0] != "blob" {
			continue
		}
		size, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil || size <= maxBlobBytes {
			continue
		}
		path := "(unknown path)"
		if len(parts) == 4 && parts[3] != "" {
			path = parts[3]
		}
		if size > largest[path] {
			largest[path] = size
		}
	}
	if len(largest) == 0 {
		c.Passed = true
		c.Summary = "no file over 10 MB ever committed"
		return c, nil
	}
	big := make([]bigBlob, 0, len(largest))
	for path, size := range largest {
		big = append(big, bigBlob{path: path, size: size})
	}
	sort.Slice(big, func(i, j int) bool {
		if big[i].size != big[j].size {
			return big[i].size > big[j].size
		}
		return big[i].path < big[j].path
	})
	c.Summary = fmt.Sprintf("%d %s over 10 MB in history", len(big), plural("file", "files", len(big)))
	listFindings(&c, len(big), func(i int) string {
		return fmt.Sprintf("%s  (%s)", big[i].path, humanBytes(big[i].size))
	})
	c.Fix = "If the files belong in the repository, move them to Git LFS or a release; otherwise rewrite history with git filter-repo --strip-blobs-bigger-than 10M."
	return c, nil
}

func checkJunk(tracked []string) Check {
	c := Check{Title: "junk files"}
	var junk []string
	for _, path := range tracked {
		if isJunk(path) {
			junk = append(junk, path)
		}
	}
	if len(junk) == 0 {
		c.Passed = true
		c.Summary = "no .DS_Store, Thumbs.db or swap files tracked"
		return c
	}
	c.Summary = fmt.Sprintf("%d junk %s tracked by git", len(junk), plural("file", "files", len(junk)))
	listFindings(&c, len(junk), func(i int) string { return junk[i] })
	c.Fix = "git rm --cached the files, add them to .gitignore, then commit."
	return c
}

func isJunk(path string) bool {
	parts := strings.Split(path, "/")
	for _, part := range parts[:len(parts)-1] {
		switch part {
		case ".AppleDouble", ".Spotlight-V100", ".Trashes", ".fseventsd":
			return true
		}
	}
	base := parts[len(parts)-1]
	switch strings.ToLower(base) {
	case ".ds_store", "thumbs.db", "desktop.ini", ".appledouble", ".appledb", ".appledesktop":
		return true
	}
	if strings.HasPrefix(base, "._") {
		return true
	}
	lower := strings.ToLower(base)
	return strings.HasSuffix(lower, ".swp") || strings.HasSuffix(lower, ".swo") || strings.HasSuffix(base, "~")
}

func checkProjectFiles(tracked []string) Check {
	c := Check{Title: "project files"}
	top := map[string]bool{}
	for _, path := range tracked {
		if !strings.Contains(path, "/") {
			top[strings.ToLower(path)] = true
		}
	}
	hasReadme, hasLicense := false, false
	for name := range top {
		if strings.HasPrefix(name, "readme") {
			hasReadme = true
		}
		if strings.HasPrefix(name, "license") || strings.HasPrefix(name, "licence") ||
			strings.HasPrefix(name, "copying") || strings.HasPrefix(name, "unlicense") {
			hasLicense = true
		}
	}
	if !hasReadme {
		c.Items = append(c.Items, "No README — say what this is and how to run it.")
	}
	if !hasLicense {
		c.Items = append(c.Items, "No LICENSE — add one so people know what they may do with the code.")
	}
	if !top[".gitignore"] {
		c.Items = append(c.Items, "No .gitignore — keep build output, .DS_Store and local secrets out of git.")
	}
	if len(c.Items) == 0 {
		c.Passed = true
		c.Summary = "README, LICENSE and .gitignore are present"
		return c
	}
	c.Summary = fmt.Sprintf("%d missing", len(c.Items))
	return c
}

// MARK: - git helpers

func gitCmd(root string, args ...string) *exec.Cmd {
	full := []string{"-C", root}
	for _, c := range []string{"core.quotepath=false", "log.showsignature=false", "protocol.allow=never"} {
		full = append(full, "-c", c)
	}
	cmd := exec.Command("git", append(full, args...)...)
	cmd.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0", "GIT_PAGER=cat", "LC_ALL=C")
	return cmd
}

func gitOut(root string, args ...string) (string, error) {
	cmd := gitCmd(root, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		var execErr *exec.Error
		if errors.As(err, &execErr) {
			return "", fmt.Errorf("could not run git: %w", err)
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("git %s: %s", args[0], msg)
	}
	return stdout.String(), nil
}

func gitTop(dir string) (string, error) {
	out, err := gitOut(dir, "rev-parse", "--show-toplevel")
	if err != nil {
		var execErr *exec.Error
		if errors.As(err, &execErr) {
			return "", err
		}
		return "", fmt.Errorf("%s is not inside a git repository", dir)
	}
	top := strings.TrimSpace(out)
	if top == "" {
		return "", fmt.Errorf("%s is not inside a git repository", dir)
	}
	return top, nil
}

func commitCount(root string) (int, error) {
	out, err := gitOut(root, "rev-list", "--count", "--all")
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		return 0, fmt.Errorf("unexpected git rev-list output: %q", out)
	}
	return n, nil
}

// listFiles returns files that would be published (tracked plus untracked
// non-ignored files), and the tracked ones alone.
func listFiles(root string) (all, tracked []string, err error) {
	out, err := gitOut(root, "ls-files", "-z", "-co", "--exclude-standard")
	if err != nil {
		return nil, nil, err
	}
	all = splitNUL(out)
	out, err = gitOut(root, "ls-files", "-z")
	if err != nil {
		return nil, nil, err
	}
	tracked = splitNUL(out)
	return all, tracked, nil
}

func splitNUL(out string) []string {
	var files []string
	seen := map[string]bool{}
	for _, p := range strings.Split(out, "\x00") {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		files = append(files, p)
	}
	return files
}

// MARK: - small helpers

func listFindings(c *Check, total int, item func(i int) string) {
	n := total
	if n > maxListed {
		n = maxListed
	}
	for i := 0; i < n; i++ {
		c.Items = append(c.Items, item(i))
	}
	if total > n {
		c.Items = append(c.Items, fmt.Sprintf("+%d more", total-n))
	}
}

func plural(one, many string, n int) string {
	if n == 1 {
		return one
	}
	return many
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	value := float64(n)
	for _, suffix := range []string{"KB", "MB", "GB", "TB"} {
		value /= unit
		if value < unit || suffix == "TB" {
			return fmt.Sprintf("%.1f %s", value, suffix)
		}
	}
	return fmt.Sprintf("%d B", n)
}

// isBinary reports whether data looks binary: a NUL byte in the first 8 KB.
func isBinary(data []byte) bool {
	probe := data
	if len(probe) > 8<<10 {
		probe = probe[:8<<10]
	}
	return bytes.IndexByte(probe, 0) >= 0
}
