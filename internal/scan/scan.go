package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Sollama123/leakcheck/internal/patterns"
)

// Run scans opts.Path (a directory or one file) and returns a report. Something
// that is not in a git repository is not an error: history is just skipped.
func Run(opts Options) (*Report, error) {
	if opts.Path == "" {
		opts.Path = "."
	}
	abs, err := filepath.Abs(opts.Path)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", opts.Path, err)
	}
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = defaultMaxFileBytes
	}
	// The path you name is followed if it is a symlink; links found inside are not.
	target, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", opts.Path, err)
	}
	root, only := target, ""
	if !fi.IsDir() {
		if opts.Staged {
			return nil, fmt.Errorf("--staged takes a folder, not a file: %s", opts.Path)
		}
		root, only = filepath.Dir(target), filepath.Base(target)
	}

	ig, err := loadIgnore(filepath.Join(root, ignoreFileName))
	if err != nil {
		return nil, err
	}

	repo := false
	if only == "" {
		if repo, err = isRepo(root); err != nil {
			return nil, err
		}
	}
	r := &Report{
		SchemaVersion: SchemaVersion,
		Tool:          "leakcheck",
		ToolVersion:   Version,
		ScannedPath:   redactPath(abs),
		Mode:          "tree",
		Repository:    repo,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Findings:      []Finding{},
	}

	var found []Finding // tree first, then staged, then history newest to oldest
	if !opts.Staged {
		var files []string
		if only != "" {
			files = []string{only}
		} else if files, err = listFiles(root, repo, &r.Skipped.Unreadable); err != nil {
			return nil, err
		}
		found = scanTree(root, files, ig, opts.MaxFileBytes, r)
	} else if !repo {
		return nil, fmt.Errorf("not a git repository: %s (--staged needs git)", abs)
	}

	// A secret can be in the index after it has left the working tree, so the
	// default scan reads staged changes too.
	if repo {
		files, err := scanStaged(root, ig, r, &found)
		if err != nil {
			return nil, err
		}
		if opts.Staged {
			r.Mode, r.FilesScanned = "staged", files
		} else if !opts.NoHistory {
			r.Mode = "tree+history"
			if err := scanHistory(root, ig, r, &found); err != nil {
				return nil, err
			}
		}
	}

	baseline, err := loadBaseline(opts.Baseline)
	if err != nil {
		return nil, err
	}
	r.finish(found, baseline)
	return r, nil
}

// finish merges repeats of a secret in a file into one finding, drops
// baselined ones, orders by severity and writes the summary.
func (r *Report) finish(found []Finding, baseline map[string]bool) {
	index := map[[2]string]int{}
	var all []Finding
	for _, f := range found {
		key := [2]string{f.secret, f.Path}
		i, seen := index[key]
		if !seen {
			index[key] = len(all)
			all = append(all, f)
		} else if f.Source == "history" { // older each time
			all[i].Commit, all[i].Date = f.Commit, f.Date
			if all[i].Source == "history" {
				all[i].Line = f.Line
			}
		}
	}

	worst := map[string]int{} // one rank per secret keeps its locations together
	for _, f := range all {
		if n := rank(f.Severity); n > worst[f.secret] {
			worst[f.secret] = n
		}
	}
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if worst[a.secret] != worst[b.secret] {
			return worst[a.secret] > worst[b.secret]
		}
		if a.secret != b.secret {
			return a.secret < b.secret
		}
		return a.Path < b.Path
	})

	keys, files := map[string]bool{}, map[string]bool{}
	for _, f := range all {
		sum := sha256.Sum256([]byte(f.Pattern + "\x00" + f.Path + "\x00" + f.secret))
		f.Fingerprint = hex.EncodeToString(sum[:8])
		if baseline[f.Fingerprint] {
			r.Baselined++
			continue
		}
		f.Path = redactPath(f.Path)
		keys[f.secret], files[f.Path] = true, true
		r.Findings = append(r.Findings, f)
	}
	r.Summary = Summary{Keys: len(keys), Files: len(files), Verdict: SummarySentence(len(keys), len(files))}
}

func rank(severity string) int {
	switch severity {
	case patterns.SeverityCritical:
		return 4
	case patterns.SeverityHigh:
		return 3
	case patterns.SeverityPossible:
		return 2
	}
	return 1
}

// redactPath masks a key that is part of a file or folder name.
func redactPath(path string) string {
	for _, h := range patterns.ScanText(path, "") {
		path = strings.ReplaceAll(path, h.Secret, h.Masked)
	}
	return path
}

// loadBaseline reads the fingerprints from a report saved with --json -o.
func loadBaseline(path string) (map[string]bool, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	var saved Report
	err = json.Unmarshal(data, &saved)
	if err == nil && saved.Tool != "leakcheck" {
		err = errors.New("not a leakcheck report")
	}
	if err != nil {
		return nil, fmt.Errorf("baseline %s: %w (create one with: leakcheck --json -o %s)", path, err, path)
	}
	known := map[string]bool{}
	for _, f := range saved.Findings {
		known[f.Fingerprint] = true
	}
	return known, nil
}

// SummarySentence is the one-line verdict shown at the end of every report.
func SummarySentence(keys, files int) string {
	if keys == 0 {
		return "No keys found."
	}
	return fmt.Sprintf("%d %s in %d %s.", keys, plural("key", "keys", keys), files, plural("file", "files", files))
}

func plural(one, many string, n int) string {
	if n == 1 {
		return one
	}
	return many
}

// SameKey reports whether two findings are the same secret. Masked values are
// too short to tell secrets apart.
func (f Finding) SameKey(g Finding) bool {
	return f.Pattern == g.Pattern && f.Masked == g.Masked && f.secret == g.secret
}

// scanText checks consecutive lines, the first of which is line number first.
func scanText(text, path, source, commit, date string, first int) []Finding {
	var out []Finding
	var lines []string
	for _, h := range patterns.ScanText(text, path) {
		if lines == nil {
			lines = strings.Split(text, "\n")
		}
		if hasInlineAllow(lines[h.Line-1]) {
			continue
		}
		out = append(out, Finding{
			Pattern:     h.Pattern.ID,
			Description: h.Pattern.Description,
			Severity:    h.Pattern.Severity,
			Masked:      h.Masked,
			Source:      source,
			Path:        path,
			Line:        first + h.Line - 1,
			Commit:      commit,
			Date:        date,
			RevokeURL:   h.Pattern.RevokeURL,
			Advice:      h.Pattern.Advice,
			secret:      strings.Clone(h.Secret), // do not pin the whole file in memory
		})
	}
	return out
}
