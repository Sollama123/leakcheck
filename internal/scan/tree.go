package scan

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// scanTree scans every file you would actually upload: tracked plus untracked
// non-ignored files inside git (git ls-files -co --exclude-standard), or a
// plain directory walk outside git.
func scanTree(target string, repo bool, ig *ignoreList, opts Options, r *Report) ([]Finding, error) {
	var files []string
	if repo {
		out, err := gitOut(target, "ls-files", "-z", "-co", "--exclude-standard")
		if err != nil {
			return nil, err
		}
		for _, p := range strings.Split(out, "\x00") {
			if p != "" {
				files = append(files, p)
			}
		}
	} else {
		var err error
		files, err = walkFiles(target)
		if err != nil {
			return nil, err
		}
	}

	findings := []Finding{}
	for _, rel := range files {
		rel = filepath.ToSlash(rel)
		if ig.Match(rel) {
			continue
		}
		full := filepath.Join(target, filepath.FromSlash(rel))
		fi, err := os.Stat(full)
		if err != nil {
			if os.IsNotExist(err) && repo {
				continue // tracked but deleted from the working tree
			}
			r.Skipped.Unreadable++
			continue
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		if fi.Size() > opts.MaxFileBytes {
			r.Skipped.Large++
			continue
		}
		data, err := os.ReadFile(full)
		if err != nil {
			r.Skipped.Unreadable++
			continue
		}
		if len(data) > int(opts.MaxFileBytes) {
			r.Skipped.Large++
			continue
		}
		if isBinary(data) {
			r.Skipped.Binary++
			continue
		}
		r.FilesScanned++
		findings = append(findings, scanText(string(data), rel, "tree", "", "")...)
	}
	return findings, nil
}

// walkFiles lists regular files under root for the non-git fallback. It skips
// .git, .hg, .svn and node_modules; everything else (including dotfiles such
// as .env) is scanned. Nothing is ignored by default.
func walkFiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".hg", ".svn", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", root, err)
	}
	return files, nil
}

// isBinary reports whether data looks binary: a NUL byte in the first 8 KB.
func isBinary(data []byte) bool {
	probe := data
	if len(probe) > binaryProbeBytes {
		probe = probe[:binaryProbeBytes]
	}
	return bytes.IndexByte(probe, 0) >= 0
}
