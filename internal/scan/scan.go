package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Sollama123/leakcheck/internal/patterns"
)

// Run scans opts.Path and returns a report. A directory that is not a git
// repository is not an error: its files are scanned and history is skipped.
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
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", opts.Path)
	}
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = defaultMaxFileBytes
	}
	if opts.MaxHistoryCommits <= 0 {
		opts.MaxHistoryCommits = defaultMaxHistoryCommits
	}
	if opts.MaxHistoryBytes <= 0 {
		opts.MaxHistoryBytes = defaultMaxHistoryBytes
	}

	ig, err := loadIgnore(filepath.Join(abs, ignoreFileName))
	if err != nil {
		return nil, err
	}

	repo := isRepo(abs)
	r := &Report{
		SchemaVersion: SchemaVersion,
		Tool:          "leakcheck",
		ToolVersion:   Version,
		ScannedPath:   abs,
		Mode:          "tree",
		Repository:    repo,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Findings:      []Finding{},
	}

	if opts.Staged {
		if !repo {
			return nil, fmt.Errorf("not a git repository: %s (--staged needs git)", abs)
		}
		r.Mode = "staged"
		res, err := scanStaged(abs, ig)
		if err != nil {
			return nil, err
		}
		r.Findings = res.Findings
		r.FilesScanned = len(res.Files)
		r.finish()
		return r, nil
	}

	treeFindings, err := scanTree(abs, repo, ig, opts, r)
	if err != nil {
		return nil, err
	}
	r.Findings = append(r.Findings, treeFindings...)

	if repo && !opts.NoHistory {
		r.Mode = "tree+history"
		res, err := scanHistory(abs, ig, opts.MaxHistoryCommits, opts.MaxHistoryBytes)
		if err != nil {
			return nil, err
		}
		r.Findings = append(r.Findings, res.Findings...)
		r.CommitsScanned = res.Commits
		r.HistoryTruncated = res.Truncated
	}

	r.finish()
	return r, nil
}

func (r *Report) finish() {
	files := make(map[string]struct{}, len(r.Findings))
	for _, f := range r.Findings {
		files[f.Path] = struct{}{}
	}
	r.Summary.Keys = len(r.Findings)
	r.Summary.Files = len(files)
	r.Summary.Verdict = SummarySentence(r.Summary.Keys, r.Summary.Files)
}

// SummarySentence is the one-line verdict shown at the end of every report.
func SummarySentence(keys, files int) string {
	if keys == 0 {
		return "0 keys in 0 files. Nothing to revoke."
	}
	return fmt.Sprintf("%d %s in %d %s. If any of these was ever pushed or shared, treat it as leaked: revoke it, then rotate.",
		keys, plural("key", "keys", keys), files, plural("file", "files", files))
}

func plural(one, many string, n int) string {
	if n == 1 {
		return one
	}
	return many
}

// scanText checks every line of text and returns findings with redacted
// context. commit and date are empty for working-tree and staged scans.
func scanText(text, path, source, commit, date string) []Finding {
	var out []Finding
	lines := strings.Split(text, "\n")
	for i, raw := range lines {
		line := strings.TrimSuffix(raw, "\r")
		out = append(out, scanOneLine(line, path, source, commit, date, i+1)...)
	}
	return out
}

// scanOneLine checks a single line and stamps it with lineNo.
func scanOneLine(line, path, source, commit, date string, lineNo int) []Finding {
	if hasInlineAllow(line) {
		return nil
	}
	hits := patterns.ScanLine(line, path)
	if len(hits) == 0 {
		return nil
	}
	contexts := contextsForLine(line, hits)
	out := make([]Finding, 0, len(hits))
	for j, h := range hits {
		out = append(out, Finding{
			Pattern:     h.Pattern.ID,
			Description: h.Pattern.Description,
			Severity:    h.Pattern.Severity,
			Masked:      h.Masked,
			Source:      source,
			Path:        path,
			Line:        lineNo,
			Commit:      commit,
			Date:        date,
			Context:     contexts[j],
			RevokeURL:   h.Pattern.RevokeURL,
			Advice:      h.Pattern.Advice,
		})
	}
	return out
}

// contextsForLine builds one redacted, windowed context string per hit. Every
// secret on the line is masked, so no context line can leak a neighbouring key.
func contextsForLine(line string, hits []patterns.Hit) []string {
	var sb strings.Builder
	sb.Grow(len(line) + len(hits)*8)
	prev := 0
	positions := make([]int, len(hits))
	for i, h := range hits {
		if h.Start < prev || h.End > len(line) {
			positions[i] = -1
			continue
		}
		sb.WriteString(line[prev:h.Start])
		positions[i] = sb.Len()
		sb.WriteString(h.Masked)
		prev = h.End
	}
	sb.WriteString(line[prev:])
	redacted := sb.String()

	out := make([]string, len(hits))
	for i, h := range hits {
		pos, maskLen := positions[i], len(h.Masked)
		if pos < 0 || pos+maskLen > len(redacted) {
			pos, maskLen = 0, 1
		}
		out[i] = contextWindow(redacted, pos, maskLen)
	}
	return out
}

// contextWindow trims and shortens a line around the masked secret so long
// (minified) lines stay readable, replacing tabs and control characters.
func contextWindow(s string, bytePos, byteLen int) string {
	all := []rune(s)
	rpos := utf8.RuneCountInString(s[:bytePos])
	rmask := utf8.RuneCountInString(s[bytePos : bytePos+byteLen])
	start, end := 0, len(all)
	for start < end && unicode.IsSpace(all[start]) {
		start++
	}
	for end > start && unicode.IsSpace(all[end-1]) {
		end--
	}
	if start >= end {
		return ""
	}
	rpos -= start // position relative to the trimmed window

	const before, after = 48, 64
	prefix, suffix := "", ""
	length := end - start
	if length > before+after+rmask {
		ws := rpos - before
		if ws < 0 {
			ws = 0
		}
		we := ws + before + rmask + after
		if we > length {
			we = length
			ws = we - (before + rmask + after)
			if ws < 0 {
				ws = 0
			}
		}
		if ws > 0 {
			prefix = "…"
			ws++
		}
		if we < length {
			suffix = "…"
			we--
		}
		start += ws
		end = start + (we - ws)
	}
	var b strings.Builder
	b.WriteString(prefix)
	for _, c := range all[start:end] {
		switch {
		case c == '\t':
			b.WriteString("  ")
		case c < 0x20 || c == 0x7f:
			b.WriteByte(' ')
		default:
			b.WriteRune(c)
		}
	}
	b.WriteString(suffix)
	return strings.TrimSpace(b.String())
}
