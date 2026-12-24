// Package output renders a scan.Report as human text, JSON, HTML or SARIF.
package output

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/macshed/leakcheck/internal/patterns"
	"github.com/macshed/leakcheck/internal/scan"
)

// RenderText writes the human report: one block per secret, then what to do.
// color enables ANSI styling and should only be on for a terminal; without it
// the output is plain text (no escape codes at all).
func RenderText(w io.Writer, r *scan.Report, color bool) error {
	if color {
		return renderTextStyled(w, r)
	}
	return renderTextPlain(w, r)
}

func renderTextPlain(w io.Writer, r *scan.Report) error {
	color := false // plain path: style() is a no-op
	bw := bufio.NewWriter(w)
	bold := func(s string) string { return s }
	dim := func(s string) string { return s }

	meta := []string{fmt.Sprintf("%d %s", r.FilesScanned, plural("file", "files", r.FilesScanned))}
	if r.CommitsScanned > 0 {
		meta = append(meta, fmt.Sprintf("%d %s", r.CommitsScanned, plural("commit", "commits", r.CommitsScanned)))
	}
	meta = append(meta, modePhrase(r))
	fmt.Fprintf(bw, "%s %s\n%s\n", bold("leakcheck"), clean(r.ScannedPath), dim(strings.Join(meta, " · ")))
	for _, note := range notes(r) {
		fmt.Fprintln(bw, style(color, "33", "note: "+note))
	}

	for _, key := range byKey(r.Findings) {
		f := key[0]
		fmt.Fprintf(bw, "\n%s  %s  %s\n", style(color, severityColor(f.Severity), strings.ToUpper(f.Severity)), bold(f.Description), f.Masked)
		for _, f := range key {
			fmt.Fprintf(bw, "  %s:%d", clean(f.Path), f.Line)
			if where := whereLabel(r, f); where != "" {
				fmt.Fprintf(bw, "  %s", dim(where))
			}
			fmt.Fprintln(bw)
		}
		writeRemedy(bw, dim, f.RevokeURL, f.Advice)
	}

	verdictColor := "1;32"
	if len(r.Findings) > 0 {
		verdictColor = "1;31"
	}
	fmt.Fprintf(bw, "\n%s\n", style(color, verdictColor, r.Summary.Verdict))
	if len(r.Findings) > 0 {
		for i, s := range nextSteps(r) {
			fmt.Fprintf(bw, "  %d. %s\n", i+1, s)
		}
		fmt.Fprintln(bw, dim(falseAlarm))
	}
	return bw.Flush()
}

const falseAlarm = "False alarm? Add leakcheck:allow on that line or list it in .leakcheckignore."

// byKey splits findings into one group per secret; those are adjacent.
func byKey(findings []scan.Finding) [][]scan.Finding {
	var out [][]scan.Finding
	for i, f := range findings {
		if i == 0 || !f.SameKey(findings[i-1]) {
			out = append(out, nil)
		}
		out[len(out)-1] = append(out[len(out)-1], f)
	}
	return out
}

func whereLabel(r *scan.Report, f scan.Finding) string {
	switch {
	case r.Mode == "since":
		return "added in " + commitLabel(f)
	case r.Mode == "github" && f.Source == "history":
		return "in history or on another branch: " + commitLabel(f)
	case f.Source == "history":
		return "deleted, but still in history: " + commitLabel(f)
	case f.Commit != "":
		return "also in history: " + commitLabel(f)
	case f.Source == "staged":
		return "staged"
	case r.Mode == "tree+history":
		return "not committed"
	}
	return ""
}

func nextSteps(r *scan.Report) []string {
	steps := []string{"Revoke each key. Deleting the line does not undo a leak.", "Move the new key into an environment variable or an ignored file."}
	for _, f := range r.Findings {
		if f.Commit != "" {
			return append(steps, "Then clean git history (git filter-repo, or BFG) and force-push.")
		}
	}
	return steps
}

func writeRemedy(w io.Writer, dim func(string) string, url, advice string) {
	if url != "" {
		fmt.Fprintf(w, "  %s %s\n", dim("revoke:"), url)
	}
	if advice != "" {
		fmt.Fprintf(w, "  %s %s\n", dim("how:   "), advice)
	}
}

func commitLabel(f scan.Finding) string {
	s := f.Commit
	if len(s) > 7 {
		s = s[:7]
	}
	if len(f.Date) >= 10 {
		s += " " + f.Date[:10]
	}
	return s
}

// notes lists what the scan could not check.
func notes(r *scan.Report) []string {
	var out []string
	for _, e := range r.RepoErrors {
		out = append(out, "NOT scanned: "+clean(e))
	}
	if r.Shallow {
		out = append(out, "shallow clone, older commits were NOT checked (git fetch --unshallow)")
	}
	var skipped []string
	for _, s := range []struct {
		n     int
		label string
	}{{r.Skipped.Binary, "binary"}, {r.Skipped.Large, "too large"}, {r.Skipped.Unreadable, "unreadable"}, {r.Skipped.Submodules, "nested repos (scan separately)"}} {
		if s.n > 0 {
			skipped = append(skipped, fmt.Sprintf("%d %s", s.n, s.label))
		}
	}
	if len(skipped) > 0 {
		out = append(out, "skipped "+strings.Join(skipped, ", "))
	}
	if r.Baselined > 0 {
		out = append(out, fmt.Sprintf("%d hidden by the baseline", r.Baselined))
	}
	return out
}

// clean stops a hostile file name from sending control codes to the terminal.
func clean(s string) string {
	return strings.Map(func(c rune) rune {
		if unicode.IsControl(c) || unicode.Is(unicode.Bidi_Control, c) {
			return '?'
		}
		return c
	}, s)
}

func modePhrase(r *scan.Report) string {
	switch {
	case r.Mode == "text":
		return "text only"
	case r.Mode == "github":
		return fmt.Sprintf("%d GitHub %s", len(r.Repositories), plural("repository", "repositories", len(r.Repositories)))
	case r.Mode == "since":
		return "commits since " + clean(r.Since)
	case r.Mode == "staged":
		return "staged changes only"
	case r.Mode == "tree+history":
		return "files + staged + git history"
	case r.Repository:
		return "files + staged (history skipped)"
	default:
		return "files only (no git history)"
	}
}

func severityColor(s string) string {
	switch s {
	case "critical":
		return "1;31"
	case "high":
		return "1;33"
	case "info":
		return "36"
	default:
		return "35"
	}
}

func style(color bool, code, s string) string {
	if !color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func plural(one, many string, n int) string {
	if n == 1 {
		return one
	}
	return many
}

// RenderPatterns lists every pattern with its severity and revoke/rotate target.
func RenderPatterns(w io.Writer) error {
	bw := bufio.NewWriter(w)
	plain := func(s string) string { return s }
	for _, p := range patterns.Table {
		fmt.Fprintf(bw, "%s · %s · %s\n", p.ID, p.Severity, p.Description)
		writeRemedy(bw, plain, p.RevokeURL, p.Advice)
	}
	return bw.Flush()
}
