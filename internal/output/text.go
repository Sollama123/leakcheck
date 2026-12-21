// Package output renders a scan.Report as human text, JSON or SARIF.
package output

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/Sollama123/leakcheck/internal/patterns"
	"github.com/Sollama123/leakcheck/internal/scan"
)

// RenderText writes the human report: one block per secret, then what to do.
// color enables ANSI styling and should only be on for a terminal.
func RenderText(w io.Writer, r *scan.Report, color bool) error {
	bw := bufio.NewWriter(w)
	bold := func(s string) string { return style(color, "1", s) }
	dim := func(s string) string { return style(color, "2", s) }

	meta := []string{fmt.Sprintf("%d %s", r.FilesScanned, plural("file", "files", r.FilesScanned))}
	if r.CommitsScanned > 0 {
		meta = append(meta, fmt.Sprintf("%d %s", r.CommitsScanned, plural("commit", "commits", r.CommitsScanned)))
	}
	meta = append(meta, modePhrase(r))
	fmt.Fprintf(bw, "%s %s\n%s\n", bold("leakcheck"), clean(r.ScannedPath), dim(strings.Join(meta, " · ")))
	for _, note := range notes(r) {
		fmt.Fprintln(bw, style(color, "33", "note: "+note))
	}

	seen, inHistory := "", false
	for i, f := range r.Findings {
		// Findings for one secret are adjacent; head each group once.
		if id := f.Pattern + "\x00" + f.Masked; id != seen {
			seen = id
			fmt.Fprintf(bw, "\n%s  %s  %s\n", style(color, severityColor(f.Severity), strings.ToUpper(f.Severity)), bold(f.Description), f.Masked)
		}
		where := ""
		switch {
		case f.Source == "history":
			where = "deleted, but still in history: " + commitLabel(f)
		case f.Commit != "":
			where = "also in history: " + commitLabel(f)
		case f.Source == "staged":
			where = "staged"
		case r.Mode == "tree+history":
			where = "not committed"
		}
		inHistory = inHistory || f.Commit != ""
		fmt.Fprintf(bw, "  %s:%d", clean(f.Path), f.Line)
		if where != "" {
			fmt.Fprintf(bw, "  %s", dim(where))
		}
		fmt.Fprintln(bw)
		// Print how to revoke after the group's last location.
		if i+1 < len(r.Findings) && r.Findings[i+1].Pattern+"\x00"+r.Findings[i+1].Masked == seen {
			continue
		}
		if f.RevokeURL != "" {
			fmt.Fprintf(bw, "  %s %s\n", dim("revoke:"), f.RevokeURL)
		}
		if f.Advice != "" {
			fmt.Fprintf(bw, "  %s %s\n", dim("how:   "), f.Advice)
		}
	}

	if len(r.Findings) == 0 {
		fmt.Fprintf(bw, "\n%s\n", style(color, "1;32", r.Summary.Verdict))
	} else {
		fmt.Fprintf(bw, "\n%s\n", style(color, "1;31", r.Summary.Verdict))
		steps := []string{"Revoke each key. Deleting the line does not undo a leak.", "Move the new key into an environment variable or an ignored file."}
		if inHistory {
			steps = append(steps, "Then clean git history (git filter-repo, or BFG) and force-push.")
		}
		for i, s := range steps {
			fmt.Fprintf(bw, "  %d. %s\n", i+1, s)
		}
		fmt.Fprintln(bw, dim("False alarm? Add a leakcheck:allow comment on the line, or see leakcheck --help."))
	}
	return bw.Flush()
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
	fmt.Fprintln(bw, "id · severity · what it finds · where to revoke")
	fmt.Fprintln(bw)
	for _, p := range patterns.Table {
		target := p.RevokeURL
		if target == "" {
			target = p.Advice
		}
		fmt.Fprintf(bw, "%-22s %-9s %-46s %s\n", p.ID, p.Severity, p.Description, target)
	}
	return bw.Flush()
}
