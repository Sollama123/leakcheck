package output

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/Sollama123/leakcheck/internal/patterns"
	"github.com/Sollama123/leakcheck/internal/scan"
)

// RenderText writes the grouped human report. color enables ANSI styling and
// should only be on for a terminal.
func RenderText(w io.Writer, r *scan.Report, color bool) error {
	bw := bufio.NewWriter(w)
	bold := func(s string) string { return style(color, "1", s) }
	dim := func(s string) string { return style(color, "2", s) }
	sev := func(s string) string { return style(color, severityColor(s), "["+s+"]") }

	fmt.Fprintf(bw, "%s · %s\n", bold("leakcheck"), r.ScannedPath)

	var meta []string
	if r.FilesScanned > 0 {
		meta = append(meta, fmt.Sprintf("%d %s scanned", r.FilesScanned, plural("file", "files", r.FilesScanned)))
	}
	if r.CommitsScanned > 0 {
		meta = append(meta, fmt.Sprintf("%d %s scanned", r.CommitsScanned, plural("commit", "commits", r.CommitsScanned)))
	}
	meta = append(meta, modePhrase(r))
	if skip := skippedPhrase(r); skip != "" {
		meta = append(meta, skip)
	}
	fmt.Fprintln(bw, strings.Join(meta, " · "))

	if r.HistoryTruncated {
		fmt.Fprintln(bw, dim("note: history scan hit its safety cap — older commits were NOT checked."))
	}

	for _, sec := range buildSections(r) {
		fmt.Fprintf(bw, "\n%s (%d %s)\n", bold(sec.Title), sec.Count, plural("finding", "findings", sec.Count))
		for gi, g := range sec.Groups {
			if gi > 0 {
				fmt.Fprintln(bw)
			}
			fmt.Fprintf(bw, "  %s\n", bold(g.Header))
			for fi, f := range g.Findings {
				if fi > 0 {
					fmt.Fprintln(bw)
				}
				fmt.Fprintf(bw, "    %s · %s %s\n", f.Location, sev(f.Severity), f.Description)
				fmt.Fprintf(bw, "        %s %s\n", dim(pad("key", 8)), f.Masked)
				if f.Context != "" {
					fmt.Fprintf(bw, "        %s %s\n", dim(pad("context", 8)), f.Context)
				}
				switch {
				case f.RevokeURL != "":
					fmt.Fprintf(bw, "        %s %s\n", dim(pad("Revoke:", 8)), f.RevokeURL)
					if f.Advice != "" {
						fmt.Fprintf(bw, "        %s %s\n", dim(pad("Advice", 8)), f.Advice)
					}
				case f.Advice != "":
					fmt.Fprintf(bw, "        %s %s\n", dim(pad("Revoke:", 8)), f.Advice)
				}
			}
		}
	}

	verdict := r.Summary.Verdict
	if len(r.Findings) > 0 {
		verdict = style(color, "1;31", verdict)
	} else {
		verdict = style(color, "1;32", verdict)
	}
	fmt.Fprintf(bw, "\n%s\n", verdict)
	return bw.Flush()
}

func modePhrase(r *scan.Report) string {
	switch r.Mode {
	case "staged":
		return "staged changes only"
	case "tree+history":
		return "working tree + git history"
	default:
		if r.Repository {
			return "working tree only (history skipped)"
		}
		return "working tree only (not a git repository)"
	}
}

func skippedPhrase(r *scan.Report) string {
	var parts []string
	if r.Skipped.Binary > 0 {
		parts = append(parts, fmt.Sprintf("%d binary", r.Skipped.Binary))
	}
	if r.Skipped.Large > 0 {
		parts = append(parts, fmt.Sprintf("%d over 2 MB", r.Skipped.Large))
	}
	if r.Skipped.Unreadable > 0 {
		parts = append(parts, fmt.Sprintf("%d unreadable", r.Skipped.Unreadable))
	}
	if len(parts) == 0 {
		return ""
	}
	return "skipped " + strings.Join(parts, ", ")
}

func severityColor(s string) string {
	switch s {
	case "critical":
		return "1;31"
	case "high":
		return "33"
	case "info":
		return "36"
	default:
		return "35"
	}
}

func style(color bool, code, s string) string {
	if !color || code == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func pad(s string, width int) string {
	if len(s) >= width {
		return s
	}
	return s + strings.Repeat(" ", width-len(s))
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
	fmt.Fprintln(bw, "leakcheck patterns · id · severity · what it finds · revoke / rotate")
	fmt.Fprintln(bw)
	for _, p := range patterns.Table {
		target := p.RevokeURL
		if target == "" {
			target = p.Advice
		}
		fmt.Fprintf(bw, "%-22s %-9s %-46s %s\n", p.ID, p.Severity, p.Description, target)
	}
	fmt.Fprintln(bw)
	fmt.Fprintln(bw, "Revoke links are best-effort; see the README for the VERIFY list and for patterns with no single page.")
	return bw.Flush()
}
