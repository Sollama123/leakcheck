package output

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/macshed/leakcheck/internal/scan"
)

// renderTextStyled is the interactive-terminal report: one box per secret with
// a color-coded severity badge, dim metadata and a clickable (OSC 8) revoke
// link. Everything it prints is also in the plain report.
func renderTextStyled(w io.Writer, r *scan.Report) error {
	bw := bufio.NewWriter(w)
	bold := lipgloss.NewStyle().Bold(true)
	dim := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))

	meta := []string{fmt.Sprintf("%d %s", r.FilesScanned, plural("file", "files", r.FilesScanned))}
	if r.CommitsScanned > 0 {
		meta = append(meta, fmt.Sprintf("%d %s", r.CommitsScanned, plural("commit", "commits", r.CommitsScanned)))
	}
	meta = append(meta, modePhrase(r))
	fmt.Fprintf(bw, "%s %s\n%s\n", bold.Render("leakcheck"), clean(r.ScannedPath), dim.Render(strings.Join(meta, " · ")))
	for _, n := range notes(r) {
		fmt.Fprintln(bw, lipgloss.NewStyle().Foreground(lipgloss.Color("214")).Render("note: "+n))
	}

	for _, key := range byKey(r.Findings) {
		f := key[0]
		lines := []string{severityBadge(f.Severity) + " " + bold.Render(f.Description) + "  " + clean(f.Masked)}
		for _, g := range key {
			loc := clean(g.Path) + ":" + strconv.Itoa(g.Line)
			if where := whereLabel(r, g); where != "" {
				loc += "  " + dim.Render(where)
			}
			lines = append(lines, " "+loc)
		}
		if f.RevokeURL != "" {
			lines = append(lines, " "+dim.Render("revoke:")+" "+hyperlink(f.RevokeURL, f.RevokeURL))
		}
		if f.Advice != "" {
			lines = append(lines, " "+dim.Render("how:   ")+" "+f.Advice)
		}
		_, border := severityPalette(f.Severity)
		card := lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color(border)).
			Padding(0, 1).
			Render(lipgloss.JoinVertical(lipgloss.Left, lines...))
		fmt.Fprintf(bw, "\n%s\n", card)
	}

	verdictColor := "42"
	if len(r.Findings) > 0 {
		verdictColor = "196"
	}
	fmt.Fprintf(bw, "\n%s\n", lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(verdictColor)).Render(r.Summary.Verdict))
	if len(r.Findings) > 0 {
		for i, s := range nextSteps(r) {
			fmt.Fprintf(bw, "  %d. %s\n", i+1, s)
		}
		fmt.Fprintln(bw, dim.Render(falseAlarm))
	}
	return bw.Flush()
}

// severityBadge returns the uppercase severity as an inverse badge: a bold
// label on the severity's background color.
func severityBadge(severity string) string {
	fg, bg := severityPalette(severity)
	return lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color(fg)).
		Background(lipgloss.Color(bg)).
		Padding(0, 1).
		Render(strings.ToUpper(severity))
}

// severityPalette returns ANSI 256 color indexes (text, background/border) for
// a severity. Text is picked to stay readable on the background.
func severityPalette(severity string) (fg, bg string) {
	switch severity {
	case "critical":
		return "231", "160"
	case "high":
		return "16", "208"
	case "info":
		return "16", "39"
	case "possible":
		return "231", "141"
	default:
		return "16", "244"
	}
}

// hyperlink wraps text in an OSC 8 terminal hyperlink.
func hyperlink(url, text string) string {
	return "\x1b]8;;" + url + "\x1b\\" + text + "\x1b]8;;\x1b\\"
}
