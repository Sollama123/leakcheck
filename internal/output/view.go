// Package output renders a scan.Report as human text, JSON or self-contained HTML.
package output

import (
	"fmt"

	"github.com/Sollama123/leakcheck/internal/scan"
)

type viewFinding struct {
	scan.Finding
	Location string // "line 12" for tree/staged, "path:12" for history
}

type viewGroup struct {
	key      string
	Header   string
	Findings []viewFinding
}

type viewSection struct {
	Source string
	Title  string
	Count  int
	Groups []viewGroup
}

// buildSections groups findings the way humans read them: by file for the
// working tree and staged changes, by commit for git history.
func buildSections(r *scan.Report) []viewSection {
	defs := []struct{ source, title string }{
		{"tree", "WORKING TREE"},
		{"staged", "STAGED CHANGES"},
		{"history", "GIT HISTORY"},
	}
	var sections []viewSection
	for _, def := range defs {
		sec := viewSection{Source: def.source, Title: def.title}
		for _, f := range r.Findings {
			if f.Source != def.source {
				continue
			}
			key, header, loc := f.Path, f.Path, fmt.Sprintf("line %d", f.Line)
			if def.source == "history" {
				key = f.Commit
				header = "commit " + shortSHA(f.Commit) + dateSuffix(f.Date)
				loc = fmt.Sprintf("%s:%d", f.Path, f.Line)
			}
			if len(sec.Groups) == 0 || sec.Groups[len(sec.Groups)-1].key != key {
				sec.Groups = append(sec.Groups, viewGroup{key: key, Header: header})
			}
			g := &sec.Groups[len(sec.Groups)-1]
			g.Findings = append(g.Findings, viewFinding{Finding: f, Location: loc})
			sec.Count++
		}
		if sec.Count > 0 {
			sections = append(sections, sec)
		}
	}
	return sections
}

func shortSHA(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}

func dateSuffix(date string) string {
	if len(date) >= 10 {
		return " · " + date[:10]
	}
	if date != "" {
		return " · " + date
	}
	return ""
}
