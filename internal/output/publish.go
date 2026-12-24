package output

import (
	"bufio"
	"fmt"
	"io"

	"github.com/macshed/leakcheck/internal/publish"
)

// RenderPublish writes the readiness checklist for making a repository public.
// color enables ANSI styling and should only be on for a terminal.
func RenderPublish(w io.Writer, r *publish.Result, color bool) error {
	bw := bufio.NewWriter(w)
	bold := func(s string) string { return style(color, "1", s) }
	dim := func(s string) string { return style(color, "2", s) }

	fmt.Fprintf(bw, "%s %s  %s\n", bold("leakcheck publish"), clean(r.Root),
		dim(fmt.Sprintf("%d %s", r.Commits, plural("commit", "commits", r.Commits))))
	for _, c := range r.Checks {
		mark, markColor := "PASS", "32"
		if !c.Passed {
			mark, markColor = "FAIL", "1;31"
		}
		fmt.Fprintf(bw, "\n  %s  %s  %s\n", style(color, markColor, mark), bold(fmt.Sprintf("%-14s", c.Title)), c.Summary)
		for _, item := range c.Items {
			fmt.Fprintf(bw, "        %s\n", clean(item))
		}
		if !c.Passed && c.Fix != "" {
			fmt.Fprintf(bw, "        %s %s\n", dim("fix:"), c.Fix)
		}
	}

	fmt.Fprintln(bw)
	if failed := r.Failed(); failed > 0 {
		fmt.Fprintln(bw, style(color, "1;31", fmt.Sprintf("Not ready to publish: %d of %d checks need attention.", failed, len(r.Checks))))
	} else {
		fmt.Fprintln(bw, style(color, "1;32", fmt.Sprintf("Ready to publish: all %d checks passed.", len(r.Checks))))
	}
	return bw.Flush()
}
