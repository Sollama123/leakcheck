package output

import (
	"bytes"
	"strings"
	"testing"

	"github.com/macshed/leakcheck/internal/scan"
)

func renderStyled(t *testing.T, r *scan.Report) string {
	t.Helper()
	var buf bytes.Buffer
	if err := RenderText(&buf, r, true); err != nil {
		t.Fatalf("RenderText: %v", err)
	}
	return buf.String()
}

func TestRenderStyledHasBadgesBoxesAndLinks(t *testing.T) {
	r := sampleReport()
	r.Shallow = true
	out := renderStyled(t, r)
	for _, want := range []string{
		"leakcheck",
		"CRITICAL", "HIGH",
		"OpenRouter API key", "sk-or-v1…a3f2",
		"config.js:3", "not committed",
		"revoke:", "how:",
		"https://openrouter.ai/settings/keys",
		"\x1b]8;;https://openrouter.ai/settings/keys\x1b\\", // OSC 8 open
		"\x1b]8;;\x1b\\", // OSC 8 close
		"╭", "╰",         // box border
		"2 keys in 2 files", "git filter-repo", "False alarm",
		"older commits were NOT checked",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("styled output missing %q\n---\n%s", want, out)
		}
	}
}

func TestRenderStyledSanitizesFileNames(t *testing.T) {
	r := sampleReport()
	r.Findings[0].Path = "a\x1b]0;evil.js"
	out := renderStyled(t, r)
	if strings.Contains(out, "\x1b]0;") {
		t.Errorf("title-changing escape from a file name reached the terminal:\n%q", out)
	}
}

func TestRenderStyledNoLinkWhenNoRevokeURL(t *testing.T) {
	r := cleanReport()
	r.Findings = []scan.Finding{{
		Pattern: "generic", Description: "High-entropy string", Severity: "possible",
		Masked: "abcd…wxyz", Source: "tree", Path: "a.txt", Line: 1,
		Advice: "Rotate it wherever it is used.",
	}}
	r.Summary = scan.Summary{Keys: 1, Files: 1, Verdict: scan.SummarySentence(1, 1)}
	out := renderStyled(t, r)
	if strings.Contains(out, "\x1b]8;;") {
		t.Errorf("styled output has a hyperlink for a finding with no revoke URL:\n%q", out)
	}
	if !strings.Contains(out, "POSSIBLE") || !strings.Contains(out, "Rotate it wherever it is used.") {
		t.Errorf("missing badge or advice in styled output:\n%s", out)
	}
}

func TestRenderStyledCleanReportHasNoCard(t *testing.T) {
	out := renderStyled(t, cleanReport())
	if !strings.Contains(out, "0 keys in 0 files. Nothing to revoke.") {
		t.Errorf("clean styled report missing verdict:\n%s", out)
	}
	if strings.Contains(out, "╭") {
		t.Errorf("clean styled report drew a finding card:\n%s", out)
	}
}
