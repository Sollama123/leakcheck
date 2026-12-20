package output

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/Sollama123/leakcheck/internal/patterns"
	"github.com/Sollama123/leakcheck/internal/scan"
)

func sampleReport() *scan.Report {
	r := &scan.Report{
		SchemaVersion:  scan.SchemaVersion,
		Tool:           "leakcheck",
		ToolVersion:    scan.Version,
		ScannedPath:    "/Users/sam/demo-app",
		Mode:           "tree+history",
		Repository:     true,
		GeneratedAt:    "2026-12-19T21:00:00Z",
		FilesScanned:   42,
		CommitsScanned: 7,
		Skipped:        scan.Skipped{Binary: 2, Large: 1},
		Findings: []scan.Finding{
			{
				Pattern: "openrouter", Description: "OpenRouter API key", Severity: "critical",
				Masked: "sk-or-v1…a3f2", Source: "tree", Path: "config.js", Line: 3,
				Context:   `const key = "sk-or-v1…a3f2";`,
				RevokeURL: "https://openrouter.ai/settings/keys",
			},
			{
				Pattern: "openai-legacy", Description: "OpenAI-style legacy sk- key", Severity: "high",
				Masked: "sk-AbCd…9zYx", Source: "history", Path: "old.js", Line: 1,
				Commit: "9f2c1ab8e4d5c6b7a8f9e0d1c2b3a4f5e6d7c8b9", Date: "2026-12-18T10:11:12-05:00",
				Context:   `const old = "sk-AbCd…9zYx";`,
				RevokeURL: "https://platform.openai.com/api-keys",
				Advice:    "If this key belongs to another provider, revoke it there.",
			},
		},
	}
	r.Summary = scan.Summary{
		Keys:    2,
		Files:   2,
		Verdict: scan.SummarySentence(2, 2),
	}
	return r
}

func cleanReport() *scan.Report {
	r := &scan.Report{
		SchemaVersion: scan.SchemaVersion, Tool: "leakcheck", ToolVersion: scan.Version,
		ScannedPath: "/Users/sam/clean-app", Mode: "tree+history", Repository: true,
		GeneratedAt: "2026-12-19T21:00:00Z", Findings: []scan.Finding{},
	}
	r.Summary = scan.Summary{Keys: 0, Files: 0, Verdict: scan.SummarySentence(0, 0)}
	return r
}

func renderText(t *testing.T, r *scan.Report, color bool) string {
	t.Helper()
	var buf bytes.Buffer
	if err := RenderText(&buf, r, color); err != nil {
		t.Fatalf("RenderText: %v", err)
	}
	return buf.String()
}

func TestRenderTextGroupsAndIncludesRevoke(t *testing.T) {
	out := renderText(t, sampleReport(), false)
	for _, want := range []string{
		"leakcheck · /Users/sam/demo-app",
		"42 files scanned · 7 commits scanned · working tree + git history",
		"skipped 2 binary, 1 over 2 MB",
		"WORKING TREE (1 finding)",
		"\n  config.js\n",
		"line 3 · [critical] OpenRouter API key",
		"key      sk-or-v1…a3f2",
		`context  const key = "sk-or-v1…a3f2";`,
		"Revoke:  https://openrouter.ai/settings/keys",
		"GIT HISTORY (1 finding)",
		"commit 9f2c1ab · 2026-12-18",
		"old.js:1 · [high] OpenAI-style legacy sk- key",
		"key      sk-AbCd…9zYx",
		"Revoke:  https://platform.openai.com/api-keys",
		"Advice   If this key belongs to another provider, revoke it there.",
		"2 keys in 2 files. If any of these was ever pushed or shared, treat it as leaked: revoke it, then rotate.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q\n---\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"STAGED CHANGES", "\x1b[", "sk-or-v1-8f3a1c9d"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("text output should not contain %q\n---\n%s", unwanted, out)
		}
	}
}

func TestRenderTextCleanReport(t *testing.T) {
	out := renderText(t, cleanReport(), false)
	if !strings.Contains(out, "0 keys in 0 files. Nothing to revoke.") {
		t.Fatalf("clean report missing verdict:\n%s", out)
	}
	for _, unwanted := range []string{"WORKING TREE", "GIT HISTORY", "STAGED CHANGES", "finding)"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("clean report should not have a section: %q\n%s", unwanted, out)
		}
	}
	if strings.Contains(out, "\x1b[") {
		t.Errorf("color leaked into non-color output")
	}
}

func TestRenderTextGroupsSameFileOnce(t *testing.T) {
	r := cleanReport()
	r.Findings = []scan.Finding{
		{Pattern: "openrouter", Description: "OpenRouter API key", Severity: "critical", Masked: "sk-or-v1…aaa1", Source: "tree", Path: "src/a.js", Line: 3, Context: "c1", RevokeURL: "https://openrouter.ai/settings/keys"},
		{Pattern: "google", Description: "Google API key", Severity: "high", Masked: "AIzaSyAB…bbb2", Source: "tree", Path: "src/a.js", Line: 9, Context: "c2", RevokeURL: "https://console.cloud.google.com/apis/credentials"},
		{Pattern: "discord-webhook", Description: "Discord webhook URL", Severity: "high", Masked: "https://…cccc", Source: "tree", Path: "src/b.js", Line: 1, Context: "c3", Advice: "Delete the webhook."},
	}
	r.Summary = scan.Summary{Keys: 3, Files: 2, Verdict: scan.SummarySentence(3, 2)}
	out := renderText(t, r, false)
	if n := strings.Count(out, "\n  src/a.js\n"); n != 1 {
		t.Errorf("src/a.js header should appear once, got %d\n%s", n, out)
	}
	if n := strings.Count(out, "\n  src/b.js\n"); n != 1 {
		t.Errorf("src/b.js header should appear once, got %d\n%s", n, out)
	}
	if !strings.Contains(out, "line 9 · [high] Google API key") {
		t.Errorf("second finding in the same file missing:\n%s", out)
	}
	if !strings.Contains(out, "Revoke:  Delete the webhook.") {
		t.Errorf("advice-only finding should print on the Revoke line:\n%s", out)
	}
	if strings.Contains(out, "Advice") {
		t.Errorf("advice-only finding should not repeat the advice:\n%s", out)
	}
}

func TestRenderTextColorAndNotes(t *testing.T) {
	r := sampleReport()
	r.HistoryTruncated = true
	out := renderText(t, r, true)
	if !strings.Contains(out, "\x1b[") {
		t.Errorf("color=true output has no ANSI escapes")
	}
	if !strings.Contains(out, "older commits were NOT checked") {
		t.Errorf("truncation note missing:\n%s", out)
	}
	plain := renderText(t, r, false)
	if !strings.Contains(plain, "older commits were NOT checked") || strings.Contains(plain, "\x1b[") {
		t.Errorf("plain truncation output wrong:\n%s", plain)
	}
}

func TestRenderTextStagedMode(t *testing.T) {
	r := cleanReport()
	r.Mode = "staged"
	r.Findings = []scan.Finding{{
		Pattern: "slack", Description: "Slack token", Severity: "high", Masked: "xoxb-123…abcd",
		Source: "staged", Path: "bot.js", Line: 2, Context: "const t = ...", RevokeURL: "https://api.slack.com/apps",
	}}
	r.Summary = scan.Summary{Keys: 1, Files: 1, Verdict: scan.SummarySentence(1, 1)}
	out := renderText(t, r, false)
	if !strings.Contains(out, "staged changes only") || !strings.Contains(out, "STAGED CHANGES (1 finding)") {
		t.Fatalf("staged text output wrong:\n%s", out)
	}
	if strings.Contains(out, "GIT HISTORY") || strings.Contains(out, "WORKING TREE") {
		t.Fatalf("staged output should not show other sections:\n%s", out)
	}
}

func TestRenderJSONStableSchema(t *testing.T) {
	var buf bytes.Buffer
	r := sampleReport()
	if err := RenderJSON(&buf, r); err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	raw := buf.String()

	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, raw)
	}
	topKeys := []string{
		"schema_version", "tool", "tool_version", "scanned_path", "mode", "repository",
		"generated_at", "files_scanned", "commits_scanned", "history_truncated",
		"skipped", "findings", "summary",
	}
	for _, k := range topKeys {
		if _, ok := doc[k]; !ok {
			t.Errorf("JSON missing top-level key %q", k)
		}
	}
	if doc["schema_version"].(float64) != 1 {
		t.Errorf("schema_version = %v, want 1", doc["schema_version"])
	}
	findings := doc["findings"].([]any)
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(findings))
	}
	f0 := findings[0].(map[string]any)
	for _, k := range []string{
		"pattern", "description", "severity", "masked", "source", "path", "line",
		"context", "revoke_url",
	} {
		if _, ok := f0[k]; !ok {
			t.Errorf("finding missing key %q", k)
		}
	}
	if _, exists := f0["commit"]; exists {
		t.Errorf("tree finding should omit commit, got %v", f0["commit"])
	}
	f1 := findings[1].(map[string]any)
	if f1["commit"] == "" || f1["date"] == "" || f1["advice"] == "" {
		t.Errorf("history finding missing commit/date/advice: %v", f1)
	}
	summary := doc["summary"].(map[string]any)
	if summary["keys"].(float64) != 2 || summary["files"].(float64) != 2 {
		t.Errorf("summary = %v", summary)
	}
	if !strings.Contains(summary["verdict"].(string), "revoke it, then rotate.") {
		t.Errorf("verdict = %v", summary["verdict"])
	}
	if strings.Contains(raw, "sk-or-v1-8f3a") {
		t.Errorf("JSON contains a raw secret")
	}

	// JSON must round-trip into the Report type without losing fields.
	var back scan.Report
	if err := json.Unmarshal([]byte(raw), &back); err != nil {
		t.Fatalf("round-trip unmarshal: %v", err)
	}
	if len(back.Findings) != 2 || back.Findings[0].Masked != "sk-or-v1…a3f2" || back.Summary.Keys != 2 {
		t.Fatalf("round-trip lost data: %+v", back)
	}
}

func TestRenderJSONEmptyFindingsIsArrayNotNull(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderJSON(&buf, cleanReport()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"findings": []`) {
		t.Fatalf("empty findings should be [], got:\n%s", buf.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["findings"].([]any); !ok {
		t.Fatalf("findings is not an array: %T", doc["findings"])
	}
}

var anchorTag = regexp.MustCompile(`<a [^>]*>.*?</a>`)

func TestRenderHTMLIsSelfContainedAndEscapes(t *testing.T) {
	r := sampleReport()
	r.Findings[0].Context = `const x = "<script>alert(1)</script>"; const key = "sk-or-v1…a3f2";`
	r.Findings[0].Path = `weird & <b>name.js`
	r.Findings[0].Description = `OpenRouter <key>`
	var buf bytes.Buffer
	if err := RenderHTML(&buf, r); err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	doc := buf.String()

	for _, want := range []string{
		"<!doctype html>",
		"leakcheck report",
		"2 leaked keys found",
		"2 keys in 2 files. If any of these was ever pushed or shared, treat it as leaked: revoke it, then rotate.",
		"sk-or-v1…a3f2",
		`href="https://openrouter.ai/settings/keys"`,
		`href="https://platform.openai.com/api-keys"`,
		"weird &amp; &lt;b&gt;name.js",
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"OpenRouter &lt;key&gt;",
		"GIT HISTORY",
		"@media print",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	for _, bad := range []string{
		"<script", "<link", "src=", "@import", "url(", "<img", "<iframe",
		"const x = \"<script>",
	} {
		if strings.Contains(strings.ToLower(doc), strings.ToLower(bad)) {
			t.Errorf("HTML must not contain %q", bad)
		}
	}
	// The only absolute URLs may be revoke links the reader can choose to open:
	// drop the anchors and nothing remote may remain in the document.
	stripped := anchorTag.ReplaceAllString(doc, "")
	if strings.Contains(stripped, "http://") || strings.Contains(stripped, "https://") {
		t.Errorf("HTML references a remote URL outside revoke anchors")
	}
	if strings.Contains(doc, "sk-or-v1-8f3a1c9d") {
		t.Errorf("HTML contains a raw secret")
	}
}

func TestRenderHTMLCleanReport(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderHTML(&buf, cleanReport()); err != nil {
		t.Fatal(err)
	}
	doc := buf.String()
	for _, want := range []string{"No leaked keys found", "0 keys in 0 files. Nothing to revoke.", `class="verdict good"`} {
		if !strings.Contains(doc, want) {
			t.Errorf("clean HTML missing %q", want)
		}
	}
	if strings.Contains(doc, `<article class="finding`) {
		t.Errorf("clean HTML should have no findings")
	}
}

func TestRenderHTMLMentionsTruncation(t *testing.T) {
	r := sampleReport()
	r.HistoryTruncated = true
	var buf bytes.Buffer
	if err := RenderHTML(&buf, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "older commits were NOT checked") {
		t.Errorf("truncation note missing from HTML")
	}
}

func TestRenderPatternsListsWholeTable(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderPatterns(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, p := range patterns.Table {
		if !strings.Contains(out, p.ID) {
			t.Errorf("--patterns output missing id %q", p.ID)
		}
		if p.RevokeURL != "" && !strings.Contains(out, p.RevokeURL) {
			t.Errorf("--patterns output missing revoke URL %q", p.RevokeURL)
		}
		if p.RevokeURL == "" && p.Advice != "" && !strings.Contains(out, p.Advice) {
			t.Errorf("--patterns output missing advice for %q", p.ID)
		}
	}
}
