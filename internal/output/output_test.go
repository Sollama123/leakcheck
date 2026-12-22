package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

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
				RevokeURL: "https://openrouter.ai/settings/keys",
			},
			{
				Pattern: "openai-legacy", Description: "OpenAI-style legacy sk- key", Severity: "high",
				Masked: "sk-AbCd…9zYx", Source: "history", Path: "old.js", Line: 1,
				Commit: "9f2c1ab8e4d5c6b7a8f9e0d1c2b3a4f5e6d7c8b9", Date: "2026-12-18T10:11:12-05:00",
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

func TestRenderTextShowsLocationsAndNextSteps(t *testing.T) {
	out := renderText(t, sampleReport(), false)
	for _, want := range []string{
		"leakcheck /Users/sam/demo-app",
		"42 files · 7 commits · files + staged + git history",
		"note: skipped 2 binary, 1 too large",
		"CRITICAL  OpenRouter API key  sk-or-v1…a3f2",
		"  config.js:3  not committed",
		"revoke: https://openrouter.ai/settings/keys",
		"old.js:1  deleted, but still in history: 9f2c1ab 2026-12-18",
		"how:    If this key belongs to another provider, revoke it there.",
		"2 keys in 2 files. If any of these was ever pushed or shared, treat it as leaked: revoke it, then rotate.\n",
		"False alarm? Add leakcheck:allow",
		"git filter-repo",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q\n---\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b[") {
		t.Errorf("color in non-color output")
	}
}

func TestRenderTextCleanReport(t *testing.T) {
	out := renderText(t, cleanReport(), false)
	if !strings.Contains(out, "0 keys in 0 files. Nothing to revoke.") || strings.Contains(out, "Revoke each") || strings.Contains(out, "False alarm") {
		t.Fatalf("clean report:\n%s", out)
	}
}

func TestRenderTextGroupsOneSecretAndCleansPaths(t *testing.T) {
	r := cleanReport()
	f := scan.Finding{Pattern: "discord-webhook", Description: "Discord webhook URL", Severity: "high", Masked: "https://…cccc", Source: "tree", Path: "a\x1b]0;x.js", Line: 1, Advice: "Delete the webhook."}
	g := f
	g.Path = "b.js"
	r.Findings = []scan.Finding{f, g}
	out := renderText(t, r, false)
	if strings.Count(out, "Discord webhook URL") != 1 || strings.Count(out, "Delete the webhook.") != 1 {
		t.Errorf("one secret should print one heading and one remedy:\n%s", out)
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("control character from a file name reached the terminal: %q", out)
	}
}

func TestRenderTextColorAndNotes(t *testing.T) {
	r := sampleReport()
	r.Shallow = true
	out := renderText(t, r, true)
	if !strings.Contains(out, "\x1b[") {
		t.Errorf("color=true output has no ANSI escapes")
	}
	if !strings.Contains(out, "older commits were NOT checked") {
		t.Errorf("shallow note missing:\n%s", out)
	}
	plain := renderText(t, r, false)
	if !strings.Contains(plain, "older commits were NOT checked") || strings.Contains(plain, "\x1b[") {
		t.Errorf("plain shallow output wrong:\n%s", plain)
	}
}

func TestRenderTextStagedMode(t *testing.T) {
	r := cleanReport()
	r.Mode = "staged"
	r.Findings = []scan.Finding{{
		Pattern: "slack", Description: "Slack token", Severity: "high", Masked: "xoxb-123…abcd",
		Source: "staged", Path: "bot.js", Line: 2, RevokeURL: "https://api.slack.com/apps",
	}}
	r.Summary = scan.Summary{Keys: 1, Files: 1, Verdict: scan.SummarySentence(1, 1)}
	out := renderText(t, r, false)
	if !strings.Contains(out, "staged changes only") || !strings.Contains(out, "bot.js:2  staged") {
		t.Fatalf("staged text output wrong:\n%s", out)
	}
	if strings.Contains(out, "history:") {
		t.Fatalf("staged output should not mention history:\n%s", out)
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
		"generated_at", "files_scanned", "commits_scanned", "shallow_clone",
		"skipped", "findings", "summary",
	}
	for _, k := range topKeys {
		if _, ok := doc[k]; !ok {
			t.Errorf("JSON missing top-level key %q", k)
		}
	}
	if doc["schema_version"].(float64) != 2 {
		t.Errorf("schema_version = %v, want 2", doc["schema_version"])
	}
	findings := doc["findings"].([]any)
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(findings))
	}
	f0 := findings[0].(map[string]any)
	for _, k := range []string{
		"pattern", "description", "severity", "masked", "source", "path", "line",
		"fingerprint", "revoke_url",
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
	if !strings.Contains(summary["verdict"].(string), "keys in") {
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

func TestRenderSARIF(t *testing.T) {
	r := sampleReport()
	r.Findings[0].Path = "my dir/a#b.js"
	var buf bytes.Buffer
	if err := RenderSARIF(&buf, r); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string
		Runs    []struct {
			Results []struct {
				RuleID, Level string
				Locations     []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
						Region           struct{ StartLine int }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	got := doc.Runs[0].Results
	loc := got[0].Locations[0].PhysicalLocation
	if doc.Version != "2.1.0" || len(got) != 2 || got[0].Level != "error" || loc.ArtifactLocation.URI != "my%20dir/a%23b.js" || loc.Region.StartLine != 3 {
		t.Fatalf("sarif = %s", buf.String())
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
		if p.Advice != "" && !strings.Contains(out, p.Advice) {
			t.Errorf("--patterns output missing advice for %q", p.ID)
		}
	}
	for _, l := range strings.Split(out, "\n") {
		if n := utf8.RuneCountInString(l); n > 80 {
			t.Errorf("%d columns, want at most 80: %s", n, l)
		}
	}
}

// The verdict is fixed copy and longer; everything else fits a terminal.
func TestTextReportFits80Columns(t *testing.T) {
	r := sampleReport()
	r.Shallow = true
	for _, l := range strings.Split(renderText(t, r, false), "\n") {
		if n := utf8.RuneCountInString(l); n > 80 && l != r.Summary.Verdict {
			t.Errorf("%d columns: %s", n, l)
		}
	}
}

func renderHTML(t *testing.T, r *scan.Report) string {
	t.Helper()
	var buf bytes.Buffer
	if err := RenderHTML(&buf, r); err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	return buf.String()
}

var (
	idAttr    = regexp.MustCompile(` id="([^"]+)"`)
	hrefAttr  = regexp.MustCompile(` href="([^"]*)"`)
	headings  = regexp.MustCompile(`<h([1-6])[ >]`)
	statChips = regexp.MustCompile(`<li><b>(\d+)</b>`)
)

func TestHTMLReportStructure(t *testing.T) {
	r := sampleReport()
	r.Shallow = true
	out := renderHTML(t, r)

	var stats []string
	for _, m := range statChips.FindAllStringSubmatch(out, -1) {
		stats = append(stats, m[1])
	}
	want := []string{fmt.Sprint(r.Summary.Keys), fmt.Sprint(r.Summary.Files), fmt.Sprint(r.CommitsScanned), fmt.Sprint(r.FilesScanned)}
	if !reflect.DeepEqual(stats, want) {
		t.Errorf("stat chips = %v, want %v", stats, want)
	}

	ids := map[string]bool{}
	for _, m := range idAttr.FindAllStringSubmatch(out, -1) {
		if ids[m[1]] {
			t.Errorf("duplicate id %q", m[1])
		}
		ids[m[1]] = true
	}
	revoke := map[string]bool{}
	for _, f := range r.Findings {
		revoke[f.RevokeURL] = true
	}
	for _, m := range hrefAttr.FindAllStringSubmatch(out, -1) {
		if anchor, ok := strings.CutPrefix(m[1], "#"); ok && !ids[anchor] || !ok && !revoke[m[1]] {
			t.Errorf("href %q is neither a section nor a revoke page", m[1])
		}
	}

	level := 0
	for _, m := range headings.FindAllStringSubmatch(out, -1) {
		n := int(m[1][0] - '0')
		if n > level+1 || n == 1 && level > 0 {
			t.Errorf("h%d follows h%d", n, level)
		}
		level = n
	}
	for _, s := range []string{
		`<html lang="en">`, `<h1>2 leaked keys found</h1>`, r.Summary.Verdict, "Working tree (1)", "Git history (1)",
		"older commits were NOT checked", "(history truncated)", "skipped 2 binary, 1 too large",
		"a:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }", ".jump { display: none; }",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("HTML is missing %q", s)
		}
	}
}

func TestHTMLReportOfGitHubLinksToTheLine(t *testing.T) {
	r := sampleReport()
	r.Mode, r.Repositories, r.RepoErrors = "github", []string{"sam/app"}, []string{"sam/gone: not found"}
	r.Findings[0].URL = "https://github.com/sam/app/blob/HEAD/config.js#L3"
	out := renderHTML(t, r)
	for _, s := range []string{`<a href="https://github.com/sam/app/blob/HEAD/config.js#L3"`, "Default branch (1)",
		"History and other branches (1)", "1 GitHub repository", "NOT scanned: sam/gone: not found"} {
		if !strings.Contains(out, s) {
			t.Errorf("HTML is missing %q", s)
		}
	}
	r.Findings = nil
	if out := renderHTML(t, r); !strings.Contains(out, "No leaked keys found in what was scanned") {
		t.Error("an incomplete scan must not read as clean")
	}
}

// WCAG AA asks for 4.5:1, in both colour schemes.
func TestHTMLReportContrast(t *testing.T) {
	schemes := strings.SplitN(htmlTemplate, "prefers-color-scheme: dark", 2)
	luminance := func(css, name string) float64 {
		m := regexp.MustCompile(`--` + name + `: #([0-9a-f]+);`).FindStringSubmatch(css)
		if m == nil {
			t.Fatalf("no colour --%s", name)
		}
		hex := m[1]
		if len(hex) == 3 {
			hex = string([]byte{hex[0], hex[0], hex[1], hex[1], hex[2], hex[2]})
		}
		var rgb [3]int
		fmt.Sscanf(hex, "%02x%02x%02x", &rgb[0], &rgb[1], &rgb[2])
		sum := 0.0
		for i, weight := range []float64{0.2126, 0.7152, 0.0722} {
			c := float64(rgb[i]) / 255
			if c <= 0.04045 {
				c /= 12.92
			} else {
				c = math.Pow((c+0.055)/1.055, 2.4)
			}
			sum += weight * c
		}
		return sum
	}
	for i, css := range schemes {
		for _, pair := range strings.Fields("text/bg text/card ink/bg ink/card ink/chip ink/code muted/bg muted/card link/bg link/card link/code bad/bad-bg good/good-bg warn/warn-bg info/info-bg maybe/maybe-bg") {
			fg, bg, _ := strings.Cut(pair, "/")
			a, b := luminance(css, fg), luminance(css, bg)
			if ratio := (math.Max(a, b) + 0.05) / (math.Min(a, b) + 0.05); ratio < 4.5 {
				t.Errorf("scheme %d: %s has contrast %.2f", i, pair, ratio)
			}
		}
	}
}

func TestHTMLReportClean(t *testing.T) {
	out := renderHTML(t, cleanReport())
	if !strings.Contains(out, "No leaked keys found") || !strings.Contains(out, "0 keys in 0 files. Nothing to revoke.") {
		t.Errorf("clean report:\n%s", out)
	}
	if strings.Contains(out, "<nav") || strings.Contains(out, "<section") {
		t.Error("clean report has a jump bar or sections")
	}
}

func TestHTMLReportIsSelfContainedAndEscaped(t *testing.T) {
	r := cleanReport()
	for i := 0; i < 50; i++ {
		r.Findings = append(r.Findings, scan.Finding{
			Pattern: "openai", Description: "OpenAI API key", Severity: "critical", Masked: fmt.Sprintf("sk-proj-…%04d", i),
			Source: "tree", Path: "<script src=//evil.example/x.js>\x1b", Line: i + 1, RevokeURL: "https://platform.openai.com/api-keys",
		})
	}
	out := renderHTML(t, r)
	for _, bad := range []string{"<script", " src=\"", "@import", "url(", "<link", "<img", "\x1b"} {
		if strings.Contains(out, bad) {
			t.Errorf("HTML contains %q", bad)
		}
	}
	if len(out) > 150<<10 {
		t.Errorf("50 findings take %d bytes, want under 150 KB", len(out))
	}
}

// Text, JSON and HTML must tell the same story in the same order.
func TestOutputsAgree(t *testing.T) {
	r := sampleReport()
	f := r.Findings[0]
	f.Path, f.Commit, f.Date = "copy.js", r.Findings[1].Commit, r.Findings[1].Date
	r.Findings = []scan.Finding{r.Findings[0], f, r.Findings[1]}
	var js bytes.Buffer
	if err := RenderJSON(&js, r); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"text": renderText(t, r, false), "json": js.String(), "html": renderHTML(t, r)} {
		if !strings.Contains(out, r.Summary.Verdict) {
			t.Errorf("%s: verdict missing", name)
		}
		at := 0
		for _, f := range r.Findings {
			i := strings.Index(out[at:], f.Path)
			if i < 0 || !strings.Contains(out, f.Masked) {
				t.Errorf("%s: %s %s missing or out of order", name, f.Path, f.Masked)
				continue
			}
			at += i
		}
	}
}
