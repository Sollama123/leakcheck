package tui

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/macshed/leakcheck/internal/scan"
)

func key(s string) tea.KeyPressMsg {
	switch s {
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	default:
		return tea.KeyPressMsg{Code: rune(s[0]), Text: s}
	}
}

func testReport() *scan.Report {
	r := &scan.Report{
		ScannedPath: "/tmp/demo",
		Mode:        "tree+history",
		Repository:  true,
		Findings: []scan.Finding{
			{
				Pattern: "openrouter", Description: "OpenRouter API key", Severity: "critical",
				Masked: "sk-or-v1…a3f2", Source: "tree", Path: "config.js", Line: 2,
				RevokeURL: "https://openrouter.ai/settings/keys",
			},
			{
				Pattern: "generic", Description: "High-entropy string", Severity: "possible",
				Masked: "abcd…wxyz", Source: "history", Path: "gone.js", Line: 9,
				Commit: "9f2c1ab8e4d5", Advice: "Rotate it wherever it is used.",
			},
		},
	}
	return r
}

// rawKey is assembled at run time so no key-shaped literal lives in the tree.
var rawKey = "sk-or-v1-" + strings.Repeat("0123456789abcdef", 3)

func TestNewLoadsMaskedPreview(t *testing.T) {
	dir := t.TempDir()
	body := "const a = 1;\nconst key = \"" + rawKey + "\";\n"
	if err := os.WriteFile(filepath.Join(dir, "config.js"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	m := New(testReport(), dir)
	if len(m.items) != 2 {
		t.Fatalf("items = %d, want 2", len(m.items))
	}
	it := m.items[0]
	if it.note != "" {
		t.Fatalf("unexpected note: %q", it.note)
	}
	if it.preview == "" {
		t.Fatal("no preview for a file that exists")
	}
	if strings.Contains(it.preview, rawKey) {
		t.Fatalf("preview leaks the raw key: %q", it.preview)
	}
	if !strings.Contains(it.preview, "const key") {
		t.Errorf("preview lost the surrounding code: %q", it.preview)
	}
	if m.items[1].preview != "" || m.items[1].note == "" {
		t.Errorf("missing history file should explain itself, got preview=%q note=%q", m.items[1].preview, m.items[1].note)
	}
}

func TestNoRootMeansNoPreview(t *testing.T) {
	m := New(testReport(), "")
	for i, it := range m.items {
		if it.preview != "" || it.note == "" {
			t.Errorf("item %d: preview=%q note=%q, want unavailable note", i, it.preview, it.note)
		}
	}
}

func TestNavigationClamps(t *testing.T) {
	m := New(testReport(), "")
	m2, _ := m.Update(key("up"))
	if m2.(Model).idx != 0 {
		t.Errorf("up at start moved to %d", m2.(Model).idx)
	}
	m2, _ = m.Update(key("down"))
	if m2.(Model).idx != 1 {
		t.Fatalf("down idx = %d, want 1", m2.(Model).idx)
	}
	m2, _ = m2.Update(key("down"))
	if m2.(Model).idx != 1 {
		t.Errorf("down past end moved to %d", m2.(Model).idx)
	}
	m2, _ = m2.Update(key("k"))
	if m2.(Model).idx != 0 {
		t.Errorf("k idx = %d, want 0", m2.(Model).idx)
	}
	m2, _ = m2.Update(key("j"))
	if m2.(Model).idx != 1 {
		t.Errorf("j idx = %d, want 1", m2.(Model).idx)
	}
}

func TestEnterOpensRevokeLink(t *testing.T) {
	old := openURL
	defer func() { openURL = old }()
	var opened []string
	openURL = func(u string) error {
		opened = append(opened, u)
		return nil
	}
	m := New(testReport(), "")
	m2, _ := m.Update(key("enter"))
	if len(opened) != 1 || opened[0] != "https://openrouter.ai/settings/keys" {
		t.Fatalf("opened = %v", opened)
	}
	if !strings.Contains(m2.(Model).status, "Opened") {
		t.Errorf("status = %q, want Opened…", m2.(Model).status)
	}

	// The second finding has no revoke page: nothing opens, the advice shows.
	m2, _ = m2.Update(key("down"))
	m3, _ := m2.Update(key("enter"))
	if len(opened) != 1 {
		t.Errorf("enter with no revoke URL called the browser: %v", opened)
	}
	if !strings.Contains(m3.(Model).status, "Rotate it wherever it is used.") {
		t.Errorf("status = %q, want the advice", m3.(Model).status)
	}
}

func TestOpenInBrowserRejectsNonHTTP(t *testing.T) {
	for _, u := range []string{"file:///etc/passwd", "javascript:alert(1)", "not a url", ""} {
		if err := openInBrowser(u); err == nil {
			t.Errorf("openInBrowser(%q) = nil, want error", u)
		}
	}
}

func TestQuitKeys(t *testing.T) {
	for _, k := range []string{"q", "esc", "ctrl+c"} {
		var msg tea.KeyPressMsg
		switch k {
		case "esc":
			msg = tea.KeyPressMsg{Code: tea.KeyEscape}
		case "ctrl+c":
			msg = tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
		default:
			msg = key("q")
		}
		_, cmd := New(testReport(), "").Update(msg)
		if cmd == nil {
			t.Fatalf("%s returned no command", k)
		}
		if _, ok := cmd().(tea.QuitMsg); !ok {
			t.Errorf("%s command is %T, want tea.QuitMsg", k, cmd())
		}
	}
}

func TestViewShowsFindingAndPreview(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.js"), []byte("const a = 1;\nconst key = \""+rawKey+"\";\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := New(testReport(), dir)
	mm, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	out := mm.(Model).View().Content
	for _, want := range []string{
		"leakcheck", "interactive", "Finding 1 of 2",
		"CRITICAL", "OpenRouter API key", "sk-or-v1…a3f2", "config.js:2",
		"revoke:", "https://openrouter.ai/settings/keys",
		"enter open revoke link", "q quit",
		"const key",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("view missing %q\n---\n%s", want, out)
		}
	}
	if strings.Contains(out, rawKey) {
		t.Errorf("view shows the raw key:\n%s", out)
	}
	if !strings.Contains(out, "\x1b]8;;https://openrouter.ai/settings/keys\x1b\\") {
		t.Errorf("view has no clickable revoke link:\n%q", out)
	}

	// Second finding: history-only, missing file, advice instead of a link.
	mm2, _ := mm.(Model).Update(key("down"))
	out2 := mm2.(Model).View().Content
	if !strings.Contains(out2, "Finding 2 of 2") || !strings.Contains(out2, "POSSIBLE") ||
		!strings.Contains(out2, "gone.js:9") || !strings.Contains(out2, "deleted, still in history") ||
		!strings.Contains(out2, "line not in the working tree") {
		t.Errorf("second finding view wrong:\n%s", out2)
	}
}

func TestHistoryPreviewComesFromCommit(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "old.js"), []byte("line one\nconst k = \""+rawKey+"\";\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "init", "-q")
	runGit(t, dir, "config", "user.email", "t@example.invalid")
	runGit(t, dir, "config", "user.name", "t")
	runGit(t, dir, "config", "commit.gpgsign", "false")
	runGit(t, dir, "add", "sub/old.js")
	runGit(t, dir, "commit", "-q", "-m", "add")
	commit := strings.TrimSpace(runGit(t, dir, "rev-parse", "HEAD"))
	// Delete it from the working tree so only history can supply the line.
	if err := os.Remove(filepath.Join(dir, "sub", "old.js")); err != nil {
		t.Fatal(err)
	}
	r := &scan.Report{Findings: []scan.Finding{{
		Pattern: "openrouter", Description: "OpenRouter API key", Severity: "critical",
		Masked: "sk-or-v1…abcd", Source: "history", Path: "sub/old.js", Line: 2,
		Commit: commit, RevokeURL: "https://openrouter.ai/settings/keys",
	}}}
	m := New(r, dir)
	it := m.items[0]
	if it.note != "" {
		t.Fatalf("history preview unavailable: %q", it.note)
	}
	if !strings.Contains(it.preview, "const k") || strings.Contains(it.preview, rawKey) {
		t.Errorf("history preview = %q", it.preview)
	}
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}
