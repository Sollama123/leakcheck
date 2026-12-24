// Package tui is the optional interactive browser for findings: move through
// what was found, read the (masked) line it came from, open the revoke page.
package tui

import (
	"bufio"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unicode"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/macshed/leakcheck/internal/patterns"
	"github.com/macshed/leakcheck/internal/scan"
)

type item struct {
	f       scan.Finding
	preview string // the source line, masked; "" when unavailable
	note    string // why the preview is unavailable
}

// Model is the bubbletea model. Keys: up/down (or k/j) move, Enter opens the
// revoke link, q/Esc/Ctrl-C quits.
type Model struct {
	items  []item
	idx    int
	width  int
	status string
}

// Run starts the interactive view.
func Run(r *scan.Report, root string) error {
	_, err := tea.NewProgram(New(r, root)).Run()
	return err
}

// New builds the model. root is the folder findings' paths are relative to;
// empty when there is no working tree (e.g. --github or stdin).
func New(r *scan.Report, root string) Model {
	m := Model{}
	for _, f := range r.Findings {
		preview, note := sourceLine(root, f)
		m.items = append(m.items, item{f: f, preview: preview, note: note})
	}
	return m
}

func (m Model) Init() tea.Cmd { return nil }

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
	case tea.KeyPressMsg:
		switch msg.String() {
		case "q", "esc", "ctrl+c":
			return m, tea.Quit
		case "up", "k":
			if m.idx > 0 {
				m.idx--
				m.status = ""
			}
		case "down", "j":
			if m.idx < len(m.items)-1 {
				m.idx++
				m.status = ""
			}
		case "enter":
			if m.idx < len(m.items) {
				m.openRevoke()
			}
		}
	}
	return m, nil
}

func (m *Model) openRevoke() {
	f := m.items[m.idx].f
	if f.RevokeURL == "" {
		if f.Advice != "" {
			m.status = "No revoke link. How: " + f.Advice
		} else {
			m.status = "No revoke link for this pattern."
		}
		return
	}
	if err := openURL(f.RevokeURL); err != nil {
		m.status = "Could not open the link: " + err.Error()
		return
	}
	m.status = "Opened " + f.RevokeURL
}

// openURL opens a revoke page in the user's browser. Tests replace it.
var openURL = openInBrowser

func openInBrowser(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("not an http(s) link: %q", raw)
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", raw)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", raw)
	default:
		cmd = exec.Command("xdg-open", raw)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// sourceLine returns the (masked) source line for a finding, from the commit
// when it only exists in history, otherwise from the file on disk.
func sourceLine(root string, f scan.Finding) (line, note string) {
	if root == "" {
		return "", "no working tree for this scan"
	}
	if f.Path == "" {
		return "", "no file path recorded"
	}
	raw := ""
	if f.Commit != "" {
		raw = gitLine(root, f.Commit, f.Path, f.Line)
	}
	if raw == "" {
		raw = fileLine(filepath.Join(root, filepath.FromSlash(f.Path)), f.Line)
	}
	if raw == "" {
		return "", "line not in the working tree"
	}
	// Never show a key: redact before it reaches the screen.
	return display(strings.TrimRight(patterns.Redact(raw), "\r")), ""
}

func fileLine(path string, line int) string {
	if line < 1 {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 12<<20)
	for n := 1; sc.Scan(); n++ {
		if n == line {
			return sc.Text()
		}
	}
	return ""
}

func gitLine(root, commit, path string, line int) string {
	if line < 1 {
		return ""
	}
	out, err := exec.Command("git", "-C", root, "show", commit+":"+filepath.ToSlash(path)).Output()
	if err != nil {
		return ""
	}
	lines := strings.Split(string(out), "\n")
	if line > len(lines) {
		return ""
	}
	return lines[line-1]
}

// display makes a source line safe to print in the terminal.
func display(s string) string {
	s = strings.ReplaceAll(s, "\t", "  ")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return '?'
		}
		return r
	}, s)
}

func (m Model) View() tea.View {
	v := tea.NewView(m.viewString())
	v.AltScreen = true
	return v
}

func (m Model) viewString() string {
	var b strings.Builder
	bold := lipgloss.NewStyle().Bold(true)
	dim := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	note := lipgloss.NewStyle().Foreground(lipgloss.Color("214"))

	fmt.Fprintf(&b, "%s %s\n", bold.Render("leakcheck"), dim.Render("interactive"))
	if len(m.items) == 0 {
		b.WriteString("\n" + dim.Render("No findings.") + "\n")
		b.WriteString(dim.Render("q quit") + "\n")
		return b.String()
	}

	it := m.items[m.idx]
	f := it.f
	width := m.width
	if width <= 0 {
		width = 80
	}
	cardWidth := width - 4
	if cardWidth < 24 {
		cardWidth = 24
	}

	fmt.Fprintf(&b, "%s\n\n", dim.Render(fmt.Sprintf("Finding %d of %d", m.idx+1, len(m.items))))

	lines := []string{
		severityBadge(f.Severity) + " " + bold.Render(f.Description) + "  " + clean(f.Masked),
		" " + dim.Render("found in ") + clean(f.Path) + ":" + strconv.Itoa(f.Line) + "  " + dim.Render(sourceText(f)),
	}
	if f.RevokeURL != "" {
		lines = append(lines, " "+dim.Render("revoke: ")+hyperlink(f.RevokeURL, f.RevokeURL))
	}
	if f.Advice != "" {
		lines = append(lines, " "+dim.Render("how:    ")+f.Advice)
	}
	_, border := palette(f.Severity)
	fmt.Fprintln(&b, lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color(border)).
		Padding(0, 1).
		Render(lipgloss.JoinVertical(lipgloss.Left, lines...)))

	// Source preview, in its own box.
	previewMax := cardWidth - 8
	if previewMax < 16 {
		previewMax = 16
	}
	var code string
	if it.note != "" {
		code = dim.Render(it.note)
	} else {
		code = dim.Render(fmt.Sprintf("%d  ", f.Line)) + truncate(it.preview, previewMax)
	}
	fmt.Fprintln(&b, lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("240")).
		Padding(0, 1).
		Render(code))

	help := "↑/↓ move · enter open revoke link · q quit"
	if len(m.items) == 1 {
		help = "enter open revoke link · q quit"
	}
	fmt.Fprintln(&b, "\n"+dim.Render(help))
	if m.status != "" {
		fmt.Fprintln(&b, note.Render(display(m.status)))
	}
	return b.String()
}

func sourceText(f scan.Finding) string {
	switch f.Source {
	case "history":
		c := f.Commit
		if len(c) > 7 {
			c = c[:7]
		}
		if c != "" {
			return "deleted, still in history (" + c + ")"
		}
		return "deleted, still in history"
	case "staged":
		return "staged"
	case "tree":
		return "working tree"
	default:
		return f.Source
	}
}

func severityBadge(severity string) string {
	fg, bg := palette(severity)
	return lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color(fg)).
		Background(lipgloss.Color(bg)).
		Padding(0, 1).
		Render(strings.ToUpper(severity))
}

func palette(severity string) (fg, bg string) {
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

func hyperlink(url, text string) string {
	return "\x1b]8;;" + url + "\x1b\\" + text + "\x1b]8;;\x1b\\"
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return '?'
		}
		return r
	}, s)
}

func truncate(s string, n int) string {
	if n < 1 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n == 1 {
		return "…"
	}
	return string(r[:n-1]) + "…"
}
