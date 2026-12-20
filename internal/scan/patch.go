package scan

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// patchHandler consumes one unified-diff line at a time and emits every ADDED
// line with its path and new-file line number. It understands the output of
// `git log -p --format=%x1e<sha>%x1f<date>` and `git diff --cached -U0`.
type patchHandler struct {
	commit, date, path string
	line               int
	inHunk             bool
	onLine             func(commit, date, path string, lineNo int, text string)
}

func (p *patchHandler) feed(raw []byte) {
	rawLine := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")

	// Commit header written by --format=%x1e%H%x1f%cI (history mode only).
	if strings.HasPrefix(rawLine, "\x1e") {
		sha, date, _ := strings.Cut(rawLine[1:], "\x1f")
		p.commit, p.date = sha, date
		p.path = ""
		p.inHunk = false
		return
	}
	if strings.HasPrefix(rawLine, "diff --git ") {
		p.path = ""
		p.inHunk = false
		return
	}
	if n, ok := parseHunkStart(rawLine); ok {
		p.line = n
		p.inHunk = true
		return
	}
	if !p.inHunk {
		switch {
		case strings.HasPrefix(rawLine, "+++ "):
			p.path = parseDiffPath(rawLine[4:])
		case strings.HasPrefix(rawLine, "rename to "):
			p.path = parseDiffPath(strings.TrimPrefix(rawLine, "rename to "))
		}
		// index/mode/---/Binary lines need no state.
		return
	}

	// Inside a hunk every content line is prefixed with '+', '-' or ' ', so an
	// added line that itself starts with "++" is safe here: the "+++ b/path"
	// header was already consumed before the first "@@".
	if rawLine == "" {
		p.inHunk = false
		return
	}
	switch rawLine[0] {
	case '+':
		p.onLine(p.commit, p.date, p.path, p.line, rawLine[1:])
		p.line++
	case ' ':
		p.line++
	case '-', '\\':
		// removed line, or "\ No newline at end of file": not staged/added content
	default:
		p.inHunk = false
	}
}

// parseHunkStart reads the new-file start line from "@@ -a,b +c,d @@".
func parseHunkStart(s string) (int, bool) {
	if !strings.HasPrefix(s, "@@ ") {
		return 0, false
	}
	rest := s[3:]
	end := strings.Index(rest, " @@")
	if end < 0 {
		return 0, false
	}
	for _, f := range strings.Fields(rest[:end]) {
		if !strings.HasPrefix(f, "+") {
			continue
		}
		num := f[1:]
		if c := strings.IndexByte(num, ','); c >= 0 {
			num = num[:c]
		}
		if n, err := strconv.Atoi(num); err == nil {
			return n, true
		}
	}
	return 0, false
}

// parseDiffPath turns the text after "+++ " (or "rename to ") into a plain
// relative path. Git quotes paths with special characters and appends a TAB
// when an unquoted path contains spaces.
func parseDiffPath(s string) string {
	s = strings.TrimSuffix(s, "\r")
	if strings.HasPrefix(s, `"`) {
		if unquoted, err := strconv.Unquote(s); err == nil {
			s = unquoted
		} else {
			s = strings.Trim(s, `"`)
		}
	} else {
		s = strings.TrimSuffix(s, "\t")
	}
	if s == "/dev/null" {
		return ""
	}
	return strings.TrimPrefix(s, "b/")
}

// longLineReader reads newline-terminated lines of any length. A line longer
// than max is consumed and discarded (complete=false) instead of exhausting memory.
type longLineReader struct {
	r     *bufio.Reader
	max   int
	buf   []byte
	total int64
}

func newLongLineReader(r io.Reader, max int) *longLineReader {
	return &longLineReader{r: bufio.NewReaderSize(r, 64<<10), max: max}
}

// next returns the next line, whether it was complete (not discarded for
// length), and an error (io.EOF after the final line).
func (l *longLineReader) next() ([]byte, bool, error) {
	l.buf = l.buf[:0]
	tooLong := false
	for {
		frag, err := l.r.ReadSlice('\n')
		l.total += int64(len(frag))
		if !tooLong {
			if len(l.buf)+len(frag) > l.max {
				tooLong = true
				l.buf = l.buf[:0]
			} else {
				l.buf = append(l.buf, frag...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF {
			if len(l.buf) == 0 {
				return nil, !tooLong, io.EOF
			}
			return l.buf, true, nil
		}
		if err != nil {
			return nil, false, err
		}
		if tooLong {
			return nil, false, nil
		}
		return l.buf, true, nil
	}
}

// patchResult is what a streamed diff yields.
type patchResult struct {
	Findings  []Finding
	Commits   int
	Files     map[string]struct{}
	Truncated bool
}

type patchSpec struct {
	target     string
	args       []string
	source     string // "staged" or "history"
	history    bool
	maxCommits int
	maxBytes   int64
	ignore     *ignoreList
}

const maxPatchLineBytes = 8 << 20

// runPatch streams `git <args>` through the patch parser and line scanner.
func runPatch(spec patchSpec) (*patchResult, error) {
	res := &patchResult{Findings: []Finding{}, Files: map[string]struct{}{}}
	cmd := gitCmd(spec.target, spec.args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	handler := &patchHandler{}
	handler.onLine = func(commit, date, path string, lineNo int, text string) {
		if path == "" {
			return
		}
		res.Files[path] = struct{}{}
		if spec.ignore.Match(path) {
			return
		}
		res.Findings = append(res.Findings, scanOneLine(text, path, spec.source, commit, date, lineNo)...)
	}

	lines := newLongLineReader(stdout, maxPatchLineBytes)
	truncated := false
	for {
		line, complete, err := lines.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			_ = cmd.Wait()
			return nil, err
		}
		if spec.history && len(line) > 0 && line[0] == '\x1e' {
			if res.Commits >= spec.maxCommits {
				truncated = true
				break
			}
			res.Commits++
		}
		if spec.maxBytes > 0 && lines.total > spec.maxBytes {
			truncated = true
			break
		}
		if complete {
			handler.feed(line)
		}
	}

	if truncated {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		res.Truncated = true
		return res, nil
	}
	if err := cmd.Wait(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("git %s: %s", spec.args[0], msg)
	}
	return res, nil
}

func scanStaged(target string, ig *ignoreList) (*patchResult, error) {
	return runPatch(patchSpec{
		target: target,
		args: []string{
			"diff", "--cached", "--no-color", "-U0",
			"--no-ext-diff", "--no-textconv", "--no-renames",
			"--relative", "--", ".",
		},
		source: "staged",
		ignore: ig,
	})
}

func scanHistory(target string, ig *ignoreList, maxCommits int, maxBytes int64) (*patchResult, error) {
	return runPatch(patchSpec{
		target: target,
		args: []string{
			"log", "-p", "--all", "--no-color", "-U0",
			"--no-ext-diff", "--no-textconv", "--no-renames", "--diff-merges=off",
			"--relative", "--format=%x1e%H%x1f%cI", "--", ".",
		},
		source:     "history",
		history:    true,
		maxCommits: maxCommits,
		maxBytes:   maxBytes,
		ignore:     ig,
	})
}
