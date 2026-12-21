package scan

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

const maxChunkBytes = 1 << 20

// patchHandler reads diff output line by line and hands each run of added lines
// to the scanner. It understands `git log -p --format=%x1e<sha>%x1f<date>`,
// `git diff --cached` and the combined diffs git prints for merges.
type patchHandler struct {
	commit, date, path string
	line               int // new-file number of the next line
	cols               int // prefix width: 1, or one per parent for a merge; 0 outside a hunk
	chunk              strings.Builder
	start              int // line number of the chunk's first line
	onChunk            func(commit, date, path string, first int, text string)
}

func (p *patchHandler) flush() {
	if p.chunk.Len() > 0 {
		text := p.chunk.String()
		p.chunk.Reset()
		// --text makes git print binary files too; drop those.
		if p.path != "" && strings.IndexByte(text, 0) < 0 {
			p.onChunk(p.commit, p.date, p.path, p.start, strings.TrimSuffix(text, "\n"))
		}
	}
}

func (p *patchHandler) feed(raw []byte) {
	s := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")

	if p.cols > 0 && len(s) >= p.cols {
		prefix := s[:p.cols]
		if strings.Trim(prefix, "+- ") == "" {
			switch {
			case strings.Contains(prefix, "-"): // not in the new file
			case strings.Count(prefix, "+") == p.cols:
				if p.chunk.Len() == 0 {
					p.start = p.line
				}
				p.chunk.WriteString(s[p.cols:])
				p.chunk.WriteByte('\n')
				p.line++
				if p.chunk.Len() > maxChunkBytes { // bounds memory on huge files
					p.flush()
				}
			default:
				p.flush()
				p.line++
			}
			return
		}
		if s[0] == '\\' { // "\ No newline at end of file"
			return
		}
	}

	p.flush()
	switch {
	case strings.HasPrefix(s, "\x1e"): // commit header
		p.commit, p.date, _ = strings.Cut(s[1:], "\x1f")
		p.path, p.cols = "", 0
	case strings.HasPrefix(s, "diff "):
		p.path, p.cols = "", 0
	case strings.HasPrefix(s, "@@"):
		p.cols = 0
		ats := len(s) - len(strings.TrimLeft(s, "@"))
		if n, ok := parseHunkStart(s); ok && ats >= 2 {
			p.line, p.cols = n, ats-1
		}
	case p.cols == 0 && strings.HasPrefix(s, "+++ "):
		p.path = parseDiffPath(s[4:])
	}
}

// parseHunkStart reads the new-file start line from "@@ -a,b +c,d @@".
func parseHunkStart(s string) (int, bool) {
	for _, f := range strings.Fields(s) {
		if num, ok := strings.CutPrefix(f, "+"); ok {
			num, _, _ = strings.Cut(num, ",")
			n, err := strconv.Atoi(num)
			return n, err == nil
		}
	}
	return 0, false
}

// parseDiffPath turns the text after "+++ " into a relative path. Git quotes
// paths with special characters and appends a TAB when a path contains spaces.
func parseDiffPath(s string) string {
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
	r   *bufio.Reader
	max int
	buf []byte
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
		if !tooLong {
			if len(l.buf)+len(frag) > l.max {
				tooLong = true
				l.buf = l.buf[:0]
			} else {
				l.buf = append(l.buf, frag...)
			}
		}
		switch {
		case err == bufio.ErrBufferFull:
			continue
		case err == io.EOF && len(l.buf) == 0 && !tooLong:
			return nil, true, io.EOF
		case err != nil && err != io.EOF:
			return nil, false, err
		case tooLong:
			return nil, false, nil
		}
		return l.buf, true, nil
	}
}

// runPatch streams `git <args>` once through the parser, appending findings to
// found. It returns the number of files with added lines.
func runPatch(target, source string, ig *ignoreList, r *Report, found *[]Finding, args ...string) (int, error) {
	// git ignores --relative for merge diffs, so strip the subfolder here too.
	prefix, err := gitOut(target, "rev-parse", "--show-prefix")
	if err != nil {
		return 0, err
	}
	prefix = strings.TrimSuffix(prefix, "\n")
	cmd := gitCmd(target, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return 0, err
	}

	files := map[string]struct{}{}
	handler := &patchHandler{}
	// Chunks are checked on all cores while git keeps streaming; results are
	// collected in stream order.
	var results []*[]Finding
	var wg sync.WaitGroup
	slots := make(chan struct{}, runtime.GOMAXPROCS(0))
	handler.onChunk = func(commit, date, path string, first int, text string) {
		path = strings.TrimPrefix(path, prefix)
		files[path] = struct{}{}
		if ig.Match(path) {
			return
		}
		out := new([]Finding)
		results = append(results, out)
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			*out = scanText(text, path, source, commit, date, first)
			<-slots
		}()
	}
	defer wg.Wait()

	lines := newLongLineReader(stdout, int(defaultMaxFileBytes))
	for {
		line, complete, err := lines.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return 0, err
		}
		if !complete {
			handler.flush()
			handler.line++
			r.Skipped.Large++
			continue
		}
		if source == "history" && len(line) > 0 && line[0] == '\x1e' {
			r.CommitsScanned++
		}
		handler.feed(line)
	}
	handler.flush()
	wg.Wait()
	for _, part := range results {
		*found = append(*found, *part...)
	}

	if err := cmd.Wait(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return 0, fmt.Errorf("git %s: %s", args[0], msg)
	}
	return len(files), nil
}

// --text: a .gitattributes "-diff" or "binary" mark must not hide a file.
var diffFlags = []string{
	"--no-color", "-U0", "--text", "--no-ext-diff", "--no-textconv", "--no-renames",
	"--submodule=short", "--src-prefix=a/", "--dst-prefix=b/", "--relative",
}

func scanStaged(target string, ig *ignoreList, r *Report, found *[]Finding) (int, error) {
	args := append([]string{"diff", "--cached"}, diffFlags...)
	return runPatch(target, "staged", ig, r, found, append(args, "--", ".")...)
}

func scanHistory(target string, ig *ignoreList, r *Report, found *[]Finding) error {
	out, err := gitOut(target, "rev-parse", "--is-shallow-repository")
	if err != nil {
		return err
	}
	r.Shallow = strings.TrimSpace(out) == "true"
	// Dense combined diffs show what a merge itself introduced.
	args := append([]string{"log", "-p", "--all", "--diff-merges=dense-combined", "--format=%x1e%H%x1f%cI"}, diffFlags...)
	_, err = runPatch(target, "history", ig, r, found, append(args, "--", ".")...)
	return err
}
