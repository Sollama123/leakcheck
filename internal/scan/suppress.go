package scan

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

const ignoreFileName = ".leakcheckignore"

type ignoreRule struct {
	re     *regexp.Regexp
	negate bool
}

// ignoreList is a gitignore-style list from .leakcheckignore. Rules are checked
// in order; the last matching rule wins, and a "!" rule re-includes a path.
type ignoreList struct {
	rules []ignoreRule
}

func loadIgnore(path string) (*ignoreList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &ignoreList{}, nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	il := &ignoreList{}
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		negate := false
		if strings.HasPrefix(line, "!") {
			negate = true
			line = line[1:]
		}
		if line == "" {
			continue
		}
		re, err := compileGlob(line)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %q: %w", ignoreFileName, i+1, line, err)
		}
		il.rules = append(il.rules, ignoreRule{re: re, negate: negate})
	}
	return il, nil
}

// Match reports whether path (slash-separated, relative to the scan root) is
// suppressed.
func (l *ignoreList) Match(path string) bool {
	ignored := false
	for _, r := range l.rules {
		if r.re.MatchString(path) {
			ignored = !r.negate
		}
	}
	return ignored
}

// compileGlob turns one gitignore-style glob into a regexp. Approximations:
// a matching name also suppresses everything under it (as if it were a
// directory), and character classes use Go's [a-z]/[!a-z] form.
func compileGlob(pattern string) (*regexp.Regexp, error) {
	pattern = strings.TrimSuffix(pattern, "/") // "dir/" behaves like "dir"
	anchored := strings.HasPrefix(pattern, "/") || strings.Contains(pattern, "/")
	pattern = strings.TrimPrefix(pattern, "/")
	if pattern == "" {
		return nil, fmt.Errorf("empty pattern")
	}

	var b strings.Builder
	b.WriteString("^")
	if anchored {
		b.WriteString("/?")
	} else {
		b.WriteString("(?:.*/)?")
	}
	for i := 0; i < len(pattern); {
		c := pattern[i]
		switch c {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				i += 2
				if i < len(pattern) && pattern[i] == '/' {
					i++
					b.WriteString("(?:.*/)?")
				} else {
					b.WriteString(".*")
				}
				continue
			}
			b.WriteString("[^/]*")
			i++
		case '?':
			b.WriteString("[^/]")
			i++
		case '[':
			end := strings.IndexByte(pattern[i+1:], ']')
			if end < 0 {
				b.WriteString(`\[`)
				i++
				continue
			}
			body := pattern[i+1 : i+1+end]
			i += end + 2
			if body == "" {
				continue
			}
			neg := false
			if body[0] == '!' || body[0] == '^' {
				neg = true
				body = body[1:]
			}
			// Ranges ("a-z") stay live; only regexp syntax inside a class is escaped.
			body = strings.NewReplacer(`\`, `\\`, `[`, `\[`, `^`, `\^`).Replace(body)
			if neg {
				body = "^" + body
			}
			b.WriteString("[" + body + "]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
			i++
		}
	}
	// A path that matches also covers everything below it (gitignore's
	// "matching directory ignores its contents" rule).
	b.WriteString("(?:/.*)?$")
	return regexp.Compile(b.String())
}

// hasInlineAllow reports whether a line carries the `leakcheck:allow` comment.
func hasInlineAllow(line string) bool {
	lower := strings.ToLower(line)
	return strings.Contains(lower, "leakcheck:allow") || strings.Contains(lower, "leakcheck: allow")
}
