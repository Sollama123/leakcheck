package patterns

import (
	"regexp"
	"sort"
	"strings"
)

// A private key hit covers only its header, so the whole block goes. Without an
// end marker everything after the header does.
var privateKeyBlock = regexp.MustCompile(`(?s)-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|$)`)

var privateKeyHeader = regexp.MustCompile(`^-----BEGIN [A-Z0-9 ]*-----`)

// Redact returns text with every secret it recognises replaced by its mask.
// Line numbers stay the same. It ignores leakcheck:allow: that comment accepts
// a finding, not showing the value.
func Redact(text string) string {
	text = privateKeyBlock.ReplaceAllStringFunc(text, func(block string) string {
		header := privateKeyHeader.FindString(block)
		if !strings.Contains(block, "-----END ") && !keyBodyFollows(block[len(header):]) {
			return block // text that only mentions the header
		}
		return "[private key removed]" + strings.Repeat("\n", strings.Count(block, "\n"))
	})
	hits := ScanText(text, ".env") // the path where values need no quotes
	lines := strings.Split(text, "\n")
	masks := map[string]string{}
	var long []string
	for i := len(hits) - 1; i >= 0; i-- { // from the end, so offsets stay valid
		h := hits[i]
		l := &lines[h.Line-1]
		*l = (*l)[:h.Start] + h.Masked + (*l)[h.End:]
		// The same key often appears again where nothing labels it. Short values
		// could be ordinary words.
		if len(h.Secret) >= 12 && masks[h.Secret] == "" {
			masks[h.Secret] = h.Masked
			long = append(long, h.Secret)
		}
	}
	sort.Slice(long, func(i, j int) bool { return len(long[i]) > len(long[j]) })
	text = strings.Join(lines, "\n")
	for _, s := range long {
		text = strings.ReplaceAll(text, s, masks[s])
	}
	return text
}
