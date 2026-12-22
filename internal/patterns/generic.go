package patterns

import (
	"regexp"
	"strings"
)

// Heuristic rules: a secret-sounding name next to a random-looking value.

const maxHeuristicLine = 1000 // longer lines are minified or generated

// Groups: 1 name, 2 opening quote, 3 value. The name is only a candidate here:
// genericSecret below rejects MONKEY, KEYBOARD, TOKENIZER, token_type, key_id and
// the like, and keeps _API_KEY and api_key. The tests pin those exact names.
var genericRegex = regexp.MustCompile("(?i)([A-Z0-9_.\\-]*(?:key|token|secret|passw(?:or)?d|pwd|credential|auth)[A-Z0-9_.\\-]*)[\"'`]?\\]?\\s*(?::=|=>|==|[:=,])\\s*([\"'`]?)([A-Z0-9+/=_\\-.@!#%^&*~?]{12,})")

var (
	lockfile = regexp.MustCompile(`(?:^|/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock|go\.sum|Cargo\.lock|composer\.lock|Gemfile\.lock|poetry\.lock|uv\.lock|Pipfile\.lock|Podfile\.lock|Package\.resolved|flake\.lock)$`)
	// Files where a value without quotes is data rather than code.
	configFile = regexp.MustCompile(`(?:^|/)(?:\.env[^/]*|\.npmrc|\.envrc|Dockerfile)$|\.(?:env|ya?ml|toml|ini|cfg|conf|properties|sh)$`)
	uuidValue  = regexp.MustCompile(`^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	wordsValue = regexp.MustCompile(`^[A-Za-z]+(?:[_\-.][A-Za-z]+)+[_\-.]?[0-9]{0,2}$`)
)

// The name has to end in the secret word, so token_type, key_id, password_field
// and SECRET_PATH never match.
var secretNames = []string{"key", "keybase", "token", "secret", "password", "passwd", "pwd", "credential", "credentials", "auth"}

var publicNames = []string{"publickey", "pubkey", "publishablekey", "anonkey", "cachekey", "primarykey", "foreignkey", "sortkey",
	"partitionkey", "idempotencykey", "storagekey", "rowkey", "monkey", "turkey", "sitekey"}

// genericSecret judges one genericRegex match; m holds its submatch indexes.
func genericSecret(line string, m []int, path string) bool {
	name := strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "").Replace(line[m[2]:m[3]]))
	name = strings.TrimRight(name, "0123456789s")
	if !hasAnySuffix(name, secretNames) && !hasAnySuffix(name+"s", secretNames) || hasAnySuffix(name, publicNames) {
		return false
	}
	quote, value, rest := line[m[4]:m[5]], line[m[6]:m[7]], line[m[7]:]
	if quote != "" {
		if !strings.HasPrefix(rest, quote) {
			return false // the string goes on: a sentence, a template, an expression
		}
	} else {
		sep := strings.TrimSpace(line[m[3]:m[6]])
		// "Server=db;Password=...;" inside a string is data even in code.
		inConnString := strings.HasPrefix(rest, ";") && strings.ContainsAny(line[:m[2]], "\"'")
		ends := rest == "" || strings.IndexByte(" \t\r;,#&\"'", rest[0]) >= 0
		if !ends || strings.HasSuffix(sep, ",") || !configFile.MatchString(path) && !inConnString {
			return false
		}
	}
	minLen, minBits := 16, 3.2
	if strings.HasSuffix(name, "password") || strings.HasSuffix(name, "passwd") || strings.HasSuffix(name, "pwd") {
		minLen, minBits = 12, 3.0
	}
	digits := strings.ContainsAny(value, "0123456789")
	letters := strings.IndexFunc(value, func(r rune) bool { return r|32 >= 'a' && r|32 <= 'z' }) >= 0
	return len(value) >= minLen && digits && letters && Shannon(value) >= minBits &&
		!looksLikePlaceholder(value) && !looksFake(value) &&
		!uuidValue.MatchString(value) && !wordsValue.MatchString(value) &&
		!strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "./") && !strings.HasPrefix(value, "~/") &&
		!strings.HasPrefix(value, "sha256-") && !strings.HasPrefix(value, "sha512-")
}

func hasAnySuffix(s string, suffixes []string) bool {
	for _, x := range suffixes {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

// keyBodyFollows reports whether key material comes after a PEM header, so code
// and docs that merely mention the header are not reported.
func keyBodyFollows(rest string) bool {
	if len(rest) > 600 {
		rest = rest[:600]
	}
	return keyBody.MatchString(rest)
}

var keyBody = regexp.MustCompile(`^(?:\\[rn]|\s)+(?:[A-Za-z][A-Za-z-]*: [^\n\\]*(?:\\[rn]|\s)+)*[A-Za-z0-9+/=]{16,}`)
