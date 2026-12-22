// Package patterns is leakcheck's single declarative table of secret formats,
// plus masking, entropy and line matching. Every regex is RE2-safe (Go
// regexp): no lookaround and no backreferences.
package patterns

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityInfo     = "info"
	SeverityPossible = "possible"
)

// Pattern describes one kind of secret leakcheck looks for.
type Pattern struct {
	ID          string
	Description string
	Severity    string
	Regex       *regexp.Regexp
	SecretGroup int            // submatch index holding the secret; 0 = the whole match
	PathRegex   *regexp.Regexp // optional: rule only applies to matching paths
	MinEntropy  float64        // optional: Shannon bits/char floor
	MinClasses  int            // optional: how many of upper/lower/digit must appear
	Verify      func(full, secret string) bool
	Follow      func(rest string) bool // optional: checks the text after the match
	Keywords    []string               // lowercase literals; a line without one is never run through Regex
	AllowFake   bool                   // skip the shared "obviously a placeholder" filter
	Heuristic   bool                   // guesswork: skipped in lockfiles and on very long lines
	RevokeURL   string                 // exact page to revoke or rotate; empty when none exists
	Advice      string                 // what to do when there is no single revoke page
}

// Table is the complete, ordered pattern list. Order matters: specific provider
// formats come first, so a generic rule (env candidate) loses to a named one
// when both hit the same secret.
var Table = []Pattern{
	{
		ID:          "openrouter",
		Keywords:    []string{"sk-or-v1-"},
		Description: "OpenRouter API key",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\bsk-or-v1-[A-Za-z0-9_\-]{20,}\b`),
		RevokeURL:   "https://openrouter.ai/settings/keys",
	},
	{
		ID:          "openai",
		Keywords:    []string{"sk-proj-", "sk-svcacct-", "sk-admin-"},
		Description: "OpenAI API key (sk-proj/sk-svcacct/sk-admin)",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}\b`),
		RevokeURL:   "https://platform.openai.com/api-keys",
	},
	{
		ID:          "openai-legacy",
		Keywords:    []string{"sk-"},
		Description: "OpenAI-style legacy sk- key",
		Severity:    SeverityHigh,
		Regex:       regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}\b`),
		RevokeURL:   "https://platform.openai.com/api-keys",
		Advice:      "If another provider issued this key, revoke it there instead.",
	},
	{
		ID:          "anthropic",
		Keywords:    []string{"sk-ant-"},
		Description: "Anthropic API key",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}\b`),
		RevokeURL:   "https://console.anthropic.com/settings/keys",
	},
	{
		ID:          "github-classic",
		Keywords:    []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
		Description: "GitHub token (ghp/gho/ghu/ghs/ghr)",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}\b`),
		RevokeURL:   "https://github.com/settings/tokens",
	},
	{
		ID:          "github-fine-grained",
		Keywords:    []string{"github_pat_"},
		Description: "GitHub fine-grained personal access token",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{30,}\b`),
		RevokeURL:   "https://github.com/settings/personal-access-tokens",
	},
	{
		ID:          "aws",
		Keywords:    []string{"akia", "asia", "abia", "acca"},
		Description: "AWS access key ID",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b`),
		RevokeURL:   "https://console.aws.amazon.com/iam",
		Advice:      "Deactivate, then delete it: IAM -> Users -> Security credentials.",
	},
	{
		ID:          "google",
		Keywords:    []string{"aiza"},
		Description: "Google API key",
		Severity:    SeverityHigh,
		Regex:       regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}`),
		// \b would miss keys that end in "-".
		Follow:    func(rest string) bool { return rest == "" || !strings.ContainsRune(urlSafe, rune(rest[0])) },
		RevokeURL: "https://console.cloud.google.com/apis/credentials",
	},
	{
		ID:          "stripe-live",
		Keywords:    []string{"k_live_"},
		Description: "Stripe live secret or restricted key",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\b[sr]k_live_[A-Za-z0-9]{16,}\b`),
		RevokeURL:   "https://dashboard.stripe.com/apikeys",
	},
	{
		ID:          "stripe-test",
		Keywords:    []string{"k_test_"},
		Description: "Stripe test key (not a live credential)",
		Severity:    SeverityInfo,
		Regex:       regexp.MustCompile(`\b[sr]k_test_[A-Za-z0-9]{16,}\b`),
		RevokeURL:   "https://dashboard.stripe.com/apikeys",
		Advice:      "Test key: roll it if it was shared, but it cannot move real money.",
	},
	{
		ID:          "slack",
		Keywords:    []string{"xox"},
		Description: "Slack token",
		Severity:    SeverityHigh,
		Regex:       regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9\-]{20,}\b`),
		MinEntropy:  3.5,
		RevokeURL:   "https://api.slack.com/apps",
	},
	{
		ID:          "discord-webhook",
		Keywords:    []string{"/api/webhooks/"},
		Description: "Discord webhook URL",
		Severity:    SeverityHigh,
		Regex:       regexp.MustCompile(`\bhttps://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/webhooks/[0-9]{10,}/[A-Za-z0-9_\-]{30,}\b`),
		Advice:      "Edit Channel -> Integrations -> Webhooks, then delete the webhook.",
	},
	{
		ID:          "twilio",
		Keywords:    []string{"sk"},
		Description: "Twilio API key SID",
		Severity:    SeverityHigh,
		Regex:       regexp.MustCompile(`\bSK[0-9a-fA-F]{32}\b`),
		RevokeURL:   "https://console.twilio.com/",
		Advice:      "Delete the API key under Account -> API keys & tokens.",
	},
	{
		ID:          "supabase-secret",
		Keywords:    []string{"sb_secret_"},
		Description: "Supabase secret key",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\bsb_secret_[A-Za-z0-9_\-]{20,}\b`),
		RevokeURL:   "https://supabase.com/dashboard/project/_/settings/api-keys",
	},
	{
		ID:          "supabase-pat",
		Keywords:    []string{"sbp_"},
		Description: "Supabase personal access token",
		Severity:    SeverityHigh,
		Regex:       regexp.MustCompile(`\bsbp_[a-f0-9]{32,64}\b`),
		RevokeURL:   "https://supabase.com/dashboard/account/tokens",
	},
	{
		ID:          "supabase-service-role",
		Keywords:    []string{"eyj"},
		Description: "Supabase service_role JWT",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b`),
		Verify:      verifyJWTServiceRole,
		RevokeURL:   "https://supabase.com/dashboard/project/_/settings/api-keys",
		Advice:      "Rotate the legacy JWT secret or disable legacy API keys; redeploy.",
	},
	{
		ID:          "npm-token",
		Keywords:    []string{"npm_"},
		Description: "npm access token",
		Severity:    SeverityHigh,
		Regex:       regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`),
		RevokeURL:   "https://www.npmjs.com/settings/~/tokens",
	},
	{
		ID:          "npmrc-auth-token",
		Keywords:    []string{"_authtoken"},
		Description: "npm registry _authToken in .npmrc",
		Severity:    SeverityHigh,
		Regex:       regexp.MustCompile(`(?i)_authToken\s*=\s*["']?([A-Za-z0-9._\-]{16,})["']?`),
		SecretGroup: 1,
		PathRegex:   regexp.MustCompile(`(?:^|/)\.npmrc$`),
		MinEntropy:  3.0,
		Verify:      verifyNotPlaceholder,
		RevokeURL:   "https://www.npmjs.com/settings/~/tokens",
	},
	{
		ID:          "url-credentials",
		Keywords:    []string{"://"},
		Description: "Password embedded in a URL",
		Severity:    SeverityHigh,
		// User and password stick to RFC 3986 userinfo characters. That keeps
		// code punctuation (quotes, backslashes, spaces) from completing a match.
		Regex:       regexp.MustCompile(`\b(?:https?|s?ftps?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|smtps?)(?:\+[a-z0-9]+)?://([A-Za-z0-9._~%!$&'()*+,;=-]{1,64}):([A-Za-z0-9._~%!$&'()*+,;:=-]{4,256})@`),
		SecretGroup: 2,
		Verify:      verifyURLCredential,
		AllowFake:   true,
		Advice:      "Change the password, then load it from the environment instead.",
	},
	{
		ID: "google-oauth", Description: "Google OAuth client secret", Severity: SeverityCritical,
		Regex:     regexp.MustCompile(`\bGOCSPX-[A-Za-z0-9_\-]{28}`),
		Keywords:  []string{"gocspx-"},
		RevokeURL: "https://console.cloud.google.com/apis/credentials",
	},
	{
		ID: "gitlab", Description: "GitLab token", Severity: SeverityCritical,
		Regex:     regexp.MustCompile(`\bgl(?:pat|ptt|dt|rt|soat|cbt)-[A-Za-z0-9_\-]{20,}`),
		Keywords:  []string{"glpat-", "glptt-", "gldt-", "glrt-", "glsoat-", "glcbt-"},
		RevokeURL: "https://gitlab.com/-/user_settings/personal_access_tokens",
	},
	{
		ID: "slack-webhook", Description: "Slack webhook URL", Severity: SeverityHigh,
		Regex:     regexp.MustCompile(`\bhttps://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,}`),
		Keywords:  []string{"hooks.slack.com/services/"},
		RevokeURL: "https://api.slack.com/apps",
	},
	{
		ID: "stripe-webhook", Description: "Stripe webhook signing secret", Severity: SeverityHigh,
		Regex:     regexp.MustCompile(`\bwhsec_[A-Za-z0-9]{32,}`),
		Keywords:  []string{"whsec_"},
		RevokeURL: "https://dashboard.stripe.com/webhooks",
	},
	{
		ID: "sendgrid", Description: "SendGrid API key", Severity: SeverityCritical,
		Regex:     regexp.MustCompile(`\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}`),
		Keywords:  []string{"sg."},
		RevokeURL: "https://app.sendgrid.com/settings/api_keys",
	},
	{
		ID: "telegram", Description: "Telegram bot token", Severity: SeverityHigh,
		Regex:    regexp.MustCompile(`\b[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}`),
		Keywords: []string{":aa"},
		Advice:   "Send /revoke to @BotFather and use the new token.",
	},
	{
		ID: "pypi", Description: "PyPI upload token", Severity: SeverityCritical,
		Regex:     regexp.MustCompile(`\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}`),
		Keywords:  []string{"pypi-ageichlwas5vcmc"},
		RevokeURL: "https://pypi.org/manage/account/token/",
	},
	{
		ID: "huggingface", Description: "Hugging Face token", Severity: SeverityHigh,
		Regex:     regexp.MustCompile(`\bhf_[A-Za-z0-9]{34,}\b`),
		Keywords:  []string{"hf_"},
		RevokeURL: "https://huggingface.co/settings/tokens",
	},
	{
		ID: "groq", Description: "Groq API key", Severity: SeverityHigh,
		Regex:     regexp.MustCompile(`\bgsk_[A-Za-z0-9]{52}\b`),
		Keywords:  []string{"gsk_"},
		RevokeURL: "https://console.groq.com/keys",
	},
	{
		ID: "replicate", Description: "Replicate API token", Severity: SeverityHigh,
		Regex:     regexp.MustCompile(`\br8_[A-Za-z0-9]{37}\b`),
		Keywords:  []string{"r8_"},
		RevokeURL: "https://replicate.com/account/api-tokens",
	},
	{
		ID: "xai", Description: "xAI API key", Severity: SeverityCritical,
		Regex:     regexp.MustCompile(`\bxai-[A-Za-z0-9]{80}\b`),
		Keywords:  []string{"xai-"},
		RevokeURL: "https://console.x.ai/",
	},
	{
		ID: "digitalocean", Description: "DigitalOcean token", Severity: SeverityCritical,
		Regex:     regexp.MustCompile(`\bdo[opr]_v1_[a-f0-9]{64}\b`),
		Keywords:  []string{"dop_v1_", "doo_v1_", "dor_v1_"},
		RevokeURL: "https://cloud.digitalocean.com/account/api/tokens",
	},
	{
		ID: "shopify", Description: "Shopify token", Severity: SeverityCritical,
		Regex:     regexp.MustCompile(`\bshp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}\b`),
		Keywords:  []string{"shpat_", "shpss_", "shpca_", "shppa_"},
		RevokeURL: "https://partners.shopify.com/",
	},
	{
		ID: "linear", Description: "Linear API key", Severity: SeverityHigh,
		Regex:     regexp.MustCompile(`\blin_api_[A-Za-z0-9]{40}\b`),
		Keywords:  []string{"lin_api_"},
		RevokeURL: "https://linear.app/settings/api",
	},
	{
		// Format: developers.cloudflare.com/fundamentals/api/get-started/token-formats
		// (prefix, 40 characters, then a checksum of unstated length).
		ID: "cloudflare", Description: "Cloudflare API key or token", Severity: SeverityCritical,
		Regex:     regexp.MustCompile(`\bcf(?:k|ut|at)_[A-Za-z0-9]{41,}\b`),
		Keywords:  []string{"cfk_", "cfut_", "cfat_"},
		RevokeURL: "https://dash.cloudflare.com/profile/api-tokens",
		Advice:    "For a cfat_ token: Manage Account -> Account API Tokens.",
	},
	{
		// Prefix: developers.notion.com/page/changelog. The length is not documented,
		// so the floor is only there to skip words.
		ID: "notion", Description: "Notion API token", Severity: SeverityHigh,
		Regex:     regexp.MustCompile(`\bntn_[A-Za-z0-9]{30,}\b`),
		Keywords:  []string{"ntn_"},
		RevokeURL: "https://www.notion.so/profile/integrations",
	},
	{
		ID: "aws-secret", Description: "AWS secret access key", Severity: SeverityCritical,
		Regex:       regexp.MustCompile(`(?i)aws_?secret_?(?:access_?)?key["']?\s*(?::=|=>|[:=])\s*["']?([A-Za-z0-9/+=]{40})`),
		SecretGroup: 1,
		Keywords:    []string{"aws"},
		RevokeURL:   "https://console.aws.amazon.com/iam",
		Advice:      "Deactivate, then delete it: IAM -> Users -> Security credentials.",
	},
	{
		ID: "azure-storage", Description: "Azure storage account key", Severity: SeverityCritical,
		Regex:       regexp.MustCompile(`AccountKey=([A-Za-z0-9+/]{86}==)`),
		SecretGroup: 1,
		Keywords:    []string{"accountkey="},
		RevokeURL:   "https://portal.azure.com/",
		Advice:      "Storage account -> Access keys -> Rotate key.",
	},
	{
		ID: "private-key", Description: "Private key", Severity: SeverityCritical,
		Regex:     regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`),
		Keywords:  []string{"private key"},
		Follow:    keyBodyFollows,
		AllowFake: true,
		Advice:    "Replace the key pair wherever it is trusted; commit only public keys.",
	},
	{
		ID: "jwt", Description: "JSON Web Token", Severity: SeverityPossible,
		Regex:     regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`),
		Keywords:  []string{"eyj"},
		Verify:    verifyJWT,
		Heuristic: true,
		Advice:    "End the session or rotate the signing secret where it was issued.",
	},
	{
		ID: "generic-secret", Description: "Possible hard-coded secret", Severity: SeverityPossible,
		Regex:       genericRegex,
		SecretGroup: 3,
		Keywords:    []string{"key", "token", "secret", "passw", "pwd", "credential", "auth"},
		AllowFake:   true,
		Heuristic:   true,
		Advice:      "If real, revoke it with its issuer, then load it from the environment.",
	},
}

const urlSafe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"

// Hit is one secret found in a line of text.
type Hit struct {
	Pattern *Pattern
	Start   int // byte offset of the secret within the line
	End     int
	Secret  string
	Masked  string
	Line    int // 1-based line within the scanned text
}

// find returns every match of one pattern in text[ls:le] that survives its filters.
func (p *Pattern) find(text string, ls, le int, path string) []Hit {
	line := text[ls:le]
	var hits []Hit
	for _, m := range p.Regex.FindAllStringSubmatchIndex(line, -1) {
		g := p.SecretGroup
		start, end := m[2*g], m[2*g+1]
		if start < 0 || end <= start {
			continue
		}
		secret := line[start:end]
		switch {
		case p.Verify != nil && !p.Verify(line[m[0]:m[1]], secret),
			p.Follow != nil && !p.Follow(text[ls+m[1]:]),
			!p.AllowFake && looksFake(secret),
			p.MinEntropy > 0 && Shannon(secret) < p.MinEntropy,
			p.Regex == genericRegex && !genericSecret(line, m, path):
			continue
		}
		hits = append(hits, Hit{Pattern: p, Start: start, End: end, Secret: secret, Masked: Mask(secret)})
	}
	return hits
}

// ScanText checks a block of consecutive lines. Each pattern's regex only runs
// on lines holding one of its keywords. A hit overlapping one from an earlier
// (more specific) pattern is dropped. Hits come back in reading order.
func ScanText(text, path string) []Hit {
	lower := asciiLower(text)
	lock := lockfile.MatchString(path)
	var hits []Hit
	var newlines []int // built on the first hit only
	for i := range Table {
		p := &Table[i]
		if p.PathRegex != nil && !p.PathRegex.MatchString(path) || p.Heuristic && lock {
			continue
		}
		var done map[int]bool // lines this pattern already saw via another keyword
		for _, kw := range p.Keywords {
			for off := 0; off < len(lower); {
				at := strings.Index(lower[off:], kw)
				if at < 0 {
					break
				}
				at += off
				ls := strings.LastIndexByte(lower[:at], '\n') + 1
				le := len(text)
				if n := strings.IndexByte(lower[at:], '\n'); n >= 0 {
					le = at + n
				}
				off = le + 1
				if done[ls] || p.Heuristic && le-ls > maxHeuristicLine {
					continue
				}
				if len(p.Keywords) > 1 {
					if done == nil {
						done = map[int]bool{}
					}
					done[ls] = true
				}
				found := p.find(text, ls, le, path)
				if len(found) == 0 {
					continue
				}
				if newlines == nil {
					newlines = []int{-1}
					for j := 0; j < len(text); j++ {
						if text[j] == '\n' {
							newlines = append(newlines, j)
						}
					}
				}
				line := sort.SearchInts(newlines, ls)
				for _, h := range found {
					h.Line = line
					if !overlapsAny(hits, h) {
						hits = append(hits, h)
					}
				}
			}
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Line != hits[j].Line {
			return hits[i].Line < hits[j].Line
		}
		return hits[i].Start < hits[j].Start
	})
	return hits
}

// asciiLower lowercases without changing any byte offset.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func overlapsAny(hits []Hit, n Hit) bool {
	for _, h := range hits {
		if h.Line == n.Line && n.Start < h.End && h.Start < n.End {
			return true
		}
	}
	return false
}

// Mask keeps just enough of a secret to recognise it: the provider prefix and
// a short tail for long keys, two characters for anything short.
func Mask(s string) string {
	r := []rune(s)
	switch n := len(r); {
	case n >= 32:
		return string(r[:8]) + "…" + string(r[n-4:])
	case n >= 20:
		return string(r[:4]) + "…" + string(r[n-2:])
	case n >= 8:
		return string(r[:2]) + "…"
	default:
		return "…"
	}
}

// Shannon returns the Shannon entropy of s in bits per character.
func Shannon(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// Classes counts how many of {uppercase, lowercase, digit} appear in s.
func Classes(s string) int {
	var upper, lower, digit bool
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	n := 0
	for _, ok := range []bool{upper, lower, digit} {
		if ok {
			n++
		}
	}
	return n
}

// placeholderWords mark values that are examples or instructions, not secrets.
var placeholderWords = []string{
	"your", "example", "placeholder", "changeme", "change-me", "change_me",
	"replace", "dummy", "insert", "xxxx", "redacted", "todo", "sample",
	"password", "passwd", "secret", "test", "fake", "local",
	"token_here", "key_here", "secret_here", "not_a", "not-a",
}

func looksLikePlaceholder(secret string) bool {
	lower := strings.ToLower(secret)
	if lower == "" {
		return true
	}
	if strings.Trim(lower, lower[:1]) == "" { // aaaa..., 1111..., ----
		return true
	}
	for _, w := range placeholderWords {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

func verifyNotPlaceholder(full, secret string) bool {
	return !looksLikePlaceholder(secret)
}

// looksFake spots documentation stand-ins for provider keys.
func looksFake(secret string) bool {
	lower := strings.ToLower(secret)
	for _, w := range []string{"example", "xxxxx", "placeholder", "redacted", "your_", "your-", ".....", "1234567890ab", "abcdefghij"} {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return len(secret) >= 20 && Shannon(secret) < 3.0
}

// devDefaultCreds are user:pass pairs that appear throughout docs and
// docker-compose files and are not real secrets.
var devDefaultCreds = map[string]bool{
	"user": true, "username": true, "postgres": true, "root": true,
	"admin": true, "mysql": true, "redis": true, "mongo": true,
	"mongodb": true, "elastic": true, "test": true, "dev": true,
	"guest": true, "app": true, "sa": true, "oracle": true, "docker": true,
}

var placeholderPasswords = map[string]bool{
	"password": true, "passwd": true, "pass": true, "secret": true,
	"token": true, "changeme": true, "example": true, "xxxx": true,
	"your_password": true, "your-password": true,
}

func verifyURLCredential(full, secret string) bool {
	lower := strings.ToLower(secret)
	if placeholderPasswords[lower] || looksLikePlaceholder(secret) {
		return false
	}
	if Shannon(secret) < 2.0 {
		return false
	}
	// user:pass@host where the "password" is that service's well-known local
	// default (postgres:postgres@localhost and friends) is noise, not a leak.
	rest := full
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		userinfo := rest[:at]
		if user, pass, ok := strings.Cut(userinfo, ":"); ok && pass == secret {
			if pass == user && devDefaultCreds[strings.ToLower(user)] {
				return false
			}
		}
	}
	return true
}

func jwtClaims(secret string) (c struct {
	Role string  `json:"role"`
	Sub  any     `json:"sub"`
	Exp  float64 `json:"exp"`
}, ok bool) {
	parts := strings.Split(secret, ".")
	if len(parts) != 3 {
		return c, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return c, false
	}
	return c, json.Unmarshal(payload, &c) == nil
}

func verifyJWTServiceRole(full, secret string) bool {
	c, ok := jwtClaims(secret)
	return ok && c.Role == "service_role"
}

// verifyJWT drops tokens that are public by design (Supabase anon), expired, or
// the jwt.io sample.
func verifyJWT(full, secret string) bool {
	c, ok := jwtClaims(secret)
	return ok && c.Role != "anon" && c.Sub != "1234567890" && (c.Exp == 0 || c.Exp > float64(time.Now().Unix()))
}
