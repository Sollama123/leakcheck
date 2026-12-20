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
	RevokeURL   string // exact page to revoke or rotate; empty when none exists
	Advice      string // what to do when there is no single revoke page
}

// Table is the complete, ordered pattern list. Order matters: specific provider
// formats come first, so a generic rule (env candidate) loses to a named one
// when both hit the same secret.
var Table = []Pattern{
	{
		ID:          "openrouter",
		Description: "OpenRouter API key",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\bsk-or-v1-[A-Za-z0-9_\-]{20,}\b`),
		RevokeURL:   "https://openrouter.ai/settings/keys",
	},
	{
		ID:          "openai",
		Description: "OpenAI API key (sk-proj/sk-svcacct/sk-admin)",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}\b`),
		RevokeURL:   "https://platform.openai.com/api-keys",
	},
	{
		ID:          "openai-legacy",
		Description: "OpenAI-style legacy sk- key",
		Severity:    SeverityHigh,
		Regex:       regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}\b`),
		RevokeURL:   "https://platform.openai.com/api-keys",
		Advice:      "If this key belongs to another provider, revoke it in that provider's dashboard instead.",
	},
	{
		ID:          "anthropic",
		Description: "Anthropic API key",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}\b`),
		RevokeURL:   "https://console.anthropic.com/settings/keys",
	},
	{
		ID:          "github-classic",
		Description: "GitHub token (ghp/gho/ghu/ghs/ghr)",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}\b`),
		RevokeURL:   "https://github.com/settings/tokens",
	},
	{
		ID:          "github-fine-grained",
		Description: "GitHub fine-grained personal access token",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{30,}\b`),
		RevokeURL:   "https://github.com/settings/personal-access-tokens",
	},
	{
		ID:          "aws",
		Description: "AWS access key ID",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b`),
		Verify:      verifyAWS,
		RevokeURL:   "https://console.aws.amazon.com/iam",
		Advice:      "Deactivate the key, then delete it: IAM -> Users -> Security credentials.",
	},
	{
		ID:          "google",
		Description: "Google API key",
		Severity:    SeverityHigh,
		Regex:       regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`),
		RevokeURL:   "https://console.cloud.google.com/apis/credentials",
	},
	{
		ID:          "stripe-live",
		Description: "Stripe live secret or restricted key",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\b[sr]k_live_[A-Za-z0-9]{16,}\b`),
		RevokeURL:   "https://dashboard.stripe.com/apikeys",
	},
	{
		ID:          "stripe-test",
		Description: "Stripe test key (not a live credential)",
		Severity:    SeverityInfo,
		Regex:       regexp.MustCompile(`\b[sr]k_test_[A-Za-z0-9]{16,}\b`),
		RevokeURL:   "https://dashboard.stripe.com/apikeys",
		Advice:      "Test key: roll it if it was shared, but it cannot move real money.",
	},
	{
		ID:          "slack",
		Description: "Slack token",
		Severity:    SeverityHigh,
		Regex:       regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9\-]{20,}\b`),
		MinEntropy:  3.5,
		RevokeURL:   "https://api.slack.com/apps",
	},
	{
		ID:          "discord-webhook",
		Description: "Discord webhook URL",
		Severity:    SeverityHigh,
		Regex:       regexp.MustCompile(`\bhttps://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/webhooks/[0-9]{10,}/[A-Za-z0-9_\-]{30,}\b`),
		Advice:      "Open the channel -> Edit Channel -> Integrations -> Webhooks and delete the webhook.",
	},
	{
		ID:          "twilio",
		Description: "Twilio API key SID",
		Severity:    SeverityHigh,
		Regex:       regexp.MustCompile(`\bSK[0-9a-fA-F]{32}\b`),
		RevokeURL:   "https://console.twilio.com/",
		Advice:      "Delete the API key under Account -> API keys & tokens.",
	},
	{
		ID:          "supabase-secret",
		Description: "Supabase secret key",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\bsb_secret_[A-Za-z0-9_\-]{20,}\b`),
		RevokeURL:   "https://supabase.com/dashboard/project/_/settings/api-keys",
	},
	{
		ID:          "supabase-pat",
		Description: "Supabase personal access token",
		Severity:    SeverityHigh,
		Regex:       regexp.MustCompile(`\bsbp_[a-f0-9]{32,64}\b`),
		RevokeURL:   "https://supabase.com/dashboard/account/tokens",
	},
	{
		ID:          "supabase-service-role",
		Description: "Supabase service_role JWT",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b`),
		Verify:      verifyJWTServiceRole,
		RevokeURL:   "https://supabase.com/dashboard/project/_/settings/api-keys",
		Advice:      "Rotate the JWT secret (legacy API settings) or disable legacy API keys, then redeploy.",
	},
	{
		ID:          "npm-token",
		Description: "npm access token",
		Severity:    SeverityHigh,
		Regex:       regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`),
		RevokeURL:   "https://www.npmjs.com/settings/~/tokens",
	},
	{
		ID:          "npmrc-auth-token",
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
		Description: "Password embedded in a URL",
		Severity:    SeverityHigh,
		// User and password stick to RFC 3986 userinfo characters. That keeps
		// code punctuation (quotes, backslashes, spaces) from completing a match.
		Regex:       regexp.MustCompile(`\b(?:https?|ftps?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|mssql)://([A-Za-z0-9._~%!$&'()*+,;=-]{1,64}):([A-Za-z0-9._~%!$&'()*+,;=-]{4,256})@`),
		SecretGroup: 2,
		Verify:      verifyURLCredential,
		Advice:      "Change the password, then load it from the environment instead.",
	},
	{
		ID:          "private-key",
		Description: "Private key block",
		Severity:    SeverityCritical,
		Regex:       regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`),
		Advice:      "Replace the key pair on the server that trusts it; commit only public keys.",
	},
	{
		ID:          "env-high-entropy",
		Description: "Possible secret in .env-style file",
		Severity:    SeverityPossible,
		Regex:       regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9])[_\-. ]*(?:[A-Z0-9]+[_\-.])*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)(?:[_\-.][A-Z0-9]+)*\s*[:=]\s*["']?([A-Za-z0-9+/=_\-.@]{20,})["']?`),
		SecretGroup: 1,
		PathRegex:   regexp.MustCompile(`(?:^|/)(?:\.env(?:\.[^/]*)?|[^/]*\.env)$`),
		MinEntropy:  3.5,
		MinClasses:  2,
		Verify:      verifyEnvValue,
		Advice:      "If this is a real credential, revoke it with the provider that issued it and rotate.",
	},
}

// Hit is one secret found in a line of text.
type Hit struct {
	Pattern *Pattern
	Start   int // byte offset of the secret within the line
	End     int
	Secret  string
	Masked  string
}

// FindIn returns every match of one pattern in a line, after the path filter,
// entropy floor, character-class floor and pattern-specific verification.
func (p *Pattern) FindIn(line, path string) []Hit {
	if p.PathRegex != nil && !p.PathRegex.MatchString(path) {
		return nil
	}
	matches := p.Regex.FindAllStringSubmatchIndex(line, -1)
	if len(matches) == 0 {
		return nil
	}
	var hits []Hit
	for _, m := range matches {
		g := p.SecretGroup
		if 2*g+1 >= len(m) {
			continue
		}
		start, end := m[2*g], m[2*g+1]
		if start < 0 || end <= start {
			continue
		}
		full := line[m[0]:m[1]]
		secret := line[start:end]
		if p.Verify != nil && !p.Verify(full, secret) {
			continue
		}
		if p.MinEntropy > 0 && Shannon(secret) < p.MinEntropy {
			continue
		}
		if p.MinClasses > 0 && Classes(secret) < p.MinClasses {
			continue
		}
		hits = append(hits, Hit{Pattern: p, Start: start, End: end, Secret: secret, Masked: Mask(secret)})
	}
	return hits
}

// ScanLine runs every pattern against one line and drops any hit whose secret
// overlaps a hit from an earlier (more specific) pattern. Hits come back sorted
// by position in the line.
func ScanLine(line, path string) []Hit {
	var hits []Hit
	for i := range Table {
		p := &Table[i]
		for _, h := range p.FindIn(line, path) {
			if overlapsAny(hits, h.Start, h.End) {
				continue
			}
			hits = append(hits, h)
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].Start < hits[j].Start })
	return hits
}

func overlapsAny(hits []Hit, start, end int) bool {
	for _, h := range hits {
		if start < h.End && h.Start < end {
			return true
		}
	}
	return false
}

// Mask shows the first 8 and last 4 runes of long secrets ("first 8 … last 4").
// Shorter values reveal fewer characters, so the complete secret is never shown.
func Mask(s string) string {
	r := []rune(s)
	n := len(r)
	switch {
	case n >= 17:
		return string(r[:8]) + "…" + string(r[n-4:])
	case n >= 9:
		return string(r[:2]) + "…" + string(r[n-2:])
	case n >= 3:
		return "…" + string(r[n-1:])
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

func verifyEnvValue(full, secret string) bool {
	if len(secret) < 20 {
		return false
	}
	return !looksLikePlaceholder(secret)
}

func verifyAWS(full, secret string) bool {
	// AWS's documented example key IDs end in EXAMPLE; they are not credentials.
	return !strings.Contains(strings.ToUpper(secret), "EXAMPLE")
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

func verifyJWTServiceRole(full, secret string) bool {
	parts := strings.Split(secret, ".")
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		payload, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return false
		}
	}
	var claims struct {
		Role string `json:"role"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return false
	}
	return claims.Role == "service_role"
}
