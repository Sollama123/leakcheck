package patterns

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

// fake builds a deterministic, realistic-looking fake secret from a prefix
// and a length. Tests never contain a complete key literal, so the repository
// itself stays clean under secret scanners (including GitHub push protection).
func fake(prefix string, n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	return prefix + fakeFrom(n, alphabet)
}

func fakeHex(prefix string, n int) string {
	const alphabet = "0123456789abcdef"
	return prefix + fakeFrom(n, alphabet)
}

func fakeUpper(prefix string, n int) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	return prefix + fakeFrom(n, alphabet)
}

func fakeFrom(n int, alphabet string) string {
	b := make([]byte, n)
	x := uint32(0x9e3779b9)
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = alphabet[x%uint32(len(alphabet))]
	}
	return string(b)
}

func b64url(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

func jwtWithRole(role string) string {
	payload := fmt.Sprintf(`{"iss":"supabase","ref":"demo","role":%q,"iat":1700000000,"exp":2000000000}`, role)
	return "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + b64url(payload) + "." + fake("", 43)
}

func pemHeader(kind string) string {
	return "-----BEGIN " + kind + "-----"
}

func jwtSecret(role string) string { return jwtWithRole(role) }

type patternCase struct {
	line   string
	secret string // exact secret the pattern must extract (positives only)
	path   string // optional path override
}

type patternCases struct {
	positives []patternCase
	negatives []patternCase
}

const envValue = "v7kNf92Aq3mZp8Lx4Rt6Wy2Bc"

// findIn runs one pattern on its own, without the overlap rule.
func findIn(p *Pattern, line, path string) []Hit {
	if p.PathRegex != nil && !p.PathRegex.MatchString(path) {
		return nil
	}
	first, _, _ := strings.Cut(line, "\n")
	return p.find(line, 0, len(first), path)
}

func casesByID() map[string]patternCases {
	urlPassword := fake("", 20)
	return map[string]patternCases{
		"openrouter": {
			positives: []patternCase{
				{line: `const key = "` + fake("sk-or-v1-", 40) + `";`},
				{line: `OPENROUTER_API_KEY=` + fake("sk-or-v1-", 64)},
			},
			negatives: []patternCase{
				{line: `const prefix = "sk-or-v1-";`},
				{line: `const key = "sk-or-v1-too-short";`},
				{line: `const key = "` + fake("sk-or-v2-", 40) + `";`},
			},
		},
		"openai": {
			positives: []patternCase{
				{line: `OPENAI_API_KEY="` + fake("sk-proj-", 48)},
				{line: `const k = "` + fake("sk-svcacct-", 48) + `"`},
				{line: `const k = "` + fake("sk-admin-", 48) + `"`},
			},
			negatives: []patternCase{
				{line: `const k = "sk-proj-short"`},
				{line: `const k = "` + fake("sk-or-v1-", 40) + `"`},
				{line: `const k = "ask-proj-` + fake("", 40) + `"`},
			},
		},
		"openai-legacy": {
			positives: []patternCase{
				{line: `const key = "` + fake("sk-", 48) + `";`},
				{line: `OPENAI_API_KEY=` + fake("sk-", 32)},
			},
			negatives: []patternCase{
				{line: `const key = "sk-short";`},
				{line: `const key = "task-` + fake("", 40) + `";`},
				{line: `const key = "` + fake("sk-ant-", 40) + `";`},
			},
		},
		"anthropic": {
			positives: []patternCase{
				{line: `ANTHROPIC_API_KEY=` + fake("sk-ant-api03-", 60)},
				{line: `const k = "` + fake("sk-ant-", 40) + `"`},
			},
			negatives: []patternCase{
				{line: `const k = "sk-ant-short"`},
				{line: `const k = "` + fake("sk-or-v1-", 40) + `"`},
			},
		},
		"github-classic": {
			positives: []patternCase{
				{line: `GITHUB_TOKEN=` + fake("ghp_", 36)},
				{line: `const a = "` + fake("gho_", 36) + `"`},
				{line: `const b = "` + fake("ghu_", 36) + `"`},
				{line: `const c = "` + fake("ghs_", 36) + `"`},
				{line: `const d = "` + fake("ghr_", 36) + `"`},
			},
			negatives: []patternCase{
				{line: `const a = "ghp_short"`},
				{line: `const a = "ghx_` + fake("", 36) + `"`},
				{line: `const a = "ghp_` + fake("", 20) + `"`},
			},
		},
		"github-fine-grained": {
			positives: []patternCase{
				{line: `token = "github_pat_` + fake("", 22) + `_` + fake("", 59) + `"`},
			},
			negatives: []patternCase{
				{line: `token = "github_pat_short"`},
				{line: `token = "github_pat_` + fake("", 20) + `"`},
			},
		},
		"aws": {
			positives: []patternCase{
				{line: `aws_access_key_id = "` + fakeUpper("AKIA", 16) + `"`},
				{line: `aws_access_key_id = "` + fakeUpper("ASIA", 16) + `"`},
				{line: `aws_access_key_id = "` + fakeUpper("ABIA", 16) + `"`},
				{line: `aws_access_key_id = "` + fakeUpper("ACCA", 16) + `"`},
			},
			negatives: []patternCase{
				{line: `aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"`},
				{line: `aws_access_key_id = "AKIA1234"`},
				{line: `aws_access_key_id = "` + fakeUpper("akia", 16) + `"`},
				{line: `aws_access_key_id = "` + fakeUpper("AKIA", 17) + `"`},
			},
		},
		"google": {
			positives: []patternCase{
				{line: `const key = "` + fake("AIza", 35) + `"`},
			},
			negatives: []patternCase{
				{line: `const key = "` + fake("AIza", 20) + `"`},
				{line: `const key = "` + fake("AIza", 35) + `x"`},
			},
		},
		"stripe-live": {
			positives: []patternCase{
				{line: `STRIPE_SECRET_KEY=` + fake("sk_live_", 24)},
				{line: `const k = "` + fake("rk_live_", 24) + `"`},
			},
			negatives: []patternCase{
				{line: `const k = "` + fake("pk_live_", 24) + `"`},
				{line: `const k = "` + fake("sk_test_", 24) + `"`},
				{line: `const k = "sk_live_short"`},
			},
		},
		"stripe-test": {
			positives: []patternCase{
				{line: `const k = "` + fake("sk_test_", 24) + `"`},
				{line: `const k = "` + fake("rk_test_", 24) + `"`},
			},
			negatives: []patternCase{
				{line: `const k = "` + fake("pk_test_", 24) + `"`},
				{line: `const k = "` + fake("sk_live_", 24) + `"`},
			},
		},
		"slack": {
			positives: []patternCase{
				{line: `SLACK_BOT_TOKEN=` + fake("xoxb-", 24)},
				{line: `const a = "xoxp-1234567890-` + fake("", 16) + `"`},
				{line: `const b = "` + fake("xoxa-", 20) + `"`},
				{line: `const c = "` + fake("xoxs-", 20) + `"`},
				{line: `const d = "` + fake("xoxr-", 20) + `"`},
			},
			negatives: []patternCase{
				{line: `const a = "xoxb-short"`},
				{line: `const a = "xoxp-1234567890"`},
				{line: `const a = "` + fake("xoxz-", 24) + `"`},
			},
		},
		"discord-webhook": {
			positives: []patternCase{
				{line: `const hook = "https://discord.com/api/webhooks/123456789012345678/` + fake("", 60) + `";`},
				{line: `const hook = "https://canary.discord.com/api/webhooks/123456789012345678/` + fake("", 60) + `";`},
				{line: `const hook = "https://discordapp.com/api/webhooks/123456789012345678/` + fake("", 60) + `";`},
			},
			negatives: []patternCase{
				{line: `const hook = "https://discord.com/api/webhooks/123/` + fake("", 60) + `";`},
				{line: `const hook = "https://example.com/api/webhooks/123456789012345678/` + fake("", 60) + `";`},
				{line: `const hook = "https://discord.com/api/webhooks/123456789012345678/` + fake("", 20) + `";`},
			},
		},
		"twilio": {
			positives: []patternCase{
				{line: `TWILIO_API_KEY=` + fakeHex("SK", 32)},
				{line: `const k = "` + strings.ToUpper(fakeHex("SK", 32)) + `"`},
			},
			negatives: []patternCase{
				{line: `const k = "` + fakeHex("SK", 31) + `"`},
				{line: `const k = "SK` + strings.Repeat("zz", 16) + `"`},
				{line: `const k = "` + fakeHex("rk", 32) + `"`},
				{line: `const k = "SK` + strings.Repeat("00", 16) + `"`},
				{line: `const k = "SK` + strings.Repeat("0a", 16) + `"`},
			},
		},
		"supabase-secret": {
			positives: []patternCase{
				{line: `SUPABASE_SECRET_KEY=` + fake("sb_secret_", 32)},
			},
			negatives: []patternCase{
				{line: `const k = "sb_secret_short"`},
				{line: `const k = "` + fake("sb_publishable_", 32) + `"`},
			},
		},
		"supabase-pat": {
			positives: []patternCase{
				{line: `SUPABASE_ACCESS_TOKEN=sbp_` + fakeHex("", 40)},
			},
			negatives: []patternCase{
				{line: `const k = "sbp_` + fakeHex("", 20) + `"`},
				{line: `const k = "sbp_` + strings.Repeat("g", 40) + `"`},
			},
		},
		"supabase-service-role": {
			positives: []patternCase{
				{line: `SUPABASE_SERVICE_ROLE_KEY=` + jwtSecret("service_role")},
			},
			negatives: []patternCase{
				{line: `const k = "` + jwtSecret("anon") + `"`},
				{line: `const k = "` + jwtSecret("authenticated") + `"`},
				{line: `const k = "eyJ` + fake("", 12) + `.eyJ` + fake("", 12) + `.` + fake("", 16) + `"`},
			},
		},
		"npm-token": {
			positives: []patternCase{
				{line: `//registry.npmjs.org/:_authToken=npm_` + fake("", 36)},
			},
			negatives: []patternCase{
				{line: `const k = "npm_` + fake("", 30) + `"`},
				{line: `const k = "npm_` + fake("", 37) + `"`},
			},
		},
		"npmrc-auth-token": {
			positives: []patternCase{
				{line: `//registry.npmjs.org/:_authToken=` + fake("", 30) + ``, path: ".npmrc"},
				{line: `//registry.npmjs.org/:_authToken = "` + fake("", 24) + `"`, path: "packages/app/.npmrc"},
			},
			negatives: []patternCase{
				{line: `//registry.npmjs.org/:_authToken=` + fake("", 30), path: "src/app.js"},
				{line: `//registry.npmjs.org/:_authToken=${NPM_TOKEN}`, path: ".npmrc"},
				{line: `//registry.npmjs.org/:_authToken=your-token-here-please`, path: ".npmrc"},
				{line: `//registry.npmjs.org/:_authToken=` + strings.Repeat("a", 30), path: ".npmrc"},
			},
		},
		"url-credentials": {
			positives: []patternCase{
				// Built from pieces so this test file never contains a literal user:pass@ URL.
				{line: `const url = "postgres://admin:` + urlPassword + `@db.internal:5432/app";`, secret: urlPassword},
				{line: `const url = "https://deploy:` + fake("", 21) + `@api.example.com/v1";`},
				{line: `const url = "postgres://svc:` + fake("", 9) + ":" + fake("", 9) + `@db.internal/app";`, secret: fake("", 9) + ":" + fake("", 9)},
				{line: `const url = "mongodb+srv://svc:` + fake("", 18) + `@cluster0.example.net/db";`},
			},
			negatives: []patternCase{
				{line: `const url = "https://user:password@example.com/db";`},
				{line: `const url = "postgres://postgres:postgres@localhost:5432/app";`},
				{line: `const url = "https://example.com/path";`},
				{line: `const hosts = "http://localhost:3000,http://localhost:4000", me = "a@b.example";`},
				// Out of scope: Sentry DSNs carry a public key in the same place.
				{line: `const dsn = "https://` + fakeHex("", 32) + `@o1.ingest.example.com/2";`},
				{line: `const url = "mailto:user:pass@example.com";`},
				{line: `const url = "redis://cache:` + strings.Repeat("x", 12) + `@redis.internal:6379";`},
				// Code punctuation between a scheme and an @ must not form a match.
				{line: `hits[0].Secret != line[len("const url = \"https://deploy:"):len(line)-len("@example.com\";")]`},
			},
		},
		"private-key": {
			positives: []patternCase{
				{line: pemHeader("RSA PRIVATE KEY") + "\n" + fake("MII", 61), secret: pemHeader("RSA PRIVATE KEY")},
				{line: pemHeader("PRIVATE KEY") + "\n" + fake("MII", 61), secret: pemHeader("PRIVATE KEY")},
				{line: pemHeader("EC PRIVATE KEY") + "\n" + fake("MII", 61), secret: pemHeader("EC PRIVATE KEY")},
				{line: pemHeader("OPENSSH PRIVATE KEY") + "\n" + fake("MII", 61), secret: pemHeader("OPENSSH PRIVATE KEY")},
				{line: pemHeader("ENCRYPTED PRIVATE KEY") + "\n" + fake("MII", 61), secret: pemHeader("ENCRYPTED PRIVATE KEY")},
				{line: pemHeader("PGP PRIVATE KEY BLOCK") + "\n" + fake("MII", 61), secret: pemHeader("PGP PRIVATE KEY BLOCK")},
			},
			negatives: []patternCase{
				{line: pemHeader("PUBLIC KEY") + "\n" + fake("MII", 61)},
				{line: pemHeader("CERTIFICATE") + "\n" + fake("MII", 61)},
				{line: pemHeader("PRIVATE KEY")},
				{line: `if strings.HasPrefix(s, "` + pemHeader("PRIVATE KEY") + `") {`},
				{line: "-----END " + "PRIVATE KEY-----"},
			},
		},
		"generic-secret": {
			positives: []patternCase{
				{line: `OPENAI_KEY=` + envValue, secret: envValue, path: ".env"},
				{line: `export MY_TOKEN="` + envValue + `"`, secret: envValue},
				{line: `  client_secret: ` + envValue, secret: envValue, path: "values.yaml"},
				{line: `apiKey: "` + envValue + `",`, secret: envValue},
				{line: `"auth_token": "` + envValue + `"`, secret: envValue},
				{line: `define('AUTH_KEY', '` + envValue + `');`, secret: envValue},
				{line: `"Server=db;Password=` + envValue + `;"`, secret: envValue},
				{line: `PASSWD=` + envValue, secret: envValue, path: ".env"},
				{line: `_API_KEY=` + envValue, secret: envValue, path: ".env"},
				{line: `api_key=` + envValue, secret: envValue, path: ".env"},
			},
			negatives: []patternCase{
				{line: `MONKEY=` + envValue, path: ".env"},
				{line: `KEYBOARD=` + envValue, path: ".env"},
				{line: `TOKENIZER=` + envValue, path: ".env"},
				{line: `API_KEY=` + envValue, path: "src/app.js"},
				{line: `public_key = "` + envValue + `"`},
				{line: `token_type = "` + envValue + `"`},
				{line: `password = "` + envValue + ` is wrong"`},
				{line: `API_KEY=your-key-here-please-change-me`, path: ".env"},
				{line: `API_KEY=` + strings.Repeat("a", 30), path: ".env"},
				{line: `API_KEY=abcdefghijklmnopqrstuvwx`, path: ".env"},
				{line: `API_KEY=test_9fK2mQ7xR4vT8wZ3nB6c`, path: ".env"},
			},
		},
		"google-oauth": {
			positives: []patternCase{{line: `k = "` + fake("GOCSPX-", 28) + `"`}},
			negatives: []patternCase{{line: `k = "` + (fake("GOCSPX-", 28))[:12] + `"`}},
		},
		"gitlab": {
			positives: []patternCase{{line: `k = "` + fake("glpat-", 20) + `"`}},
			negatives: []patternCase{{line: `k = "` + (fake("glpat-", 20))[:12] + `"`}},
		},
		"slack-webhook": {
			positives: []patternCase{{line: `k = "` + "https://hooks.slack.com/services/" + fakeUpper("T", 10) + "/" + fakeUpper("B", 10) + "/" + fake("", 24) + `"`}},
			negatives: []patternCase{{line: `k = "` + ("https://hooks.slack.com/services/" + fakeUpper("T", 10) + "/" + fakeUpper("B", 10) + "/" + fake("", 24))[:12] + `"`}},
		},
		"stripe-webhook": {
			positives: []patternCase{{line: `k = "` + fake("whsec_", 32) + `"`}},
			negatives: []patternCase{{line: `k = "` + (fake("whsec_", 32))[:12] + `"`}},
		},
		"sendgrid": {
			positives: []patternCase{{line: `k = "` + fake("SG.", 22) + "." + fake("", 43) + `"`}},
			negatives: []patternCase{{line: `k = "` + (fake("SG.", 22) + "." + fake("", 43))[:12] + `"`}},
		},
		"telegram": {
			positives: []patternCase{{line: `k = "` + "8812093" + "441:" + fake("AA", 33) + `"`}},
			negatives: []patternCase{{line: `k = "` + ("8812093" + "441:" + fake("AA", 33))[:12] + `"`}},
		},
		"pypi": {
			positives: []patternCase{{line: `k = "` + fake("pypi-AgEIcHlwaS5vcmc", 80) + `"`}},
			negatives: []patternCase{{line: `k = "` + (fake("pypi-AgEIcHlwaS5vcmc", 80))[:12] + `"`}},
		},
		"huggingface": {
			positives: []patternCase{{line: `k = "` + fake("hf_", 34) + `"`}},
			negatives: []patternCase{{line: `k = "` + (fake("hf_", 34))[:12] + `"`}},
		},
		"groq": {
			positives: []patternCase{{line: `k = "` + fake("gsk_", 52) + `"`}},
			negatives: []patternCase{{line: `k = "` + (fake("gsk_", 52))[:12] + `"`}},
		},
		"replicate": {
			positives: []patternCase{{line: `k = "` + fake("r8_", 37) + `"`}},
			negatives: []patternCase{{line: `k = "` + (fake("r8_", 37))[:12] + `"`}},
		},
		"xai": {
			positives: []patternCase{{line: `k = "` + fake("xai-", 80) + `"`}},
			negatives: []patternCase{{line: `k = "` + (fake("xai-", 80))[:12] + `"`}},
		},
		"digitalocean": {
			positives: []patternCase{{line: `k = "` + fakeHex("dop_v1_", 64) + `"`}},
			negatives: []patternCase{{line: `k = "` + (fakeHex("dop_v1_", 64))[:12] + `"`}},
		},
		"shopify": {
			positives: []patternCase{{line: `k = "` + fakeHex("shpat_", 32) + `"`}},
			negatives: []patternCase{{line: `k = "` + (fakeHex("shpat_", 32))[:12] + `"`}},
		},
		"linear": {
			positives: []patternCase{{line: `k = "` + fake("lin_api_", 40) + `"`}},
			negatives: []patternCase{{line: `k = "` + (fake("lin_api_", 40))[:12] + `"`}},
		},
		"cloudflare": {
			positives: []patternCase{{line: `k = "` + fake("cfk_", 48) + `"`}, {line: `k = "` + fake("cfut_", 48) + `"`}, {line: `k = "` + fake("cfat_", 48) + `"`}},
			negatives: []patternCase{{line: `k = "` + fake("cfut_", 40) + `"`}, {line: `k = "` + fake("cfx_", 48) + `"`}},
		},
		"notion": {
			positives: []patternCase{{line: `k = "` + fake("ntn_", 46) + `"`}},
			negatives: []patternCase{{line: `k = "ntn_short"`}, {line: `k = "` + fake("cntn_", 46) + `"`}},
		},
		"aws-secret": {
			positives: []patternCase{{line: `aws_secret_access_key = ` + fake("", 40)}},
			negatives: []patternCase{{line: `aws_secret_access_key = os.environ["X"]`}},
		},
		"azure-storage": {
			positives: []patternCase{{line: `AccountName=a;AccountKey=` + fake("", 86) + `==;`}},
			negatives: []patternCase{{line: `AccountKey=<your key>`}},
		},
		"jwt": {
			positives: []patternCase{{line: `t = "` + jwtWithRole("admin") + `"`}},
			negatives: []patternCase{{line: `t = "` + jwtWithRole("anon") + `"`}},
		},
	}
}

// TestPatternsPositiveAndNegative runs the positive/negative table and fails
// if any pattern in Table lacks either side. That coverage gate is the point:
// a new pattern cannot be added without proving it fires and stays quiet.
func TestPatternsPositiveAndNegative(t *testing.T) {
	cases := casesByID()

	seen := map[string]bool{}
	for _, p := range Table {
		if seen[p.ID] {
			t.Fatalf("duplicate pattern id %q", p.ID)
		}
		seen[p.ID] = true
		if p.Description == "" || p.Regex == nil {
			t.Fatalf("pattern %q is missing a description or regex", p.ID)
		}
		switch p.Severity {
		case SeverityCritical, SeverityHigh, SeverityInfo, SeverityPossible:
		default:
			t.Fatalf("pattern %q has unknown severity %q", p.ID, p.Severity)
		}
		if p.RevokeURL == "" && p.Advice == "" {
			t.Fatalf("pattern %q has neither a revoke URL nor advice", p.ID)
		}
		tc, ok := cases[p.ID]
		if !ok {
			t.Fatalf("pattern %q has no positive/negative test cases", p.ID)
		}
		if len(tc.positives) == 0 || len(tc.negatives) == 0 {
			t.Fatalf("pattern %q needs at least one positive and one negative case", p.ID)
		}
	}
	for id := range cases {
		if !seen[id] {
			t.Fatalf("test cases reference unknown pattern %q", id)
		}
	}
	for i := range Table {
		p := &Table[i]
		tc := cases[p.ID]
		for _, c := range tc.positives {
			path := c.path
			if path == "" {
				path = "src/app.js"
			}
			hits := findIn(p, c.line, path)
			if len(hits) != 1 {
				t.Errorf("%s: positive line %q: want 1 hit, got %d", p.ID, c.line, len(hits))
				continue
			}
			h := hits[0]
			wantSecret := c.secret
			if wantSecret == "" {
				// Cases without an explicit secret must embed the hit anywhere.
				if !strings.Contains(c.line, h.Secret) {
					t.Errorf("%s: secret %q not part of line %q", p.ID, h.Secret, c.line)
				}
			} else if h.Secret != wantSecret {
				t.Errorf("%s: secret = %q, want %q", p.ID, h.Secret, wantSecret)
			}
			if h.Masked != Mask(h.Secret) {
				t.Errorf("%s: masked = %q, want Mask(secret)", p.ID, h.Masked)
			}
			if h.Masked == h.Secret {
				t.Errorf("%s: masked value equals the secret", p.ID)
			}
			if strings.Trim(h.Secret, h.Secret[:1]) == "" && p.MinEntropy > 0 {
				t.Errorf("%s: accepted a single-character-repeated secret", p.ID)
			}
		}
		for _, c := range tc.negatives {
			path := c.path
			if path == "" {
				path = "src/app.js"
			}
			if hits := findIn(p, c.line, path); len(hits) != 0 {
				t.Errorf("%s: negative line %q matched: %q", p.ID, c.line, hits[0].Secret)
			}
		}
	}
}

func TestScanLineDedupePrefersSpecificPattern(t *testing.T) {
	line := `OPENAI_API_KEY=` + fake("sk-proj-", 48)
	hits := ScanText(line, ".env")
	if len(hits) != 1 || hits[0].Pattern.ID != "openai" {
		t.Fatalf("want only the openai hit on a .env line, got %d hits: %+v", len(hits), hits)
	}

	line = `const url = "https://deploy:` + fake("ghp_", 36) + `@example.com";`
	hits = ScanText(line, "src/app.js")
	if len(hits) != 1 || hits[0].Pattern.ID != "github-classic" || hits[0].Secret != line[len("const url = \"https://deploy:"):len(line)-len("@example.com\";")] {
		t.Fatalf("want only the github-classic hit inside the URL, got %d hits: %+v", len(hits), hits)
	}
}

func TestScanLineReturnsHitsSortedByPosition(t *testing.T) {
	first := fake("sk-or-v1-", 40)
	second := fake("AIza", 35)
	line := `const a = "` + first + `", b = "` + second + `";`
	hits := ScanText(line, "config.js")
	if len(hits) != 2 {
		t.Fatalf("want 2 hits, got %d", len(hits))
	}
	if hits[0].Pattern.ID != "openrouter" || hits[1].Pattern.ID != "google" {
		t.Fatalf("hits out of order: %s then %s", hits[0].Pattern.ID, hits[1].Pattern.ID)
	}
	if hits[0].Start >= hits[1].Start {
		t.Fatalf("hit offsets not sorted: %d, %d", hits[0].Start, hits[1].Start)
	}
}

func TestMask(t *testing.T) {
	for n := 1; n <= 200; n++ {
		s := fake("", n)
		m := Mask(s)
		if m == s {
			t.Fatalf("Mask(%d chars) returned the secret", n)
		}
		if !strings.Contains(m, "…") {
			t.Fatalf("Mask(%d chars) = %q lacks the ellipsis", n, m)
		}
		if strings.Contains(m, s) {
			t.Fatalf("Mask(%d chars) contains the whole secret", n)
		}
		if n >= 3 && utf8.RuneCountInString(m) >= n {
			t.Fatalf("Mask(%d chars) = %q is not shorter than the secret", n, m)
		}
	}

	long := fake("", 40)
	if want := long[:8] + "…" + long[36:]; Mask(long) != want {
		t.Fatalf("long mask = %q, want first 8 … last 4 (%q)", Mask(long), want)
	}
	// Short values are passwords as often as keys: show almost nothing.
	for in, want := range map[string]string{"": "…", "abc": "…", "hunter2!": "hu…", "abcdefghij0123456789": "abcd…89"} {
		if got := Mask(in); got != want {
			t.Fatalf("Mask(%q) = %q, want %q", in, got, want)
		}
	}
	multi := "sk-é-é-é-é-é-é-é-é-é-é-é-é"
	got := Mask(multi)
	if !utf8.ValidString(got) || got == multi || !strings.Contains(got, "…") {
		t.Fatalf("Mask mangled UTF-8: %q", got)
	}
}

func TestShannonAndClasses(t *testing.T) {
	entropy := []struct {
		in   string
		want float64
	}{
		{"", 0},
		{"aaaa", 0},
		{"ab", 1},
		{"aabb", 1},
		{"abcd", 2},
		{strings.Repeat("ab", 50), 1},
	}
	for _, tc := range entropy {
		if got := Shannon(tc.in); got != tc.want {
			t.Errorf("Shannon(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
	classes := []struct {
		in   string
		want int
	}{
		{"", 0},
		{"---", 0},
		{"abc", 1},
		{"ABC", 1},
		{"123", 1},
		{"a1", 2},
		{"A1", 2},
		{"aA", 2},
		{"aA1", 3},
	}
	for _, tc := range classes {
		if got := Classes(tc.in); got != tc.want {
			t.Errorf("Classes(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestEnvEntropyRuleThresholds(t *testing.T) {
	// The .env candidate rule must stay quiet on ordinary config lines.
	quiet := []string{
		`NODE_ENV=production`,
		`API_URL=https://api.example.com/v1`,
		`LOG_LEVEL=debug`,
		`REQUEST_TIMEOUT_MS=30000`,
		`SESSION_TIMEOUT=86400`,
		`FEATURE_FLAGS=a,b,c`,
	}
	for _, line := range quiet {
		if hits := ScanText(line, ".env"); len(hits) != 0 {
			t.Errorf("quiet .env line %q was flagged: %s", line, hits[0].Pattern.ID)
		}
	}
	// A long random value under a secret-ish name in an env file is flagged.
	line := `JWT_SECRET=` + envValue
	hits := ScanText(line, ".env")
	if len(hits) != 1 || hits[0].Pattern.ID != "generic-secret" {
		t.Fatalf("want generic-secret hit, got %+v", hits)
	}
}

// FuzzScanLine: hostile text must not panic, and every hit must point at the
// secret it reports without showing it.
func FuzzScanLine(f *testing.F) {
	for _, tc := range casesByID() {
		for _, c := range append(tc.positives, tc.negatives...) {
			f.Add(c.line, c.path)
		}
	}
	f.Fuzz(func(t *testing.T, text, path string) {
		lines := strings.Split(text, "\n")
		for _, h := range ScanText(text, path) {
			if got := lines[h.Line-1][h.Start:h.End]; got != h.Secret {
				t.Fatalf("hit points at %q, not %q", got, h.Secret)
			}
			if strings.Contains(h.Masked, h.Secret) {
				t.Fatalf("mask %q shows the secret", h.Masked)
			}
		}
		redacted := Redact(text)
		if strings.Count(redacted, "\n") != strings.Count(text, "\n") {
			t.Fatal("Redact changed the number of lines")
		}
		for _, h := range ScanText(text, ".env") {
			if h.Pattern.ID != "private-key" && len(h.Secret) >= 12 && strings.Contains(redacted, h.Secret) {
				t.Fatalf("Redact left %q", h.Secret)
			}
		}
	})
}

func TestRedact(t *testing.T) {
	key, pw, body := fake("sk-or-v1-", 40), fake("", 9), fake("MII", 61)
	in := "A=" + key + " # leakcheck:allow\nseen " + key + " again\nurl postgres://svc:" + pw + "@db.internal/app\n" +
		pemHeader("RSA PRIVATE KEY") + "\n" + body + "\n" + strings.Replace(pemHeader("RSA PRIVATE KEY"), "BEGIN", "END", 1) + "\nPORT=8080\n"
	out := Redact(in)
	for _, secret := range []string{key, pw, body} {
		if strings.Contains(out, secret) {
			t.Errorf("Redact left %q in:\n%s", secret, out)
		}
	}
	if !strings.HasSuffix(out, "\nPORT=8080\n") || strings.Count(out, "\n") != strings.Count(in, "\n") || strings.Count(out, Mask(key)) != 2 {
		t.Errorf("Redact broke the rest:\n%s", out)
	}
	if cut := Redact(pemHeader("PRIVATE KEY") + "\n" + body + "\n" + body); strings.Contains(cut, body) {
		t.Errorf("a key without an end marker survived:\n%s", cut)
	}
	if s := "docs mention " + pemHeader("PRIVATE KEY") + "\nand go on\n"; Redact(s) != s {
		t.Errorf("a mere mention was changed:\n%s", Redact(s))
	}
}
