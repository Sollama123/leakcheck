package scan

import (
	"encoding/base64"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

// The corpus is assembled at run time, so no key-shaped string is stored in the repo.
type corpusCase struct {
	name, file, body string
	leak             bool
}

func corpus() []corpusCase {
	rng := rand.New(rand.NewSource(7))
	pick := func(alpha string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alpha[rng.Intn(len(alpha))]
		}
		return string(b)
	}
	const upper, lower, digit = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789"
	an := func(n int) string { return pick(upper+lower+digit, n) }
	hexs := func(n int) string { return pick("0123456789abcdef", n) }
	url := func(n int) string { return pick(upper+lower+digit+"_-", n) }
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	jwt := func(claims string) string {
		return b64(`{"alg":"HS256","typ":"JWT"}`) + "." + b64(claims) + "." + url(43)
	}
	uuid := func() string { return hexs(8) + "-" + hexs(4) + "-" + hexs(4) + "-" + hexs(4) + "-" + hexs(12) }
	pem := func(kind string) string {
		return "-----BEGIN " + kind + "PRIVATE KEY-----\nMII" + an(61) + "\n" + an(64) + "\n-----END " + kind + "PRIVATE KEY-----\n"
	}
	js := func(v string) string { return "const k = \"" + v + "\";\n" }

	var out []corpusCase
	add := func(leak bool, name, file, body string) {
		out = append(out, corpusCase{name, file, body, leak})
	}
	pos := func(name, v string) { add(true, name, "app.js", js(v)) }

	pos("openai-proj", "sk-"+"proj-"+url(120))
	pos("openai-legacy", "sk-"+an(48))
	pos("openrouter", "sk-"+"or-v1-"+hexs(64))
	pos("anthropic", "sk-"+"ant-api03-"+url(93))
	pos("github-pat", "gh"+"p_"+an(36))
	pos("github-fine", "github_"+"pat_"+an(22)+"_"+an(59))
	pos("aws-id", "AK"+"IA"+pick(upper+"234567", 16))
	pos("google", "AI"+"za"+url(35))
	pos("google-trailing-dash", "AI"+"za"+url(34)+"-")
	pos("google-oauth", "GOC"+"SPX-"+url(28))
	pos("stripe-live", "sk_"+"live_"+an(99))
	pos("stripe-webhook", "wh"+"sec_"+an(32))
	pos("slack-bot", "xo"+"xb-"+pick(digit, 12)+"-"+pick(digit, 13)+"-"+an(24))
	pos("slack-webhook", "https://hooks.slack.com/"+"services/T"+pick(upper+digit, 10)+"/B"+pick(upper+digit, 10)+"/"+an(24))
	pos("discord-webhook", "https://discord.com/api/"+"webhooks/"+pick(digit, 19)+"/"+url(68))
	pos("telegram", pick(digit, 10)+":"+"AA"+url(33))
	pos("twilio", "S"+"K"+hexs(32))
	pos("sendgrid", "S"+"G."+url(22)+"."+url(43))
	pos("gitlab", "glp"+"at-"+url(20))
	pos("npm", "np"+"m_"+an(36))
	pos("pypi", "py"+"pi-AgEIcHlwaS5vcmc"+url(120))
	pos("huggingface", "h"+"f_"+pick(upper+lower, 34))
	pos("groq", "gs"+"k_"+an(52))
	pos("replicate", "r"+"8_"+an(37))
	pos("xai", "xa"+"i-"+an(80))
	pos("digitalocean", "do"+"p_v1_"+hexs(64))
	pos("shopify", "shp"+"at_"+hexs(32))
	pos("linear", "lin_"+"api_"+an(40))
	pos("supabase-secret", "sb_"+"secret_"+url(31))
	pos("supabase-service", jwt(`{"role":"service_role","iss":"supabase"}`))
	pos("jwt", jwt(`{"sub":"`+an(12)+`","admin":true,"exp":4102444800}`))
	add(true, "pem-rsa", "id_rsa", pem("RSA "))
	add(true, "pem-pkcs8", "key.pem", pem(""))
	add(true, "pem-openssh", "deploy", pem("OPENSSH "))
	add(true, "pem-json", "sa.json", `{"private_key": "-----BEGIN `+`PRIVATE KEY-----\nMIIEvQ`+an(60)+`\n-----END PRIVATE KEY-----\n"}`)
	add(true, "postgres-url", "db.py", "URL = \"postgresql://svc:"+an(20)+"@db.prod.internal:5432/app\"\n")
	add(true, "mongo-url", "db.js", js("mongodb+srv://admin:"+an(16)+"@cluster0.abcde.mongodb.net/x"))
	add(true, "amqp-url", "q.yml", "broker: amqp://worker:"+an(18)+"@mq.internal/\n")
	add(true, "azure", "a.cfg", "conn=DefaultEndpointsProtocol=https;AccountName=acme;AccountKey="+an(86)+"==;\n")
	add(true, "aws-secret", "cfg.py", "aws_secret_access_key = \""+an(20)+"/"+an(19)+"\"\n")
	add(true, "env-token", ".env", "API_TOKEN="+an(32)+"\n")
	add(true, "env-hex", ".env.production", "SESSION_SECRET="+hexs(64)+"\n")
	add(true, "yaml-password", "values.yaml", "db:\n  password: "+an(20)+"\n")
	add(true, "js-apikey", "c.ts", "export const config = { apiKey: \""+an(32)+"\" };\n")
	add(true, "go-secret", "m.go", "clientSecret := \""+an(40)+"\"\n")
	add(true, "json-token", "s.json", `{"auth_token": "`+an(40)+`"}`+"\n")
	add(true, "php-define", "w.php", "define('AUTH_KEY', '"+an(48)+"');\n")
	add(true, "npmrc", ".npmrc", "//registry.npmjs.org/:_authToken="+uuid()+"\n")
	add(true, "crlf", "w.env", "API_KEY="+an(32)+"\r\nX=1\r\n")
	add(true, "minified", "b.min.js", "var a=1;"+pick(lower+";=", 5000)+"k=\""+"gh"+"p_"+an(36)+"\";\n")
	add(true, "in-lockfile", "package-lock.json", `{"resolved": "https://ci:`+an(24)+`@npm.acme.io/x.tgz"}`+"\n")

	neg := func(name, file, body string) { add(false, name, file, body) }
	neg("git-sha", "v.js", "const commit = \""+hexs(40)+"\";\n")
	neg("sha256", "h.txt", "sha256: "+hexs(64)+"\n")
	neg("uuid", "u.js", "const requestId = \""+uuid()+"\";\n")
	neg("uuid-key", "u2.js", "const cacheKey = \""+uuid()+"\";\n")
	neg("npm-lock", "package-lock.json", `"integrity": "sha512-`+an(86)+`=="`+"\n"+`"token-types": "`+an(30)+`"`+"\n")
	neg("go-sum", "go.sum", "github.com/a/token v1.0.0 h1:"+an(43)+"=\n")
	neg("yarn-lock", "yarn.lock", "  resolved \"https://registry.yarnpkg.com/k/-/key-1.0.0.tgz#"+hexs(40)+"\"\n")
	neg("minified-noise", "v.min.js", "var t={key:\""+an(24)+"\"};"+pick(lower+";=", 3000)+"\n")
	neg("env-ref", "a.js", "const apiKey = process.env.OPENAI_API_KEY;\n")
	neg("env-ref-py", "a.py", "token = os.environ[\"SERVICE_TOKEN_V2\"]\n")
	neg("template", "ci.yml", "api_token: ${{ secrets.DEPLOY_TOKEN_2 }}\n")
	neg("shell-ref", "d.sh", "PASSWORD=\"$DB_PASSWORD_PRODUCTION_1\"\n")
	neg("placeholder", ".env.example", "OPENAI_API_KEY=sk-"+"proj-xxxxxxxxxxxxxxxxxxxxxxxx\nAPI_TOKEN=your-api-token-goes-here-1\nSECRET_KEY=changeme-changeme-changeme-1\n")
	neg("placeholder-gh", "README.md", "export GH_TOKEN=gh"+"p_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\n")
	neg("sequential", "doc.md", "token: gh"+"p_1234567890abcdefghijklmnopqrstuvwxyz\n")
	neg("aws-example", "aws.md", "AK"+"IAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n")
	neg("url-placeholder", "r.md", "postgres://user:password@localhost:5432/db\nredis://:${REDIS_PASSWORD}@host\nhttps://user:<token>@github.com\n")
	neg("url-dev", "compose.yml", "DATABASE_URL: postgres://postgres:postgres@db:5432/app\n")
	neg("pem-mention", "parse.go", "if !strings.HasPrefix(s, \"-----BEGIN "+"PRIVATE KEY-----\") { return }\n")
	neg("pem-doc", "keys.md", "The file starts with `-----BEGIN RSA "+"PRIVATE KEY-----`.\n")
	neg("public-key", "id.pub", "ssh-ed25519 AAAA"+an(64)+" me@host\n")
	neg("public-key-var", "pk.js", "const publicKey = \""+an(44)+"\";\n")
	neg("stripe-pub", "s.js", js("pk_"+"live_"+an(99)))
	neg("supabase-anon", "s.ts", js(jwt(`{"role":"anon","iss":"supabase"}`)))
	neg("jwt-sample", "j.md", jwt(`{"sub":"1234567890","name":"John Doe","iat":1516239022}`)+"\n")
	neg("identifier", "i.ts", "const tokenType = \"AuthorizationBearerHeaderValue2\";\nconst passwordField = \"user_password_confirmation_v2\";\n")
	neg("path-value", "p.py", "PRIVATE_KEY_PATH = \"/etc/ssl/private/server2048.key\"\nTOKEN_URL = \"https://auth.acme.io/oauth2/v1/token\"\n")
	neg("css", "c.css", ".key-"+hexs(12)+" { color: #"+hexs(6)+" }\n")
	neg("i18n", "en.json", `{"password_reset_title": "Reset your password in 2 steps"}`+"\n")
	neg("code-call", "k.go", "key := fmt.Sprintf(\"user:%d:session:%s\", id, sid)\n")
	neg("data-uri", "img.html", "<img src=\"data:image/png;base64,iVBOR"+an(400)+"\">\n")
	return out
}

func TestCorpusPrecisionRecall(t *testing.T) {
	dir := t.TempDir()
	cases := corpus()
	for i, c := range cases {
		p := filepath.Join(dir, fmt.Sprintf("c%03d", i), c.file)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(c.body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r, err := Run(Options{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	hit := map[string]string{}
	for _, f := range r.Findings {
		hit[f.Path[:4]] = f.Pattern
	}
	var tp, fp, fn, tn int
	for i, c := range cases {
		got, ok := hit[fmt.Sprintf("c%03d", i)]
		switch {
		case c.leak && ok:
			tp++
		case c.leak:
			fn++
			t.Errorf("missed: %s", c.name)
		case ok:
			fp++
			t.Errorf("false positive: %s (%s)", c.name, got)
		default:
			tn++
		}
	}
	// The thresholds are the contract: every case in this corpus must be right.
	t.Logf("positives=%d negatives=%d tp=%d fp=%d fn=%d precision=%.3f recall=%.3f",
		tp+fn, fp+tn, tp, fp, fn, float64(tp)/float64(tp+fp), float64(tp)/float64(tp+fn))
}
