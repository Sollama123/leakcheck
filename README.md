# leakcheck

**Find the API keys you accidentally left in your project — before you push them.**

Run `leakcheck` in any project and it hunts through the files you'd upload, your
staged changes and your entire git history, then tells you exactly where each
key is, the masked value, and the page to revoke it. No network, no account, no
telemetry, no config to learn.

![status: v0.1](https://img.shields.io/badge/status-v0.1-orange)
![go: 1.22+](https://img.shields.io/badge/go-1.22%2B-blue)
![dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)
![network: never](https://img.shields.io/badge/network-never-success)

```
$ leakcheck
leakcheck · /Users/sam/demo-app
42 files scanned · 86 commits scanned · working tree + git history

WORKING TREE (1 finding)
  config.js
    line 3 · [critical] OpenRouter API key
        key      sk-or-v1…a3f2
        context  const apiKey = "sk-or-v1…a3f2";
        Revoke:  https://openrouter.ai/settings/keys

GIT HISTORY (1 finding)
  commit 9f2c1ab · 2026-12-18
    old.js:1 · [critical] Anthropic API key
        key      sk-ant-a…9xQw
        context  const k = "sk-ant-a…9xQw";
        Revoke:  https://console.anthropic.com/settings/keys

2 keys in 2 files. If any of these was ever pushed or shared, treat it as leaked: revoke it, then rotate.
```

> A key deleted in a later commit is still caught, with the commit that added
> it. If a key ever reached a server, revoking is the only fix — leakcheck just
> makes that happen before it's too late.

## Install

Requires Go 1.22+ (to build) and git (to scan history and staged changes; a
plain folder still works without git).

```sh
go install github.com/Sollama123/leakcheck@latest
```

Make sure `$(go env GOPATH)/bin` is on your `PATH`. Or build from a clone:

```sh
git clone https://github.com/Sollama123/leakcheck.git
cd leakcheck
go build -o leakcheck .
```

## Use

```sh
leakcheck                 # scan the current folder: files + git history
leakcheck ~/code/my-app   # scan another folder (a subfolder limits history to it)
leakcheck --staged        # only what you're about to commit
leakcheck --no-history    # working tree only
leakcheck --json          # machine-readable report (schema_version 1)
leakcheck --html -o report.html
leakcheck --quiet         # print nothing; exit code only (for scripts/hooks)
leakcheck --patterns      # list every pattern and its revoke/rotate link
```

| Flag | Meaning |
|------|---------|
| `--staged` | Scan only the staged diff (added lines), nothing from the working tree or history. Needs a git repo. |
| `--no-history` | Skip `git log -p`. |
| `--json` | Print the JSON report to stdout (or to `-o`). |
| `--html` | Print a self-contained HTML report to stdout (or to `-o`). |
| `-o file` | Write `--html` or `--json` output to a file instead of stdout. |
| `--quiet` | No report output; exit code only. Errors still go to stderr. |
| `--patterns` | List all patterns with severity, description and revoke/rotate target. |
| `--install-hook` | Write a marked block into `.git/hooks/pre-commit` (see below). |
| `--uninstall-hook` | Remove only leakcheck's marked block. |
| `-h`, `--help` | Usage. |

Flags come before the optional `[path]`; the path defaults to the current
directory. Exit codes: **0** clean, **1** findings, **2** error.

## What it scans

1. **The files you'd actually upload.** Inside a git repo it uses
   `git -C <path> ls-files -z -co --exclude-standard`, i.e. tracked files plus
   untracked files that are not gitignored. Outside git it walks the directory.
   It skips `.git/`, files over 2 MB, and binaries (a NUL byte in the first
   8 KB). Nothing else is skipped by default. Counts of skipped binary/large/
   unreadable files are shown in the header.
2. **Staged changes with `--staged`.** `git -C <path> diff --cached --no-color -U0
   --no-ext-diff --no-textconv --no-renames --relative -- .`. Only added lines
   are checked — staging a *deletion* of a secret is never blocked.
3. **All of git history (default).**
   `git -C <path> log -p --all --no-color -U0 --no-ext-diff --no-textconv
   --no-renames --diff-merges=off --relative --format=%x1e%H%x1f%cI -- .`
   Only added lines are checked, reported with the commit sha, committer date,
   path and the line number in the file at that commit. Rename detection is off,
   so a renamed file is treated as a delete + add (conservative). When `path` is
   a subfolder, both the file scan and history are limited to that subtree and
   paths are reported relative to it. If history exceeds 10,000 commits or
   256 MB of diff output the scan stops and says older commits were NOT checked.

Git is always invoked through pipes with `GIT_OPTIONAL_LOCKS=0` and
`GIT_TERMINAL_PROMPT=0`; the subcommands used never contact a remote.

## Output

### Text

Grouped into WORKING TREE / STAGED CHANGES / GIT HISTORY, then by file (tree and
staged) or by commit (history). Each finding shows the pattern name and severity,
the masked secret, one redacted context line, and the revoke link (or the
rotate advice when no single page exists). The verdict line is always the same
shape:

```
N keys in M files. If any of these was ever pushed or shared, treat it as leaked: revoke it, then rotate.
```

(`1 key in 1 file.` when singular; `0 keys in 0 files. Nothing to revoke.` when
clean. History-only findings still count toward N and M.) ANSI color is used
only on a terminal; `NO_COLOR=1` or `TERM=dumb` disables it.

### JSON

Stable schema, `schema_version: 1`, pretty-printed, numbers and field names
never change within a major version. **No raw secret is ever present.**

```json
{
  "schema_version": 1,
  "tool": "leakcheck",
  "tool_version": "0.1.0",
  "scanned_path": "/Users/sam/demo-app",
  "mode": "tree+history",
  "repository": true,
  "generated_at": "2026-12-19T21:00:00Z",
  "files_scanned": 42,
  "commits_scanned": 86,
  "history_truncated": false,
  "skipped": { "binary": 2, "large": 1, "unreadable": 0 },
  "findings": [
    {
      "pattern": "openrouter",
      "description": "OpenRouter API key",
      "severity": "critical",
      "masked": "sk-or-v1…a3f2",
      "source": "tree",
      "path": "config.js",
      "line": 3,
      "context": "const apiKey = \"sk-or-v1…a3f2\";",
      "revoke_url": "https://openrouter.ai/settings/keys"
    }
  ],
  "summary": {
    "keys": 1,
    "files": 1,
    "verdict": "1 key in 1 file. If any of these was ever pushed or shared, treat it as leaked: revoke it, then rotate."
  }
}
```

`source` is `tree`, `staged` or `history`. `commit` and `date` appear only on
history findings; `advice` only when the pattern has extra guidance; `findings`
is always an array (never `null`).

### HTML

`--html -o report.html` (or `--html` to stdout) writes one self-contained file:
inline CSS, no scripts, no images, no fonts, no external assets. The only
absolute URLs are the revoke links inside `<a href>`, which a browser will not
request unless you click them. Print-friendly.

## Patterns

One declarative table in [`internal/patterns/patterns.go`](internal/patterns/patterns.go);
every row has a positive and a negative test, and the test suite fails if a
pattern lacks either. Severities: `critical` (live, billable or account-level
credential), `high`, `info`, `possible` (heuristic hit worth a look).

| id | sev | finds | revoke / rotate | confidence |
|----|-----|-------|-----------------|------------|
| `openrouter` | critical | `sk-or-v1-…` | https://openrouter.ai/settings/keys | prefix certain; charset/length relaxed to ≥20 of `[A-Za-z0-9_-]` |
| `openai` | critical | `sk-proj-…`, `sk-svcacct-…`, `sk-admin-…` | https://platform.openai.com/api-keys | prefixes certain |
| `openai-legacy` | high | legacy `sk-…` (≥20 alphanumerics) | https://platform.openai.com/api-keys | **VERIFY owner**: many providers (DeepSeek, Moonshot, …) also use `sk-`. If it isn't OpenAI, revoke it with the issuer. |
| `anthropic` | critical | `sk-ant-…` | https://console.anthropic.com/settings/keys | prefix certain |
| `github-classic` | critical | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` + ≥30 alphanumerics | https://github.com/settings/tokens | certain |
| `github-fine-grained` | critical | `github_pat_…` | https://github.com/settings/personal-access-tokens | token format certain; settings URL **VERIFY** (classic tokens page also lists them) |
| `aws` | critical | `AKIA` / `ASIA` / `ABIA` / `ACCA` + 16 uppercase alphanumerics | https://console.aws.amazon.com/iam | `AKIA`/`ASIA` certain; `ABIA`/`ACCA` **VERIFY** as extra access-key-ID prefixes. Documented `…EXAMPLE` IDs are ignored. |
| `google` | high | `AIza` + 35 characters | https://console.cloud.google.com/apis/credentials | length 39 certain |
| `stripe-live` | critical | `sk_live_…`, `rk_live_…` | https://dashboard.stripe.com/apikeys | certain; publishable `pk_live_…` is ignored |
| `stripe-test` | info | `sk_test_…`, `rk_test_…` | https://dashboard.stripe.com/apikeys | certain |
| `slack` | high | `xoxb-`, `xoxa-`, `xoxp-`, `xoxr-`, `xoxs-` + ≥20 chars, entropy ≥ 3.5 | https://api.slack.com/apps | certain for these prefixes; length/entropy floors keep doc strings like `xoxp-1234567890` quiet. **VERIFY** if Slack adds new `xox…` families |
| `discord-webhook` | high | `discord.com` / `discordapp.com` `/api/webhooks/<id>/<token>` | no single page: channel → Edit Channel → Integrations → Webhooks → delete | format certain |
| `twilio` | high | `SK` + 32 hex (API key SID) | https://console.twilio.com/ → Account → API keys & tokens | **VERIFY**: an API key SID on its own is only half a credential (the secret is shown once beside it); it is flagged because where the SID leaks the secret usually isn't far away |
| `supabase-secret` | critical | `sb_secret_…` | https://supabase.com/dashboard/project/_/settings/api-keys | **VERIFY** prefix, length and dashboard path |
| `supabase-pat` | high | `sbp_` + 32–64 hex | https://supabase.com/dashboard/account/tokens | **VERIFY** length and dashboard path |
| `supabase-service-role` | critical | JWT whose payload has `"role":"service_role"` | https://supabase.com/dashboard/project/_/settings/api-keys | role check is in code; `anon` / `authenticated` JWTs are ignored. **VERIFY** dashboard path. |
| `npm-token` | high | `npm_` + exactly 36 alphanumerics | https://www.npmjs.com/settings/~/tokens | **VERIFY** exact length (regex is strict) |
| `npmrc-auth-token` | high | `_authToken=<16+ chars>` in a `.npmrc` file, entropy ≥ 3.0 | https://www.npmjs.com/settings/~/tokens | pattern certain; value length loose |
| `url-credentials` | high | `scheme://user:password@host` for http(s), ftp(s), postgres, mysql, mongodb(+srv), redis(s), amqp(s), mssql; user and password must be RFC 3986 userinfo characters | no single page: change the password | heuristic; placeholders and well-known local defaults (`postgres:postgres@…`) are dropped; restricting the charset stops code punctuation from completing a match |
| `private-key` | critical | `-----BEGIN … PRIVATE KEY-----` headers (RSA, EC, OPENSSH, ENCRYPTED, PGP BLOCK) | no single page: replace the key pair on the server that trusts it | certain |
| `env-high-entropy` | possible | in a `.env`-style file only: a name ending in / containing the token `KEY`, `TOKEN`, `SECRET`, `PASSWORD` or `PASSWD` with a value that is ≥20 chars, ≥3.5 bits/char Shannon entropy, at least 2 of upper/lower/digit, and not a placeholder word (`your`, `example`, `changeme`, `test`, `fake`, …) | no single page: revoke with whoever issued it | heuristic; names like `MONKEY=` or `KEYBOARD=` do not match |

Notes on the table:

- **Order matters.** Specific provider rules run first; when a generic rule
  (`.env` candidate, URL password) overlaps a specific hit, the specific hit
  wins, so a `sk-proj-…` value in `.env` is one `openai` finding, not two.
- **Entropy** is Shannon entropy in bits per character. `.env` candidates also
  need mixed character classes; `npmrc` tokens just need ≥3.0 bits/char. Both
  reject single-character repeats and placeholder words.
- **Revoke links are best-effort.** Providers move their dashboards; `leakcheck
  --patterns` prints the table in the binary you're running. Where there is no
  single revoke page (private keys, webhooks, URL passwords, generic env
  candidates) the output prints rotate advice instead of a link.
- **Not included in v0.1:** GitLab, Azure, GCP service-account JSON, Datadog,
  SendGrid, Hugging Face, and anything whose format I could not state with
  confidence. Screenshots, binaries, files over 2 MB and unknown custom formats
  are out of scope.

### Adding a pattern

Add one `Pattern` row to `Table` in `internal/patterns/patterns.go`, then add
positives and negatives to `casesByID()` in `internal/patterns/patterns_test.go`.
`go test ./internal/patterns/` fails if either side is missing. Keep regexes
RE2-safe: no `(?=…)`, `(?<=…)` or backreferences. Tests build fake secrets from
prefixes at runtime, so never paste a complete key literal into the repo.

## Suppression

**Nothing is suppressed by default** beyond `.git/`, binaries and files over
2 MB.

- **`.leakcheckignore`** at the scan root, gitignore-style globs, one per line,
  `#` comments, `!` to re-include (last matching rule wins). Supported: `*`,
  `?`, `[abc]` / `[!abc]`, `**`, leading `/` to anchor, trailing `/` for
  directories, unanchored names match at any depth. A matching name also covers
  everything beneath it. It applies to working-tree, staged and history paths
  (history paths are relative to the scan root).
- **Inline:** put `leakcheck:allow` (or `leakcheck: allow`) in a comment on the
  same line and every finding on that line is skipped — in the tree, staged
  diff and history. Because it lives in the line, a committed `leakcheck:allow`
  also hides that line in history, forever. Use it for test fixtures, not for
  keys you merely intend to delete later.

## Pre-commit hook

```sh
leakcheck --install-hook            # in the repo (or pass the repo path)
```

Writes a clearly marked POSIX-sh block (`# >>> leakcheck pre-commit >>>` …
`# <<< leakcheck pre-commit <<<`) into the hook path git reports via
`git rev-parse --git-path hooks/pre-commit` (so worktrees and `core.hooksPath`
work). On each commit it runs:

```sh
leakcheck --staged --quiet "$(git rev-parse --show-toplevel)"
```

and blocks the commit on exit 1 (findings — with a message telling you to run
`leakcheck --staged`) or exit 2 (scanner error). `git commit --no-verify` skips
hooks, as always.

- **Idempotent:** running `--install-hook` again refreshes the same block in
  place; the file is byte-identical.
- **Never clobbers:** if a `pre-commit` hook exists without leakcheck's markers,
  it refuses (exit 2), prints the block for you to add yourself, and leaves the
  file untouched.
- **`--uninstall-hook`** removes only the marked block, keeps lines you added
  around it, and deletes the hook file only when nothing but the shebang is
  left.
- The hook prefers `leakcheck` on `PATH` and falls back to the absolute path of
  the binary that installed it. If neither exists at commit time it prints
  nothing and lets the commit through (it never bricks git).

## Privacy

- **Zero network.** leakcheck makes no HTTP/DNS calls of any kind; there is no
  telemetry, no update check, no account. Its only child processes are local
  `git` invocations (`ls-files`, `rev-parse`, `diff`, `log`) with optional locks
  and terminal prompts disabled.
- **Secrets are masked everywhere.** Text, JSON and HTML only ever contain the
  masked form: first 8 and last 4 characters for secrets of 17+ characters,
  fewer for shorter values. Context lines are redacted for every secret on that
  line before being windowed to ~130 characters, and control characters are
  replaced. The full secret is never printed, logged or written.
- **Reports are yours.** `-o report.html` writes a local file with no external
  assets; the only remote URLs in it are revoke links inside anchors.

## Honest limits

- **A clean scan does not mean "no secrets".** It means none of the formats in
  the table matched. Custom/internal key formats, keys in images or screenshots,
  keys split across lines, encrypted or base64-wrapped values, and keys in
  files over 2 MB or binaries are not found. Entropy hints are guesses.
- **A finding does not mean the key is live.** leakcheck never validates a key
  (that would need the network, and would leak the key to the validator). Treat
  every finding as leaked.
- **History is `git log -p`.** Merge commits print no diff with `-p` (merge
  resolutions that first introduce a key are missed; pass keys added in normal
  commits are caught). Renames are off, so renames show as delete + add.
  History stops at 10,000 commits / 256 MB of diff output and says so. Files
  that were never committed and are gitignored are not scanned in a repo
  (matching "what you'd push"); use a non-git copy of the folder if you want
  them checked.
- **Formats drift.** Provider prefixes and dashboard paths change; the VERIFY
  marks in the pattern table list what to re-check. v0.1.
- **Suppression is deliberate.** `.leakcheckignore` is only read at the scan
  root (no nested files) and is a close approximation of gitignore, not a full
  implementation (no backslash escapes). `leakcheck:allow` hides the whole
  line, including in history.
- **The hook runs only where a binary can be found** and only checks staged
  added lines; history is checked by the full scan, not by the hook.

## Development

```sh
go vet ./...
go test ./...            # unit + integration; ~5 s cold
go test -short ./...     # skips the real-git hook integration test
```

The test suite covers:

- a positive and a negative case for **every** pattern (the test fails if a
  pattern lacks either), plus `.env` quiet-line cases;
- masking invariants for secret lengths 1–200 and multi-byte input, plus exact
  `first 8 … last 4` shape;
- Shannon entropy and character-class counting, placeholder/`EXAMPLE`/dev-default
  filtering, JWT `role` verification;
- temp-dir tree scans: gitignored vs untracked vs tracked files, binary/large/
  unreadable skips, `.gitignore` handling, non-git folders;
- temp-repo history scans: a key committed then deleted is still found with the
  exact commit sha; added lines that start with `++`; paths with spaces, unicode
  and quotes; subfolder scans with relative paths; commit/byte truncation caps;
- staged scans: added line numbers without context, staged new files, staged
  deletions producing no finding, unstaged changes ignored, non-repo error;
- `.leakcheckignore` glob semantics and inline `leakcheck:allow`, for the tree,
  staged and history;
- hook install idempotence, foreign-hook refusal, uninstall preserving user
  lines, `sh -n` syntax check, and a built-binary end-to-end test where a real
  `git commit` containing a key is blocked and a clean one passes;
- JSON schema keys and round-trip; HTML self-containment, HTML escaping and
  "no URL outside revoke anchors"; text grouping, verdict and color behavior;
- CLI exit codes 0/1/2, `--quiet`, `--patterns`, `-h`, bad flag combinations.

CI runs `go vet`, `go test` and Linux/macOS/Windows cross-builds on Ubuntu and
macOS (`.github/workflows/ci.yml`).

## Status

**v0.1.0** — feature-complete for the MVP described in
[CHANGELOG.md](CHANGELOG.md). Single static Go binary, stdlib only, MIT.
Purposefully small: one pattern table, three sources, three outputs. Ideas
parked for later: `--version`, a `--since <commit>` history range, scanning a
directory that is not a git work tree against a separate git dir, GitLab/Azure
patterns once their formats are confirmed, and a small demo fixture repo for the
README GIF.

## License

MIT — see [LICENSE](LICENSE).
