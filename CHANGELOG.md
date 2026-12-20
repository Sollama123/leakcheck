# Changelog

All notable changes to leakcheck are recorded here. The JSON report shape is
versioned by `schema_version` (currently `1`).

## [0.1.0] — 2026-12-19

First working release. Single static Go binary, stdlib only, zero network.

### Added

- `leakcheck [path]` scans the working tree (tracked + untracked non-ignored
  files via `git ls-files -co --exclude-standard`, or a directory walk outside
  git), skipping `.git/`, binaries (NUL in first 8 KB) and files over 2 MB; a
  non-git folder is not an error.
- Git history scan streaming `git log -p --all --no-color -U0` and checking
  added lines only, reporting commit sha, committer date, path and line number;
  a key deleted in a later commit is still found. Caps at 10,000 commits /
  256 MB and says when older commits were not checked.
- `--staged` scans only added lines in `git diff --cached -U0` (staged
  deletions never produce findings).
- Declarative pattern table (21 rules, RE2-safe regexes, one row per format):
  OpenRouter, OpenAI (proj/svcacct/admin + legacy `sk-`), Anthropic, GitHub
  classic + fine-grained, AWS access key IDs, Google, Stripe live/test
  (publishable keys ignored), Slack, Discord webhooks, Twilio, Supabase
  secret/PAT/service_role JWT, npm tokens and `.npmrc` `_authToken`,
  credentials in URLs, private-key blocks, and a high-entropy `.env`-only
  candidate rule.
- Human report grouped by source and file/commit with masked key
  (first 8 … last 4), redacted one-line context, and revoke link or rotate
  advice; verdict line “N keys in M files. If any of these was ever pushed or
  shared, treat it as leaked: revoke it, then rotate.”
- `--json` stable report (`schema_version: 1`), `--html` self-contained
  single-file report, `-o file`, `--quiet`, `--patterns`.
- Suppression: `.leakcheckignore` (gitignore-style globs, `!` negation, `#`
  comments) and inline `leakcheck:allow` comments, applied to tree, staged and
  history.
- `--install-hook` / `--uninstall-hook`: clearly marked POSIX-sh block in the
  git pre-commit hook running `leakcheck --staged --quiet "$(git rev-parse
  --show-toplevel)"`; idempotent, refuses to modify hooks it did not write,
  uninstall removes only its own block.
- Exit codes 0 clean / 1 findings / 2 error.
- Tests: positive + negative case for every pattern (enforced coverage gate),
  masking/entropy/JWT unit tests, temp-dir and temp-repo scan tests, ignore/
  allow tests, hook idempotence/refusal tests, output tests, CLI exit-code
  tests, and a built-binary end-to-end hook test.
- CI workflow: `go vet`, `go test`, and Linux/macOS/Windows cross-builds on
  Ubuntu and macOS.
