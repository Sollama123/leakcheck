# leakcheck: find leaked API keys before you push

A small, offline secret scanner for your files, staged changes and whole git
history. One command, no account, no config, no dependencies, no network.

```
$ leakcheck
leakcheck /Users/sam/demo
2 files · 2 commits · files + staged + git history

CRITICAL  Anthropic API key  sk-ant-a…995y
  old.js:1  deleted, but still in history: 8ac29e9 2026-12-21
  revoke: https://console.anthropic.com/settings/keys

CRITICAL  OpenRouter API key  sk-or-v1…9mhW
  config.js:2  also in history: 8ac29e9 2026-12-21
  revoke: https://openrouter.ai/settings/keys

2 keys in 2 files.
  1. Revoke each key. Deleting the line does not undo a leak.
  2. Move the new key into an environment variable or an ignored file.
  3. Then clean git history (git filter-repo, or BFG) and force-push.
False alarm? Add a leakcheck:allow comment on the line, or see leakcheck --help.
```

## Install

With Go 1.22 or newer:

```sh
go install github.com/Sollama123/leakcheck@latest   # lands in $(go env GOPATH)/bin
```

Or download a macOS, Linux or Windows binary (with `SHA256SUMS`) from the
[releases page](https://github.com/Sollama123/leakcheck/releases), once a release
is published. Or build a clone with `go build`. Git 2.31 or newer is needed for history
and staged changes; a plain folder works without it.

## Use

```sh
leakcheck                   # everything in this folder
leakcheck ~/code/app        # another folder, or one file
leakcheck --staged          # only what you are about to commit
leakcheck --no-history      # skip git history
leakcheck --install-hook    # check every commit
leakcheck --json            # for scripts
leakcheck --sarif -o leakcheck.sarif   # for GitHub code scanning
```

`leakcheck --help` lists every flag. Exit codes are stable: **0** clean, **1**
findings, **2** error.

### Already have findings? Start from a baseline

```sh
leakcheck --json -o .leakcheck-baseline.json    # record today's findings
leakcheck --baseline .leakcheck-baseline.json   # report only new ones
```

A baseline holds masked keys and fingerprints, not keys. A fingerprint is a
truncated hash, so someone could test guesses of a weak password against it:
revoke what you baseline, and think before committing the file to a public repo.

### False alarms

- Put a `leakcheck:allow` comment on the line. It also hides that line in history.
- Or list paths in `.leakcheckignore` (gitignore syntax) in the folder you scan.

## Pre-commit hook

`leakcheck --install-hook` adds a clearly marked block to `pre-commit`. It works
with worktrees and `core.hooksPath` (and tells you when that folder is shared),
never overwrites a hook it did not write, and `leakcheck --uninstall-hook`
removes only its own block. `git commit --no-verify` skips it.

With the [pre-commit](https://pre-commit.com) framework instead:

```yaml
repos:
  - repo: https://github.com/Sollama123/leakcheck
    rev: main   # pin a release tag or commit
    hooks:
      - id: leakcheck
```

## GitHub Action: secret scanning in CI

```yaml
- uses: actions/checkout@v5
  with:
    fetch-depth: 0          # without this there is no history to scan
- uses: Sollama123/leakcheck@main   # pin a release tag or commit
  with:
    args: ""                # e.g. --baseline .leakcheck-baseline.json
```

## What it detects

`leakcheck --patterns` prints the full list with revoke links.

| Kind | Examples |
|------|----------|
| AI providers | OpenAI, Anthropic, OpenRouter, Groq, xAI, Hugging Face, Replicate |
| Cloud | AWS access key ID and secret, Google API key and OAuth secret, Azure storage, DigitalOcean, Supabase |
| Code and packages | GitHub, GitLab, npm, PyPI, Linear |
| Payments and messaging | Stripe (keys and webhook secrets), Shopify, Slack, Discord, Telegram, Twilio, SendGrid |
| Generic | private keys, passwords in connection URLs, JWTs, and random-looking values assigned to names like `api_key`, `client_secret` or `password` |

To keep noise down it ignores placeholders and documented example keys, UUIDs,
bare hashes, `process.env` style references, public and anon keys, and PEM
headers with no key under them. The guesswork rules (generic values and JWTs)
skip lockfiles and lines over 1,000 characters; provider formats are checked
everywhere.

## What it scans

1. **Files**: tracked plus untracked files that are not gitignored (outside git,
   every file except `.git`, `.hg`, `.svn`, `node_modules`).
2. **Staged changes**, including ones you have since edited out of the file.
3. **History**: every commit on every ref, read in one `git log` stream,
   including lines added while resolving a merge.

The same key in the same file is reported once, with the oldest commit that
added it.

## Limits

A clean result means nothing matched, not that there is no secret.

- Unknown formats, keys split across lines or base64-wrapped, and keys in
  images, archives or other binary files are not found.
- Files over 10 MB are skipped and counted in the header.
- Symlinks inside the scanned folder are not followed. Submodules and nested repositories are counted;
  scan each one itself.
- A shallow clone has no older history; leakcheck says so.
- UTF-16 files are read in your working tree, not in staged changes or history,
  so the pre-commit hook does not see them.
- Keys are never checked against the provider (that would need the network).

## Privacy

No network calls, no telemetry. The only program it runs is your local `git`.
Keys are masked in every output, including when a key is part of a file name;
source lines are never echoed.

## Development

```sh
go vet ./...
go test ./...
```

Add a rule as one entry in
[`internal/patterns/patterns.go`](internal/patterns/patterns.go) with a positive
and a negative test; the tests fail without both. Build fake keys at run time so
the repository never contains one. `internal/scan/corpus_test.go` is the
labelled precision and recall corpus.

Releases: push a `v*` tag. A suffix such as `-beta.1` marks a pre-release.

## License

MIT, see [LICENSE](LICENSE).
