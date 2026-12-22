# leakcheck: find leaked API keys before you push

[![ci](https://github.com/Sollama123/leakcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/Sollama123/leakcheck/actions/workflows/ci.yml)
![Go 1.22+](https://img.shields.io/badge/go-1.22%2B-24292f)
![zero dependencies](https://img.shields.io/badge/dependencies-0-24292f)

A small secret scanner for your files, staged changes and whole git history, and
for the code you already have on GitHub. One command, no account, no config, no
dependencies. It works offline, except when you ask it to scan GitHub.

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

2 keys in 2 files. If any of these was ever pushed or shared, treat it as leaked: revoke it, then rotate.
  1. Revoke each key. Deleting the line does not undo a leak.
  2. Move the new key into an environment variable or an ignored file.
  3. Then clean git history (git filter-repo, or BFG) and force-push.
False alarm? Add leakcheck:allow on that line or list it in .leakcheckignore.
```

## Install

With Go 1.22 or newer:

```sh
go install github.com/Sollama123/leakcheck@latest   # lands in $(go env GOPATH)/bin
```

Or download a macOS, Linux or Windows binary (with `SHA256SUMS`) from the
[releases page](https://github.com/Sollama123/leakcheck/releases), or build a
clone with `go build`. Git 2.25 or newer is needed for history and staged
changes; a plain folder works without it.

## Use

```sh
leakcheck                   # everything in this folder
leakcheck ~/code/app        # another folder, or one file
leakcheck --staged          # only what you are about to commit
leakcheck --since origin/main   # only the commits you are about to push
leakcheck --github @me      # every repository you have on GitHub
leakcheck --no-history      # skip git history
git diff | leakcheck -      # text from another command
leakcheck --redact app.log  # print a file with its keys masked, safe to share
leakcheck --install-hook    # check every commit
leakcheck --html -o report.html   # one page to read, print or keep
leakcheck --json            # for scripts
leakcheck --sarif -o leakcheck.sarif   # for GitHub code scanning
```

`leakcheck --help` lists every flag. Exit codes are stable: **0** clean, **1**
findings, **2** error. `--quiet` prints nothing but still writes the `-o` file.
Color is used only in a terminal; `--no-color` or `NO_COLOR=1` turns it off.

The HTML report is a single file with no scripts and no outside requests. It
follows your light or dark setting and prints well.

### Scan the code you already have on GitHub

```sh
leakcheck --github owner/repo                   # or its URL
leakcheck --github @me --html -o report.html    # all of yours, private ones too
leakcheck --github some-account --no-history    # an account or organisation
```

Each repository is cloned with `git` into a private temporary folder, scanned with
its history on every branch, and deleted. Every finding links to its line on
GitHub. `@me`, accounts and private repositories use the
[GitHub CLI](https://cli.github.com): run `gh auth login` once. A public
repository needs only `git`.

Forks are left out of an account scan; name one to scan it. Issues, wikis, gists,
Actions logs and pull requests from forks are not scanned. If a repository cannot
be cloned, the report says so and the exit code is not 0.

`--redact` masks only what leakcheck recognises: read the result before you share it.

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
- Or list paths in `.leakcheckignore` in the folder you scan, one per line:

| Pattern | Matches |
|---------|---------|
| `name`, `name/` | that file or folder at any depth, and everything in it |
| `/name`, `a/b` | only from the scanned folder |
| `*` `?` `[a-z]` `[!a-z]` | within one path segment |
| `**` | across folders |
| `!pattern` | scan it after all; the last matching line wins |
| `\` | makes the next character literal, as in `\#file` |

It is close to gitignore, with two differences: `!` can bring back a file inside
an ignored folder, and spaces around a line are always dropped.

## Pre-commit hook

`leakcheck --install-hook` adds a clearly marked block to `pre-commit`. It works
with worktrees and `core.hooksPath` (and tells you when that folder is shared),
never overwrites a hook it did not write, and `leakcheck --uninstall-hook`
removes only its own block. `git commit --no-verify` skips it. If leakcheck is
missing when the hook runs, the hook says so and lets the commit through. On
Windows the hook runs in the shell that comes with Git for Windows.

With the [pre-commit](https://pre-commit.com) framework instead:

```yaml
repos:
  - repo: https://github.com/Sollama123/leakcheck
    rev: v0.2.0
    hooks:
      - id: leakcheck
```

## For AI models: MCP server and skill

Coding agents are good at pasting keys into files. leakcheck gives them a way to
check first, and never shows them a full key.

In Claude Code, install the plugin. It contains the skill and the MCP server and
needs `leakcheck` on your `PATH`:

```
/plugin marketplace add Sollama123/leakcheck
/plugin install leakcheck@leakcheck
```

For any other MCP client, add a stdio server:

```json
{
  "mcpServers": {
    "leakcheck": { "command": "leakcheck", "args": ["--mcp"] }
  }
}
```

Desktop apps often do not see your shell's `PATH`; use the full path of the
binary there.

| Tool | What it does |
|------|--------------|
| `scan` | scan a folder, a file or a GitHub repository: everything, files only, staged changes, or the commits since a revision |
| `check_text` | check text before it is written, committed or sent |

Both are read-only and return masked keys with revoke links. Only a GitHub scan
uses the network. The server runs as a child process of the client and opens no port. An answer lists
at most 50 locations and says when there are more.

For agents without MCP, copy [`skills/leakcheck`](skills/leakcheck/SKILL.md) into
the agent's skills folder. It uses the command line.

## GitHub Action: secret scanning in CI

```yaml
- uses: actions/checkout@v5
  with:
    fetch-depth: 0          # without this there is no history to scan
- uses: Sollama123/leakcheck@v0.2.0
  with:
    args: ""                # e.g. --baseline .leakcheck-baseline.json
```

To check only what a pull request adds, use `args: --since origin/${{ github.base_ref }}`.

## What it detects

`leakcheck --patterns` prints the full list with revoke links.

| Kind | Examples |
|------|----------|
| AI providers | OpenAI, Anthropic, OpenRouter, Groq, xAI, Hugging Face, Replicate |
| Cloud | AWS access key ID and secret, Google API key and OAuth secret, Azure storage, Cloudflare, DigitalOcean, Supabase |
| Code and packages | GitHub, GitLab, npm, PyPI, Linear, Notion |
| Payments and messaging | Stripe (keys and webhook secrets), Shopify, Slack, Discord, Telegram, Twilio, SendGrid |
| Generic | private keys, passwords in connection URLs, JWTs, and random-looking values assigned to names like `api_key`, `client_secret` or `password` |

To keep noise down it ignores placeholders and documented example keys, UUIDs,
bare hashes, `process.env` style references, public and anon keys, and PEM
headers with no key under them. The guesswork rules (generic values and JWTs)
skip lockfiles and lines over 1,000 characters; provider formats are checked
everywhere. A Twilio SID is half a credential: it is reported because its secret
is often close by.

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
- Passwords in URLs are found as `scheme://user:password@host` for web, FTP, mail,
  database and queue schemes. A lone token (`https://token@host`) is reported only
  if a provider format matches, because Sentry puts public keys there. `ssh://`
  URLs and `sqlcmd` arguments are not checked.
- Files over 10 MB are skipped and counted in the header.
- Symlinks inside the scanned folder are not followed. Submodules and nested repositories are counted;
  scan each one itself.
- A partial clone (`--filter`) is an error, because reading its history would
  download it. leakcheck says how to complete it.
- A shallow clone has no older history; leakcheck says so.
- UTF-16 files are read in your working tree, not in staged changes or history,
  so the pre-commit hook does not see them.
- Keys are never checked against the provider (that would need the network).

## Privacy

No telemetry, and nothing is uploaded. leakcheck contains no network code: it runs
your local `git`, and only `--github` lets `git` and `gh` download from GitHub.
Keys are masked in every output, including when a key is part of a file name;
source lines are never echoed.

## Development

```sh
gofmt -l .
go vet ./...
go test ./...
go test -fuzz=FuzzPatchHandler -fuzztime=30s ./internal/scan   # also FuzzCompileGlob
go test -fuzz=FuzzScanLine -fuzztime=30s ./internal/patterns
go run . .                                                     # must be clean
```

CI runs the tests on Linux, macOS and Windows, with Go 1.22 and with Git 2.25.

Add a rule as one entry in
[`internal/patterns/patterns.go`](internal/patterns/patterns.go) with a positive
and a negative test; the tests fail without both. Build fake keys at run time so
the repository never contains one. `internal/scan/corpus_test.go` is the
labelled precision and recall corpus.

Releases: set `scan.Version`, add the matching `CHANGELOG.md` section (it becomes
the release notes) and push a `v*` tag. A suffix such as `-beta.1` marks a pre-release.

## License

MIT, see [LICENSE](LICENSE).
