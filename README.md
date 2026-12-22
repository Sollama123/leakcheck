# leakcheck: find leaked API keys in your code, git history and GitHub repos

[![Release](https://img.shields.io/github/v/release/macforgehq/leakcheck?color=0969da)](https://github.com/macforgehq/leakcheck/releases/latest)
[![Go Reference](https://pkg.go.dev/badge/github.com/macforgehq/leakcheck.svg)](https://pkg.go.dev/github.com/macforgehq/leakcheck)
[![License: MIT](https://img.shields.io/github/license/macforgehq/leakcheck?color=24292f)](LICENSE)

leakcheck is a small, free secret scanner. It finds API keys, tokens, passwords
and private keys in your files, your staged changes, your whole git history and
the repositories you already have on GitHub, then tells you where to revoke each
one. One command, no account, no config.

```
$ leakcheck
leakcheck ~/code/shop
3 files · 2 commits · files + staged + git history

CRITICAL  Anthropic API key  sk-ant-a…BGAA
  src/chat.js:1  deleted, but still in history: 82363c1 2026-12-22
  revoke: https://console.anthropic.com/settings/keys

CRITICAL  OpenRouter API key  sk-or-v1…96fb
  src/config.py:3  also in history: 6a621de 2026-12-22
  revoke: https://openrouter.ai/settings/keys

2 keys in 2 files. If any of these was ever pushed or shared, treat it as leaked: revoke it, then rotate.
```

- **Finds what you deleted.** A key removed in a later commit is still in git history, and still leaked.
- **Checks GitHub too.** `leakcheck --github @me` scans all your repositories, private ones included (forks only by name).
- **Stops the next leak.** Use it as a [pre-commit hook](#pre-commit-hook) or a [GitHub Action](#github-action-secret-scanning-in-ci).
- **Made for AI coding agents.** An [MCP server and a skill](#for-ai-models-mcp-server-and-skill) let them check for keys, and only ever return masked ones.
- **Private.** Keys are masked in every output and nothing is uploaded. It works offline; only `--github` downloads.

## Quick start

Try it on the current folder without installing it (needs [Go](https://go.dev/dl/) 1.22 or newer):

```sh
go run github.com/macforgehq/leakcheck@latest
```

Install it:

```sh
go install github.com/macforgehq/leakcheck@latest   # lands in $(go env GOPATH)/bin
```

No Go? Download the macOS, Linux or Windows binary from the
[latest release](https://github.com/macforgehq/leakcheck/releases/latest) and
check it against `SHA256SUMS`. History and staged changes need Git 2.25 or newer;
a plain folder works without git.

## Scan the code you already have on GitHub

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

## A report you can read and share

`leakcheck --html -o report.html` writes one page with every key, where it is and
what to do next. It has no scripts, loads nothing from the network, follows your
light or dark setting and prints well.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/report-dark.png">
  <img src="docs/report-light.png" width="720" alt="leakcheck HTML report listing 4 leaked API keys, each with its masked value, file and line, and the page where it can be revoked">
</picture>

## Usage

```sh
leakcheck                   # everything in this folder
leakcheck ~/code/app        # another folder, or one file
leakcheck --staged          # only what you are about to commit
leakcheck --since origin/main   # only the commits you are about to push
leakcheck --github @me      # every repository you have on GitHub
leakcheck --no-history      # skip git history
git diff | leakcheck -      # text from another command
leakcheck --redact app.log  # print a file with its keys masked
leakcheck --install-hook    # check every commit
leakcheck --html -o report.html   # one page to read, print or keep
leakcheck --json            # for scripts
leakcheck --sarif -o leakcheck.sarif   # for GitHub code scanning
```

`leakcheck --help` lists every flag. Exit codes are stable: **0** clean, **1**
findings, **2** error. `--quiet` prints nothing but still writes the `-o` file.
Color is used only in a terminal; `--no-color` or `NO_COLOR=1` turns it off.

`--redact` masks only what leakcheck recognises: read the result before you share it.

## Already have findings? Start from a baseline

```sh
leakcheck --json -o .leakcheck-baseline.json    # record today's findings
leakcheck --baseline .leakcheck-baseline.json   # report only new ones
```

A baseline holds masked keys and fingerprints, not keys. A fingerprint is a
truncated hash, so someone could test guesses of a weak password against it:
revoke what you baseline, and think before committing the file to a public repo.

## False alarms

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
  - repo: https://github.com/macforgehq/leakcheck
    rev: v0.2.3
    hooks:
      - id: leakcheck
```

## For AI models: MCP server and skill

Coding agents are good at pasting keys into files. leakcheck gives them a way to
check first, and never shows them a full key.

In Claude Code, install the plugin. It contains the skill and the MCP server and
needs `leakcheck` on your `PATH`:

```
/plugin marketplace add macforgehq/leakcheck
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
- uses: macforgehq/leakcheck@v0.2.3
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

## Questions

### I pushed an API key to GitHub. What now?

Revoke it first, on the provider's page that leakcheck links to. Bots watch
public commits, so treat the key as used even if you deleted it seconds later.
Then create a new key, keep it in an environment variable or an ignored file, and
only then clean the history if you want to.

### I added the file to `.gitignore`. Am I safe?

Not if it was committed before. `.gitignore` only affects files git does not track
yet; the old version stays in history. Run `leakcheck` to see whether it is there.

### How is it different from Gitleaks or TruffleHog?

It is smaller and aims at people who want an answer, not a setup. Every finding
says where to revoke the key, one key is one result however often it appears, and
models can use it directly.

Pick another tool if you need more:

- [TruffleHog](https://github.com/trufflesecurity/trufflehog) knows many more formats, can check whether a key still works, and scans more than git.
- [Gitleaks](https://github.com/gitleaks/gitleaks) supports your own rules in a config file.
- [GitHub secret scanning](https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning) watches repositories on GitHub's side. Use it next to leakcheck, which also sees code you have not pushed.

## Contributing

A missed key format or a false alarm is the most useful thing to
[report](https://github.com/macforgehq/leakcheck/issues/new/choose). Never paste a
real key. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to add a rule.

## License

MIT, see [LICENSE](LICENSE).
