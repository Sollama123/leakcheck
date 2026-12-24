# Changelog

All notable changes to leakcheck are recorded here. The JSON report shape is
versioned by `schema_version` (currently `2`).

## [0.4.0] - 2026-12-24

### Added

- `leakcheck publish [folder]`: check whether a repository is ready to be made
  public. It reports leaked keys, personal author and committer emails in
  history, home-folder paths in files, files over 10 MB ever committed, tracked
  junk files, and missing README, LICENSE or `.gitignore`. Exit codes: 0 ready,
  1 needs attention, 2 error.

## [0.3.0] - 2026-12-24

### Added

- Styled terminal report: color-coded severity badges, one boxed card per
  secret, and clickable revoke links (OSC 8) in terminals that support them.
  Everything still prints the same facts as before; `--plain` is an alias for
  `--no-color`, and piped output stays plain.
- `leakcheck -i` / `--interactive`: a terminal browser for findings built on
  Bubble Tea. Arrow keys (or `k`/`j`) move between secrets, the source line is
  previewed with the key masked, Enter opens the revocation page in the default
  browser, `q` quits. Only http(s) links are opened.
- New dependencies: `charm.land/lipgloss/v2` and `charm.land/bubbletea/v2`.

### Changed

- Go 1.26 or newer is now required (the Charm v2 libraries need it).
- README: offline/zero-telemetry/zero-config differentiators up front, an
  Install section, a demo GIF placeholder, and the new flags documented.

## [0.2.4] - 2026-12-23

### Changed

- Repository and Go module moved to `github.com/macshed/leakcheck` after the
  organization was renamed from `macforgehq` to `macshed` (MacShed). Web links
  to the old name redirect; the `go install` path, pre-commit `repo:` and
  GitHub Action `uses:` reference use the new name.

## [0.2.3] - 2026-12-22

### Changed

- Repository moved to `github.com/macshed/leakcheck` (its own organization).
  Module path, install commands, Action and plugin links use it; the old
  `Sollama123/leakcheck` and `top-frame/leakcheck` locations redirect.

## [0.2.2] - 2026-12-22

### Changed

- The GitHub Action is called "leakcheck API key scanner", so that it can be
  listed on GitHub Marketplace. `uses: macshed/leakcheck@v0.2.2` is all you need.

### Fixed

- The 0.2.1 binaries said they were 0.2.0. A release now fails when its tag and
  the version in the code differ.
- The README examples for pre-commit and the GitHub Action use the current version.

## [0.2.1] - 2026-12-22

### Changed

- Repository moved to `github.com/macshed/leakcheck`. Module path, install commands
  and links now use it; the old `Sollama123/leakcheck` location redirects.

## [0.2.0] - 2026-12-22

First stable release of the 0.2 line. It also contains everything listed under
0.2.0-beta.1 below.

### Added

- `--github` scans code that is already on GitHub: `owner/repo`, a URL, an
  account, or `@me` for all your repositories. Each one is cloned into a private
  temporary folder, scanned with its history and deleted. Findings link to the
  line on GitHub, and a repository that could not be scanned is reported. This is
  the only option that uses the network. Models can use it through MCP too.
- `--mcp`: an MCP server on stdin and stdout, so AI models can scan a project or
  check text before writing it. Read-only, no port, keys always masked. It speaks
  the stateless 2026-07-28 protocol and the older handshake versions.
- A skill for AI models (`skills/leakcheck`) and a Claude Code plugin that
  installs the skill and the MCP server together.
- `leakcheck -` checks standard input: `git diff | leakcheck -`.
- `--redact` prints a file or standard input with its keys masked, for sharing a
  log or reading a `.env`.
- `--since REV` checks only the commits that REV does not have, for a push or a
  pull request.
- Rules for Cloudflare and Notion tokens.
- `--html` is back as a new report: totals first, links to each section, one
  card per key with every location, and the next steps. One file, no scripts,
  no requests, light and dark, readable on a phone and in print.
- `--no-color`.
- `.leakcheckignore` understands backslash escapes (`\#file`, `\!file`, `\*`).
- Passwords containing `:` are found in connection URLs.

### Changed

- The verdict is the 0.1.0 sentence again: "N keys in M files. If any of these
  was ever pushed or shared, treat it as leaked: revoke it, then rotate." and
  "0 keys in 0 files. Nothing to revoke." when clean. This also changes
  `summary.verdict` in JSON; `schema_version` stays 2.
- Git 2.25 is enough for history scans (was 2.31). CI runs the tests on it.
- `--install-hook` says what the hook does and how to undo it.
- `--patterns` prints the revoke link and advice on their own lines. Advice is
  shorter, so reports fit 80 columns.

### Fixed

- In a partial clone, git downloaded the missing history during a scan. leakcheck
  now blocks that and says what to do.
- `.leakcheckignore` patterns with non-ASCII characters never matched.
- An invalid character class in `.leakcheckignore` stopped every scan.
- Installing the hook from `go run` or a temporary build stored a path that was
  about to disappear.
- Reinstalling the hook did not make it executable again, so git skipped it.
- `files_scanned` counted ignored files in staged scans.
- A file over the size limit was counted again for every commit that changed it.
- A removed line over the size limit shifted later line numbers.

## [0.2.0-beta.1] - 2026-12-22

### Changed

- New report: one block per key with every location, sorted by severity, with
  the next steps at the end. Source lines are no longer echoed.
- Each key is counted once. Working tree, staged and history hits in the same
  file are one finding that names the oldest commit.
- JSON `schema_version` is 2: `context` and `history_truncated` are gone;
  `fingerprint`, `shallow_clone`, `baselined` and `skipped.submodules` are new.
- `--html` was removed. Use `--json` or the new `--sarif`.
- Masks show less of each secret.
- History has no commit or size cap any more, and the file size limit is 10 MB.
- The hook shows the findings itself and warns when the binary is missing.
  Run `leakcheck --install-hook` again to update an installed hook.

### Added

- Rules for GitLab, Google OAuth, Slack and Stripe webhooks, SendGrid,
  Telegram, PyPI, Hugging Face, Groq, Replicate, xAI, DigitalOcean, Shopify,
  Linear, AWS secret keys, Azure storage, JWTs, and random values assigned to
  secret-sounding names in any file (replaces the `.env`-only rule).
- `--sarif`, `--baseline`, `--version`, single-file scanning, flags after the path.
- GitHub Action, pre-commit hook definition, release workflow.

### Fixed

- Keys added while resolving a merge were missed.
- The default scan missed keys that were staged but removed from the file.
- A `-diff` or `binary` git attribute hid a file's history.
- Scanning a gitignored folder, or a repository git refused to read, reported clean.
- Symlinks were followed outside the project.
- Google keys ending in `-` and UTF-16 files were missed.
- Placeholders, sequential examples and PEM headers quoted in code were reported.
- Control characters in file names reached the terminal.
- Naming a symlinked folder or file reported it clean without reading it.
- Two different short secrets with the same mask were shown as one.
- Unreadable folders outside git are now counted as skipped.

### Faster

- Keyword prefilter and concurrent scanning. On a generated 2,000-commit,
  600-file repository a full scan went from 15.0 s to 1.5 s (Apple Silicon Mac).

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
