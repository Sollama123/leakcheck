// Package cli parses flags, runs leakcheck and maps the result to an exit code.
package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/macshed/leakcheck/internal/hook"
	"github.com/macshed/leakcheck/internal/mcp"
	"github.com/macshed/leakcheck/internal/output"
	"github.com/macshed/leakcheck/internal/publish"
	"github.com/macshed/leakcheck/internal/scan"
	"github.com/macshed/leakcheck/internal/tui"
)

const usageText = `leakcheck: find leaked API keys before you push. Keys stay masked.

Usage:
  leakcheck [flags] [folder or file]
  leakcheck publish [folder]

Just run "leakcheck" in your project. It checks your files (tracked and new, not
ignored ones), staged changes and all of git history.

Common:
  leakcheck                              check everything
  leakcheck --staged                     check only what you are about to commit
  leakcheck --since origin/main          check only the commits you will push
  git diff | leakcheck -                 check text from another command
  leakcheck --github owner/repo          check a repository that is on GitHub
  leakcheck --github @me                 check all of yours (needs GitHub CLI)
  leakcheck --redact app.log             print a file with its keys masked
  leakcheck --install-hook               check every commit automatically
  leakcheck --json -o .leakcheck-baseline.json
  leakcheck --baseline .leakcheck-baseline.json
                                         accept today's findings, show new ones
  leakcheck publish [folder]             check a repo before making it public

Flags:
  --staged           only staged changes
  --since rev        only commits on HEAD that rev does not have
  --no-history       skip git history (faster)
  --github target    owner/repo, a URL, an account or @me: clone with git into a
                     temporary folder, scan, delete. The only use of the network
  --redact           print the file (or - for stdin) with known keys masked
  --json             JSON report
  --html             HTML report: one file, no scripts, opens offline
  --sarif            SARIF 2.1.0 report (GitHub code scanning)
  -o file            write the --json, --html or --sarif report to a file
  --baseline file    hide findings recorded in a saved --json report
  --quiet            print nothing; exit code only (-o still writes its file)
  --no-color         plain text, no color or links (NO_COLOR=1 works too)
  --plain            same as --no-color
  -i, --interactive  browse the findings: arrows move, Enter opens the revoke link
  --patterns         list what is detected and where to revoke it
  --install-hook     add the git pre-commit hook (never overwrites yours)
  --uninstall-hook   remove it
  --mcp              run as an MCP server on stdin/stdout, for AI models
  --version          print the version
  -h, --help         show this help

False alarms:
  put a  leakcheck:allow  comment on the line, or list paths in .leakcheckignore
  (gitignore-style) at the folder you scan.

Exit codes: 0 clean, 1 findings, 2 error
`

// Run executes leakcheck with args (without the program name) and returns the
// process exit code: 0 clean, 1 findings, 2 error.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "publish" {
		return runPublish(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("leakcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {} // we print usage ourselves

	staged := fs.Bool("staged", false, "")
	noHistory := fs.Bool("no-history", false, "")
	jsonOut := fs.Bool("json", false, "")
	htmlOut := fs.Bool("html", false, "")
	noColor := fs.Bool("no-color", false, "")
	plain := fs.Bool("plain", false, "")
	interactive := fs.Bool("interactive", false, "")
	fs.BoolVar(interactive, "i", false, "")
	sarifOut := fs.Bool("sarif", false, "")
	baseline := fs.String("baseline", "", "")
	since := fs.String("since", "", "")
	github := fs.String("github", "", "")
	redact := fs.Bool("redact", false, "")
	mcpServer := fs.Bool("mcp", false, "")
	version := fs.Bool("version", false, "")
	outPath := fs.String("o", "", "")
	quiet := fs.Bool("quiet", false, "")
	listPatterns := fs.Bool("patterns", false, "")
	installHook := fs.Bool("install-hook", false, "")
	uninstallHook := fs.Bool("uninstall-hook", false, "")

	// Accept flags after the path too: "leakcheck . --json".
	var paths []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fmt.Fprint(stdout, usageText)
				return 0
			}
			fmt.Fprintln(stderr, "leakcheck: see leakcheck --help")
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		paths = append(paths, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if *version {
		fmt.Fprintln(stdout, "leakcheck "+scan.Version)
		return 0
	}
	if len(paths) > 1 {
		fmt.Fprintln(stderr, "leakcheck: give one folder or file, not several")
		return 2
	}
	if *jsonOut && *sarifOut || *htmlOut && (*jsonOut || *sarifOut) {
		fmt.Fprintln(stderr, "leakcheck: choose one of --json, --html or --sarif")
		return 2
	}
	if *outPath != "" && !*jsonOut && !*htmlOut && !*sarifOut && !*redact {
		fmt.Fprintln(stderr, "leakcheck: -o needs --json, --html, --sarif or --redact")
		return 2
	}
	if *interactive && (*jsonOut || *htmlOut || *sarifOut || *outPath != "" || *quiet || *mcpServer || *listPatterns || *installHook || *uninstallHook || *redact) {
		fmt.Fprintln(stderr, "leakcheck: --interactive only combines with scan flags")
		return 2
	}
	if *installHook && *uninstallHook {
		fmt.Fprintln(stderr, "leakcheck: choose one of --install-hook or --uninstall-hook")
		return 2
	}
	if *listPatterns {
		if err := output.RenderPatterns(stdout); err != nil {
			fmt.Fprintf(stderr, "leakcheck: %v\n", err)
			return 2
		}
		return 0
	}

	if *mcpServer {
		if isTerminal(stdin) {
			fmt.Fprintln(stderr, "leakcheck: this is an MCP server for AI models; add \"leakcheck --mcp\" to your MCP client. Ctrl-C stops it.")
		}
		if err := mcp.Serve(stdin, stdout); err != nil {
			fmt.Fprintf(stderr, "leakcheck: %v\n", err)
			return 2
		}
		return 0
	}

	path := "."
	if len(paths) == 1 {
		path = paths[0]
	}
	if *redact {
		if *jsonOut || *htmlOut || *sarifOut || *staged || *noHistory || *since != "" || *github != "" || *baseline != "" || *quiet {
			fmt.Fprintln(stderr, "leakcheck: --redact only combines with a file and -o")
			return 2
		}
		if err := redactFile(path, *outPath, stdin, stdout); err != nil {
			fmt.Fprintf(stderr, "leakcheck: %v\n", err)
			return 2
		}
		return 0
	}
	if *github != "" && (len(paths) > 0 || *staged || *since != "" || *installHook || *uninstallHook) {
		fmt.Fprintln(stderr, "leakcheck: --github only combines with --no-history, --baseline and output flags")
		return 2
	}
	if path == "-" && (*staged || *noHistory || *since != "" || *baseline != "" || *installHook || *uninstallHook) {
		fmt.Fprintln(stderr, "leakcheck: - (standard input) only combines with output flags")
		return 2
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		fmt.Fprintf(stderr, "leakcheck: %v\n", err)
		return 2
	}

	if *installHook {
		msg, err := hook.Install(abs)
		if err != nil {
			fmt.Fprintf(stderr, "leakcheck: %v\n", err)
			return 2
		}
		fmt.Fprintln(stdout, msg)
		return 0
	}
	if *uninstallHook {
		msg, err := hook.Uninstall(abs)
		if err != nil {
			fmt.Fprintf(stderr, "leakcheck: %v\n", err)
			return 2
		}
		fmt.Fprintln(stdout, msg)
		return 0
	}

	var report *scan.Report
	if *github != "" {
		report, err = scan.GitHub(*github, scan.Options{NoHistory: *noHistory, Baseline: *baseline}, func(repo string) {
			if !*quiet {
				fmt.Fprintln(stderr, "leakcheck: "+repo)
			}
		})
	} else if path == "-" {
		var data []byte
		if data, err = io.ReadAll(stdin); err == nil {
			report = scan.Text(data, "stdin")
		}
	} else {
		report, err = scan.Run(scan.Options{Path: abs, Staged: *staged, NoHistory: *noHistory, Since: *since, Baseline: *baseline})
	}
	if err != nil {
		fmt.Fprintf(stderr, "leakcheck: %v\n", err)
		return 2
	}

	if *interactive && len(report.Findings) > 0 {
		if !isTerminal(stdin) || !isTerminal(stdout) {
			fmt.Fprintln(stderr, "leakcheck: --interactive needs a terminal to show the findings")
			return 2
		}
		root := ""
		if *github == "" && path != "-" {
			if fi, statErr := os.Stat(abs); statErr == nil {
				root = abs
				if !fi.IsDir() {
					root = filepath.Dir(abs)
				}
			}
		}
		if err := tui.Run(report, root); err != nil {
			fmt.Fprintf(stderr, "leakcheck: %v\n", err)
			return 2
		}
		return 1
	}

	if !*quiet || *outPath != "" {
		var buf bytes.Buffer
		switch {
		case *jsonOut:
			err = output.RenderJSON(&buf, report)
		case *htmlOut:
			err = output.RenderHTML(&buf, report)
		case *sarifOut:
			err = output.RenderSARIF(&buf, report)
		default:
			err = output.RenderText(&buf, report, !*noColor && !*plain && wantColor(stdout))
		}
		if err != nil {
			fmt.Fprintf(stderr, "leakcheck: render report: %v\n", err)
			return 2
		}
		if *outPath != "" {
			if err := os.WriteFile(*outPath, buf.Bytes(), 0o644); err != nil {
				fmt.Fprintf(stderr, "leakcheck: write %s: %v\n", *outPath, err)
				return 2
			}
		} else if _, err := stdout.Write(buf.Bytes()); err != nil {
			return 2
		}
	}

	if len(report.Findings) > 0 {
		return 1
	}
	if n := len(report.RepoErrors); n > 0 { // not clean: part of it was never read
		fmt.Fprintf(stderr, "leakcheck: %d of the repositories could not be scanned\n", n)
		return 2
	}
	return 0
}

const publishUsageText = `leakcheck publish: check whether a repository is ready to be made public.

Usage:
  leakcheck publish [folder]

Checks the whole repository: leaked API keys in files, staged changes and
history; personal author and committer emails in history; home-folder paths in
files that would be published; files over 10 MB ever committed; tracked junk
files; and README, LICENSE and .gitignore.

Nothing is uploaded and no network is used.

Exit codes: 0 ready, 1 needs attention, 2 error
`

func runPublish(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		fmt.Fprint(stdout, publishUsageText)
		return 0
	}
	if len(args) > 1 || (len(args) == 1 && strings.HasPrefix(args[0], "-")) {
		fmt.Fprintln(stderr, "leakcheck publish: give one folder; see leakcheck publish --help")
		return 2
	}
	dir := "."
	if len(args) == 1 {
		dir = args[0]
	}
	res, err := publish.Run(dir)
	if err != nil {
		fmt.Fprintf(stderr, "leakcheck publish: %v\n", err)
		return 2
	}
	var buf bytes.Buffer
	if err := output.RenderPublish(&buf, res, wantColor(stdout)); err != nil {
		fmt.Fprintf(stderr, "leakcheck publish: render: %v\n", err)
		return 2
	}
	if _, err := stdout.Write(buf.Bytes()); err != nil {
		return 2
	}
	if res.Failed() > 0 {
		return 1
	}
	return 0
}

// redactFile writes a masked copy of path ("-" for stdin) to outPath or stdout.
func redactFile(path, outPath string, stdin io.Reader, stdout io.Writer) error {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(stdin)
	} else if fi, statErr := os.Stat(path); statErr != nil {
		return statErr
	} else if fi.IsDir() {
		return errors.New("--redact needs a file, or - for standard input")
	} else {
		// Writing over the input would destroy the only copy of the keys.
		if out, err := os.Stat(outPath); outPath != "" && err == nil && os.SameFile(fi, out) {
			return errors.New("-o must not be the file being redacted")
		}
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return err
	}
	masked := []byte(scan.Redact(data))
	if outPath != "" {
		return os.WriteFile(outPath, masked, 0o644)
	}
	_, err = stdout.Write(masked)
	return err
}

func isTerminal(stream any) bool {
	f, ok := stream.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// wantColor turns ANSI styling on only for an interactive terminal that has
// not opted out with NO_COLOR or a dumb TERM.
func wantColor(w io.Writer) bool {
	return isTerminal(w) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
}
