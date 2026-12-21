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

	"github.com/Sollama123/leakcheck/internal/hook"
	"github.com/Sollama123/leakcheck/internal/output"
	"github.com/Sollama123/leakcheck/internal/scan"
)

const usageText = `leakcheck: find leaked API keys before you push. Offline; keys are always masked.

Usage:
  leakcheck [flags] [folder or file]

Just run "leakcheck" in your project. It checks your files (tracked and new, not
ignored ones), staged changes and all of git history.

Common:
  leakcheck                              check everything
  leakcheck --staged                     check only what you are about to commit
  leakcheck --install-hook               check every commit automatically
  leakcheck --json -o .leakcheck-baseline.json
  leakcheck --baseline .leakcheck-baseline.json
                                         accept today's findings, report new ones

Flags:
  --staged           only staged changes
  --no-history       skip git history (faster)
  --json             JSON report
  --sarif            SARIF 2.1.0 report (GitHub code scanning)
  -o file            write the --json or --sarif report to a file
  --baseline file    hide findings recorded in a saved --json report
  --quiet            print nothing; exit code only
  --patterns         list what is detected and where to revoke it
  --install-hook     add the git pre-commit hook (never overwrites yours)
  --uninstall-hook   remove it
  --version          print the version
  -h, --help         show this help

False alarms:
  put a  leakcheck:allow  comment on the line, or list paths in .leakcheckignore
  (gitignore syntax) at the folder you scan.

Exit codes: 0 clean, 1 findings, 2 error
`

// Run executes leakcheck with args (without the program name) and returns the
// process exit code: 0 clean, 1 findings, 2 error.
func Run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("leakcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {} // we print usage ourselves

	staged := fs.Bool("staged", false, "")
	noHistory := fs.Bool("no-history", false, "")
	jsonOut := fs.Bool("json", false, "")
	sarifOut := fs.Bool("sarif", false, "")
	baseline := fs.String("baseline", "", "")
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
	if *jsonOut && *sarifOut {
		fmt.Fprintln(stderr, "leakcheck: choose one of --json or --sarif, not both")
		return 2
	}
	if *outPath != "" && !*jsonOut && !*sarifOut {
		fmt.Fprintln(stderr, "leakcheck: -o needs --json or --sarif")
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

	path := "."
	if len(paths) == 1 {
		path = paths[0]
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

	report, err := scan.Run(scan.Options{Path: abs, Staged: *staged, NoHistory: *noHistory, Baseline: *baseline})
	if err != nil {
		fmt.Fprintf(stderr, "leakcheck: %v\n", err)
		return 2
	}

	if !*quiet || *outPath != "" {
		var buf bytes.Buffer
		switch {
		case *jsonOut:
			err = output.RenderJSON(&buf, report)
		case *sarifOut:
			err = output.RenderSARIF(&buf, report)
		default:
			err = output.RenderText(&buf, report, wantColor(stdout))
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
	return 0
}

// wantColor turns ANSI styling on only for an interactive terminal that has
// not opted out with NO_COLOR or a dumb TERM.
func wantColor(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
