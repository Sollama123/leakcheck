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

const usageText = `leakcheck — find leaked API keys before you push

Usage:
  leakcheck [flags] [path]

Scans the working tree, staged changes and all of git history for known key
formats, then prints the masked key, where it is and the page to revoke it.
No network, no account, no telemetry.

Flags:
  --staged           scan only staged changes (needs git)
  --no-history       skip git history
  --json             print the report as JSON
  --html             print a self-contained HTML report (use -o to write a file)
  -o file            write --html or --json output to file
  --quiet            print nothing; exit code only
  --patterns         list patterns and revoke links
  --install-hook     install the pre-commit hook (blocks staged secrets)
  --uninstall-hook   remove the leakcheck pre-commit block
  -h, --help         show this help

Exit codes: 0 clean · 1 findings · 2 error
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
	htmlOut := fs.Bool("html", false, "")
	outPath := fs.String("o", "", "")
	quiet := fs.Bool("quiet", false, "")
	listPatterns := fs.Bool("patterns", false, "")
	installHook := fs.Bool("install-hook", false, "")
	uninstallHook := fs.Bool("uninstall-hook", false, "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usageText)
			return 0
		}
		fmt.Fprint(stderr, usageText)
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "leakcheck: too many arguments")
		fmt.Fprint(stderr, usageText)
		return 2
	}
	if *jsonOut && *htmlOut {
		fmt.Fprintln(stderr, "leakcheck: choose one of --json or --html, not both")
		return 2
	}
	if *outPath != "" && !*jsonOut && !*htmlOut {
		fmt.Fprintln(stderr, "leakcheck: -o needs --html or --json")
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
	if fs.NArg() == 1 {
		path = fs.Arg(0)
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

	report, err := scan.Run(scan.Options{Path: abs, Staged: *staged, NoHistory: *noHistory})
	if err != nil {
		fmt.Fprintf(stderr, "leakcheck: %v\n", err)
		return 2
	}

	if !*quiet {
		var buf bytes.Buffer
		switch {
		case *jsonOut:
			err = output.RenderJSON(&buf, report)
		case *htmlOut:
			err = output.RenderHTML(&buf, report)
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
