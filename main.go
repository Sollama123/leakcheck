// Command leakcheck finds API keys left in a project's files, staged changes
// and git history, then tells you exactly where to revoke them. It never
// touches the network.
package main

import (
	"os"

	"github.com/Sollama123/leakcheck/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
