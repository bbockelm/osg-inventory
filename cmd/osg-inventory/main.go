// Command osg-inventory is the inventory's single binary:
//
//	osg-inventory worker        sync the GitOps repo and scan endpoints (writes the database)
//	osg-inventory serve         web UI, JSON API, export and MCP over HTTP (reads the database)
//	osg-inventory mcp           MCP server on stdio over a database file
//	osg-inventory seed-config   print an inventory.yaml for a GitOps checkout
//	osg-inventory auth          manage the MCP authorization server's secrets
//	osg-inventory version       print the version and commit
//
// Configuration comes from the environment, as documented in the README.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

const usage = `Usage: osg-inventory <command> [arguments]

Commands:
  worker        sync the GitOps repo and scan endpoints (writes the database)
  serve         serve the web UI, JSON API, export and MCP over HTTP (reads the database)
  mcp           serve a database read-only as an MCP server on stdio
  seed-config   print an inventory.yaml for a GitOps checkout
                (osg-inventory seed-config <repo> [--repo-url URL], or for several
                repositories: osg-inventory seed-config --repo NAME=PATH[=URL] ...
                [--branch NAME=BRANCH ...] [--ssh-key-dir DIR])
  auth          rotate-secret: rotate the MCP authorization server's signing secret
  version       print the version and commit
`

// errUsage makes main print the usage and exit with status 2.
var errUsage = errors.New("usage")

// errBadArgs makes main exit with status 2 after the subcommand printed its own usage.
var errBadArgs = errors.New("bad arguments")

// command runs a subcommand with its arguments.
type command func(ctx context.Context, args []string, stdout, stderr io.Writer) error

var commands = map[string]command{
	"worker":      runWorker,
	"serve":       runServe,
	"mcp":         runMCP,
	"seed-config": runSeedConfig,
	"auth":        runAuth,
	"version":     runVersion,
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "--version" {
		args = []string{"version"}
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		_, _ = fmt.Fprint(stderr, usage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	cmd, ok := commands[args[0]]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "osg-inventory: unknown command %q\n%s", args[0], usage)
		return 2
	}
	if err := cmd(ctx, args[1:], stdout, stderr); err != nil {
		if errors.Is(err, errBadArgs) {
			return 2
		}
		if errors.Is(err, errUsage) {
			_, _ = fmt.Fprint(stderr, usage)
			return 2
		}
		_, _ = fmt.Fprintf(stderr, "osg-inventory %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

func runVersion(_ context.Context, args []string, stdout, _ io.Writer) error {
	if len(args) != 0 {
		return errUsage
	}
	_, err := fmt.Fprintf(stdout, "osg-inventory %s (commit %s)\n", version, commit)
	return err
}
