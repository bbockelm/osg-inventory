package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/mcp"
)

const mcpUsage = `Usage: osg-inventory mcp [--db <path>]

Serves an osg-inventory SQLite database, read-only, as an MCP server on stdio.
The database is --db, else $DB_PATH, else data/inventory.db.
`

// runMCP serves the database over stdio. stdout carries only JSON-RPC; logs go to stderr.
func runMCP(ctx context.Context, args []string, _, stderr io.Writer) error {
	fl := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	dbPath := fl.String("db", "", "inventory database")
	if err := fl.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprint(stderr, mcpUsage)
			return nil
		}
		_, _ = fmt.Fprintf(stderr, "%v\n%s", err, mcpUsage)
		return errBadArgs
	}
	if fl.NArg() > 0 {
		_, _ = fmt.Fprint(stderr, mcpUsage)
		return errBadArgs
	}
	file := *dbPath
	if file == "" {
		file = config.DBPath(os.Getenv)
	}
	log, err := newLogger(stderr, os.Getenv)
	if err != nil {
		return err
	}
	d, err := mcp.OpenInventoryDB(ctx, file)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	s := mcp.NewServer(func(context.Context) (*db.DB, error) { return d, nil }, mcp.Options{Version: version, Logger: log})
	err = s.Run(ctx, &sdk.StdioTransport{})
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) {
		return nil
	}
	return err
}
