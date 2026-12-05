package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/djw8605/osg-inventory/internal/auth"
	"github.com/djw8605/osg-inventory/internal/server"
)

const authUsage = `Usage: osg-inventory auth rotate-secret

rotate-secret  add a new token-signing secret to AUTH_DB_PATH. Restart serve
               afterwards; tokens signed with the previous secret stay valid
               until they expire.

Reads the same environment as serve (PUBLIC_URL, AUTH_KEK_FILE, ...).
`

// authEnabled reports whether serve should run the MCP authorization server: it is on when
// PUBLIC_URL is set, and then every other auth setting must be valid.
func authEnabled(getenv func(string) string) bool {
	return strings.TrimSpace(getenv("PUBLIC_URL")) != ""
}

// authenticatorFromEnv builds the MCP authorization server from the environment, or returns
// nil (leaving /mcp off) when PUBLIC_URL is unset.
func authenticatorFromEnv(ctx context.Context, log *slog.Logger) (server.Authenticator, func() error, error) {
	if !authEnabled(os.Getenv) {
		log.Info("MCP over HTTP is off: PUBLIC_URL is not set")
		return nil, nil, nil
	}
	cfg, err := auth.LoadConfig(os.Getenv)
	if err != nil {
		return nil, nil, fmt.Errorf("auth config: %w", err)
	}
	p, err := auth.New(ctx, cfg, log)
	if err != nil {
		return nil, nil, fmt.Errorf("auth: %w", err)
	}
	return p, p.Close, nil
}

func runAuth(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) != 1 || args[0] != "rotate-secret" {
		_, _ = fmt.Fprint(stderr, authUsage)
		return errBadArgs
	}
	cfg, err := auth.LoadConfig(os.Getenv)
	if err != nil {
		return fmt.Errorf("auth config: %w", err)
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	v, err := auth.RotateSecret(ctx, cfg, log)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "token-signing secret version %d is now current; restart serve to use it\n", v)
	return nil
}
