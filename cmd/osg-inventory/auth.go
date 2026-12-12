package main

import (
	"context"
	"errors"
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

// serveAuth is what serve runs for authentication: the MCP authorization server, the web login
// (nil when the UI and API are left open), and the function that closes them.
type serveAuth struct {
	auth  server.Authenticator
	login server.Login
	close func() error
}

// authenticatorFromEnv builds the authorization server and web login from the environment. With
// PUBLIC_URL unset both are off, and WEB_LOGIN=true is an error.
func authenticatorFromEnv(ctx context.Context, getenv func(string) string, log *slog.Logger) (serveAuth, error) {
	if !authEnabled(getenv) {
		requested, err := auth.WebLoginRequested(getenv)
		if err != nil {
			return serveAuth{}, fmt.Errorf("auth config: %w", err)
		}
		if requested {
			return serveAuth{}, errors.New("auth config: WEB_LOGIN=true needs PUBLIC_URL and the OIDC_* and AUTH_* settings")
		}
		log.Info("MCP over HTTP is off: PUBLIC_URL is not set")
		return serveAuth{}, nil
	}
	cfg, err := auth.LoadConfig(getenv)
	if err != nil {
		return serveAuth{}, fmt.Errorf("auth config: %w", err)
	}
	p, err := auth.New(ctx, cfg, log)
	if err != nil {
		return serveAuth{}, fmt.Errorf("auth: %w", err)
	}
	sa := serveAuth{auth: p, close: p.Close}
	if cfg.WebLogin {
		sa.login = p
	}
	return sa, nil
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
