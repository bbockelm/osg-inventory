package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"strings"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/mcp"
	"github.com/djw8605/osg-inventory/internal/server"
	"github.com/djw8605/osg-inventory/internal/server/webui"
)

// version is reported by the MCP server; release builds set it with -ldflags "-X main.version=...".
var version = "0.2.0"

// commit is the source revision, logged at startup; builds set it with -ldflags "-X main.commit=...".
var commit = "unknown"

// newLogger logs JSON lines to w at LOG_LEVEL (debug, info, warn or error; default info).
func newLogger(w io.Writer, getenv config.Getenv) (*slog.Logger, error) {
	var level slog.Level
	if v := strings.TrimSpace(getenv("LOG_LEVEL")); v != "" {
		if err := level.UnmarshalText([]byte(v)); err != nil {
			return nil, fmt.Errorf("LOG_LEVEL: %w", err)
		}
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})), nil
}

// webFS is the UI to serve: the embedded export, else WEB_DIR, else none.
func webFS(dir string, log *slog.Logger) (fs.FS, error) {
	if webui.Embedded() {
		if dir != "" {
			log.Info("WEB_DIR ignored: this binary embeds the web UI", "web_dir", dir)
		}
		return webui.FS(), nil
	}
	if dir == "" {
		log.Warn("no web UI: this binary does not embed one and WEB_DIR is unset")
		return nil, nil
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("WEB_DIR: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("WEB_DIR %s is not a directory", dir)
	}
	return os.DirFS(dir), nil
}

// serveAuthenticator guards /mcp and the web UI; when it returns no Authenticator, /mcp stays
// off, and with no Login the UI and API are open. Tests replace it.
var serveAuthenticator = authenticatorFromEnv

func runServe(ctx context.Context, args []string, stdout, _ io.Writer) error {
	fl := flag.NewFlagSet("serve", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	if err := fl.Parse(args); err != nil || fl.NArg() > 0 {
		return errUsage
	}
	env := config.LoadServeEnv(os.Getenv)
	log, err := newLogger(stdout, os.Getenv)
	if err != nil {
		return err
	}
	web, err := webFS(env.WebDir, log)
	if err != nil {
		return err
	}
	reader := db.NewReader(env.DBPath)
	defer func() { _ = reader.Close() }()

	opts := server.Options{DB: reader, Web: web, Logger: log}
	if serveAuthenticator != nil {
		sa, err := serveAuthenticator(ctx, os.Getenv, log)
		if err != nil {
			return err
		}
		if sa.close != nil {
			defer func() { _ = sa.close() }()
		}
		if sa.auth != nil {
			opts.Auth = sa.auth
			opts.MCP = mcp.NewHTTPHandler(reader.Get, mcp.Options{Version: version, Logger: log})
		}
		opts.Login = sa.login
	}
	if opts.Login == nil {
		log.Warn("web login is off (PUBLIC_URL unset or WEB_LOGIN=false): the web UI and API are not authenticated, " +
			"and anyone who can reach the server can read the inventory unless a proxy in front of it signs users in")
	}
	log.Info("serve starting", "version", version, "commit", commit, "db", env.DBPath, "listen", env.ListenAddr, "web_embedded", webui.Embedded(), "web_dir", env.WebDir)
	err = server.New(opts).ListenAndServe(ctx, env.ListenAddr)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
