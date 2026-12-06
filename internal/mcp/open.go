package mcp

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/djw8605/osg-inventory/internal/db"
)

// OpenInventoryDB opens an inventory database for reading only: a live worker database (WAL) or
// a snapshot copy. It fails when the file is missing or is not an inventory database.
func OpenInventoryDB(ctx context.Context, path string) (*db.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	d, err := db.OpenReadOnly(ctx, abs)
	if errors.Is(err, db.ErrNoDatabase) {
		return nil, fmt.Errorf("no inventory database at %s: %w", abs, db.ErrNoDatabase)
	}
	if err != nil {
		return nil, unreadable(abs, err)
	}
	var one int
	err = d.SQL().QueryRowContext(ctx, "SELECT 1 FROM sqlite_master WHERE type='table' AND name='endpoints'").Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_ = d.Close()
		return nil, fmt.Errorf("%s is not an inventory database (no endpoints table)", abs)
	case err != nil:
		_ = d.Close()
		return nil, unreadable(abs, err)
	}
	return d, nil
}

// unreadable explains a failure to read the database.
func unreadable(abs string, err error) error {
	// Reading a WAL database means creating its -wal and -shm files when they are not there yet.
	if isWAL(abs) {
		return fmt.Errorf("cannot read %s: it is in WAL mode and SQLite cannot create its -wal/-shm files beside it "+
			"(%w); make the directory writable or use a snapshot copy", abs, err)
	}
	return fmt.Errorf("read %s: %w", abs, err)
}

// isWAL reports whether the SQLite header's read and write format versions are 2, as they are
// for a database in WAL mode.
func isWAL(file string) bool {
	f, err := os.Open(file) //nolint:gosec // the operator names the database file
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	header := make([]byte, 20)
	if _, err := io.ReadFull(f, header); err != nil {
		return false
	}
	return header[18] == 2 && header[19] == 2
}
