package db

import (
	"context"
	"sync"
)

// Reader hands out a shared read-only connection to a database file the worker may not have
// created yet. Until the file exists, Get returns an error matching ErrNoDatabase; after that it
// opens the file once and reuses it.
type Reader struct {
	path string
	mu   sync.Mutex
	db   *DB
}

// NewReader returns a Reader for the database at path.
func NewReader(path string) *Reader {
	return &Reader{path: path}
}

// Get returns the shared read-only DB, opening it on first use. Callers must not Close it.
func (r *Reader) Get(ctx context.Context) (*DB, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.db != nil {
		return r.db, nil
	}
	d, err := OpenReadOnly(ctx, r.path)
	if err != nil {
		return nil, err
	}
	r.db = d
	return d, nil
}

// Close closes the shared DB, if it was opened.
func (r *Reader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.db == nil {
		return nil
	}
	err := r.db.Close()
	r.db = nil
	return err
}
