// Package topology keeps a copy of OSG Topology (the public opensciencegrid/topology
// repository: facilities, sites, resource groups, resources and their services, downtimes, VOs
// and projects) in the inventory database, ties inventory endpoints to the Topology resources
// registered for their hosts, and answers the queries the JSON API and the MCP tools make.
//
// Only what the repository publishes is stored; contacts keep their names and Topology IDs.
// Every query reads the database, never the upstream service.
package topology

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/gitsync"
)

// Defaults for the repository the worker follows.
const (
	DefaultRepoURL = "https://github.com/opensciencegrid/topology.git"
	DefaultBranch  = "master"
)

// Options say where the topology repository comes from.
type Options struct {
	RepoURL string
	Branch  string
	// Dir is the worker's checkout (a shallow clone, replaced when an update fails).
	Dir string
	// RepoPath, when set, is an existing checkout used as is: nothing is fetched.
	RepoPath string
	Now      func() time.Time
	Log      *slog.Logger
}

// Result is what one Sync did.
type Result struct {
	Commit string
	// Skipped is true when the stored commit was already the repository's.
	Skipped   bool
	Resources int
	Services  int
	Downtimes int
	Warnings  int
}

// Sync brings the checkout up to date and, when its commit differs from the stored one, parses
// it and replaces the stored Topology data. A failure leaves the stored data as it was.
func Sync(ctx context.Context, d *db.DB, o Options) (Result, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	dir, commit, err := checkout(ctx, o)
	if err != nil {
		return Result{}, err
	}
	r := Result{Commit: commit}
	stored, err := d.TopologyCommit(ctx)
	if err != nil {
		return r, err
	}
	if stored == commit {
		r.Skipped = true
		return r, d.RecordTopologyCheck(ctx, o.Now())
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return r, fmt.Errorf("open topology checkout: %w", err)
	}
	defer func() { _ = root.Close() }()
	snap, warnings, err := Load(root.FS())
	if err != nil {
		return r, fmt.Errorf("parse topology commit %s: %w", commit, err)
	}
	when, err := gitsync.CommitTime(dir, commit)
	if err != nil {
		return r, err
	}
	repoURL := o.RepoURL
	if o.RepoPath != "" {
		repoURL = o.RepoPath
	}
	err = d.ReplaceTopology(ctx, db.TopologyIngest{RepoURL: repoURL, Commit: commit, CommitTime: when, Snapshot: snap, Warnings: warnings}, o.Now())
	if err != nil {
		return r, err
	}
	r.Resources, r.Downtimes, r.Warnings = len(snap.Resources), len(snap.Downtimes), len(warnings)
	for i := range snap.Resources {
		r.Services += len(snap.Resources[i].Services)
	}
	return r, nil
}

// checkout returns the directory to read and its HEAD commit, fetching first unless RepoPath is
// set. A shallow checkout that cannot be updated is cloned again.
func checkout(ctx context.Context, o Options) (string, string, error) {
	if o.RepoPath != "" {
		c, err := gitsync.HeadCommit(o.RepoPath)
		if err != nil {
			return "", "", fmt.Errorf("topology checkout %s: %w", o.RepoPath, err)
		}
		return o.RepoPath, c, nil
	}
	g := gitsync.Options{URL: o.RepoURL, Branch: o.Branch, Dir: o.Dir, Depth: 1}
	c, err := gitsync.Sync(ctx, g)
	if err == nil {
		return o.Dir, c, nil
	}
	if ctx.Err() != nil {
		return "", "", err
	}
	if _, statErr := os.Stat(o.Dir); statErr != nil {
		return "", "", err // the clone itself failed: retrying now would fail the same way
	}
	o.Log.Warn("topology.reclone", "dir", o.Dir, "error", err.Error())
	if rmErr := os.RemoveAll(o.Dir); rmErr != nil {
		return "", "", errors.Join(err, rmErr)
	}
	c, err = gitsync.Sync(ctx, g)
	if err != nil {
		return "", "", err
	}
	return o.Dir, c, nil
}
