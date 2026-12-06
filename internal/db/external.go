package db

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/djw8605/osg-inventory/internal/model"
)

// Keys of the worker_state table used by the reconcile of external endpoints.
const (
	// StateExternalInputs fingerprints what the last reconcile read (Topology commit, observe
	// polls), so an unchanged input is not reconciled again.
	StateExternalInputs = "external_inputs"
	// StateExternalLastRun is the JSON model.ExternalRun of the last reconcile.
	StateExternalLastRun = "external_last_run"
)

// ExternalInputsFingerprint identifies what a reconcile of external endpoints reads: the stored
// Topology commit and the latest poll of each observation source. extra is mixed in.
func (d *DB) ExternalInputsFingerprint(ctx context.Context, extra string) (string, error) {
	commit, err := d.TopologyCommit(ctx)
	if err != nil {
		return "", err
	}
	out := extra + " topology=" + commit
	err = scanAll(ctx, d.sql, "SELECT source, max(id) FROM observe_polls GROUP BY source ORDER BY source", nil, func(s scanner) error {
		var source string
		var id int64
		if err := s.Scan(&source, &id); err != nil {
			return err
		}
		out += fmt.Sprintf(" %s=%d", source, id)
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("external inputs: %w", err)
	}
	return out, nil
}

// ExternalLastRun returns the last reconcile of external endpoints, or nil before the first.
func (d *DB) ExternalLastRun(ctx context.Context) (*model.ExternalRun, error) {
	return externalLastRun(ctx, d.sql)
}

func externalLastRun(ctx context.Context, q querier) (*model.ExternalRun, error) {
	v, err := getState(ctx, q, StateExternalLastRun)
	if err != nil || v == nil {
		return nil, err
	}
	var run model.ExternalRun
	if err := json.Unmarshal([]byte(*v), &run); err != nil {
		return nil, fmt.Errorf("external last run: %w", err)
	}
	return &run, nil
}

// TopologySource returns the topology repository and the commit the stored copy is of; both are
// "" before the first ingest.
func (d *DB) TopologySource(ctx context.Context) (repoURL, commit string, err error) {
	for _, kv := range []struct {
		key string
		dst *string
	}{{StateTopologyRepoURL, &repoURL}, {StateTopologyCommit, &commit}} {
		v, err := d.GetState(ctx, kv.key)
		if err != nil {
			return "", "", err
		}
		if v != nil {
			*kv.dst = *v
		}
	}
	return repoURL, commit, nil
}
