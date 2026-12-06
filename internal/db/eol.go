package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// schemaEOL holds the end-of-life evaluation's data: the operating system facts of each image
// (sbom_os, written by scans next to sboms), the endoflife.date catalogue cache (eol_products,
// eol_releases) and the evaluations computed from both (eol_evaluations).
const schemaEOL = `
CREATE TABLE sbom_os (
  digest TEXT PRIMARY KEY,
  recorded_at TEXT NOT NULL,
  distro_json TEXT,
  packages_json TEXT NOT NULL
);

CREATE TABLE eol_products (
  name TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  category TEXT NOT NULL,
  aliases_json TEXT NOT NULL,
  identifiers_json TEXT NOT NULL,
  link TEXT
);

CREATE TABLE eol_releases (
  product TEXT NOT NULL REFERENCES eol_products(name) ON DELETE CASCADE,
  name TEXT NOT NULL,
  ord INTEGER NOT NULL,
  label TEXT,
  codename TEXT,
  release_date TEXT,
  is_lts INTEGER NOT NULL DEFAULT 0,
  eoas_from TEXT,
  eol_from TEXT,
  eoes_from TEXT,
  is_eol INTEGER NOT NULL DEFAULT 0,
  is_maintained INTEGER NOT NULL DEFAULT 0,
  latest TEXT,
  latest_date TEXT,
  PRIMARY KEY (product, name)
);

CREATE TABLE eol_evaluations (
  id INTEGER PRIMARY KEY,
  endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  scan_id INTEGER NOT NULL,
  container TEXT NOT NULL,
  digest TEXT,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  version TEXT,
  product TEXT,
  cycle TEXT,
  eol_date TEXT,
  status TEXT NOT NULL,
  basis TEXT NOT NULL,
  reason TEXT NOT NULL,
  distro TEXT,
  package_json TEXT,
  computed_at TEXT NOT NULL
);
CREATE INDEX eol_evaluations_endpoint ON eol_evaluations(endpoint_id);
`

// worker_state keys of the end-of-life evaluation.
const (
	// StateEOLFetchedAt is when the endoflife.date catalogue was last stored.
	StateEOLFetchedAt = "eol_fetched_at"
	// StateEOLGeneratedAt is the catalogue's own generation time, as endoflife.date gives it.
	StateEOLGeneratedAt = "eol_generated_at"
	// StateEOLSource is the API base URL the catalogue came from.
	StateEOLSource = "eol_source"
	// StateEOLLastError is the last failed catalogue refresh ("<time> <message>"), until one
	// succeeds.
	StateEOLLastError = "eol_last_error"
	// StateEOLNextFetch is the earliest time the worker refreshes the catalogue again.
	StateEOLNextFetch = "eol_next_fetch"
	// StateEOLComputedAt is when the evaluations were last computed.
	StateEOLComputedAt = "eol_computed_at"
	// StateEOLInputs fingerprints what the last evaluation was computed from.
	StateEOLInputs = "eol_inputs"
)

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// PutOSFacts records the operating system facts of an image digest, replacing earlier ones.
func (d *DB) PutOSFacts(ctx context.Context, digest string, f model.OSFacts, now time.Time) error {
	var distro any
	if f.Distro != nil {
		b, err := json.Marshal(f.Distro)
		if err != nil {
			return fmt.Errorf("put os facts %s: %w", digest, err)
		}
		distro = string(b)
	}
	pkgs := f.Packages
	if pkgs == nil {
		pkgs = []model.OSPackage{}
	}
	b, err := json.Marshal(pkgs)
	if err != nil {
		return fmt.Errorf("put os facts %s: %w", digest, err)
	}
	_, err = d.sql.ExecContext(ctx,
		`INSERT INTO sbom_os (digest, recorded_at, distro_json, packages_json) VALUES (?, ?, ?, ?)
     ON CONFLICT(digest) DO UPDATE SET recorded_at=excluded.recorded_at, distro_json=excluded.distro_json,
       packages_json=excluded.packages_json`,
		digest, model.FormatTime(now), distro, string(b))
	if err != nil {
		return fmt.Errorf("put os facts %s: %w", digest, err)
	}
	return nil
}

// GetOSFacts returns the operating system facts of an image digest, or nil when no scan has
// recorded them.
func (d *DB) GetOSFacts(ctx context.Context, digest string) (*model.OSFacts, error) {
	var distro sql.NullString
	var pkgs string
	err := d.sql.QueryRowContext(ctx, "SELECT distro_json, packages_json FROM sbom_os WHERE digest=?", digest).Scan(&distro, &pkgs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get os facts %s: %w", digest, err)
	}
	f := &model.OSFacts{Packages: []model.OSPackage{}}
	if distro.Valid {
		f.Distro = &model.OSRelease{}
		if err := json.Unmarshal([]byte(distro.String), f.Distro); err != nil {
			return nil, fmt.Errorf("os facts %s: distro: %w", digest, err)
		}
	}
	if err := json.Unmarshal([]byte(pkgs), &f.Packages); err != nil {
		return nil, fmt.Errorf("os facts %s: packages: %w", digest, err)
	}
	return f, nil
}

// EOLCatalogMeta describes a stored catalogue.
type EOLCatalogMeta struct {
	// Source is the API base URL.
	Source string
	// GeneratedAt is the catalogue's generation time as the API reports it.
	GeneratedAt string
	FetchedAt   time.Time
}

// ReplaceEOLCatalog replaces the cached endoflife.date catalogue with products, in one
// transaction, and records meta.
func (d *DB) ReplaceEOLCatalog(ctx context.Context, products []model.EOLProduct, meta EOLCatalogMeta) error {
	err := d.tx(ctx, func(q querier) error {
		if _, err := q.ExecContext(ctx, "DELETE FROM eol_releases"); err != nil {
			return err
		}
		if _, err := q.ExecContext(ctx, "DELETE FROM eol_products"); err != nil {
			return err
		}
		for _, p := range products {
			aliases, err := marshalString(nonNil(p.Aliases))
			if err != nil {
				return err
			}
			ids, err := marshalString(nonNil(p.Identifiers))
			if err != nil {
				return err
			}
			if _, err := q.ExecContext(ctx,
				`INSERT INTO eol_products (name, label, category, aliases_json, identifiers_json, link) VALUES (?, ?, ?, ?, ?, ?)`,
				p.Name, p.Label, p.Category, aliases, ids, nullStr(p.Link)); err != nil {
				return fmt.Errorf("product %s: %w", p.Name, err)
			}
			for i, r := range p.Releases {
				if _, err := q.ExecContext(ctx,
					`INSERT INTO eol_releases (product, name, ord, label, codename, release_date, is_lts, eoas_from, eol_from,
             eoes_from, is_eol, is_maintained, latest, latest_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
					p.Name, r.Name, i, nullStr(r.Label), nullStr(r.Codename), nullStr(r.ReleaseDate), boolInt(r.IsLTS),
					nullStr(r.EOASFrom), nullStr(r.EOLFrom), nullStr(r.EOESFrom), boolInt(r.IsEOL), boolInt(r.IsMaintained),
					nullStr(r.Latest), nullStr(r.LatestDate)); err != nil {
					return fmt.Errorf("release %s %s: %w", p.Name, r.Name, err)
				}
			}
		}
		for k, v := range map[string]string{
			StateEOLFetchedAt: model.FormatTime(meta.FetchedAt), StateEOLGeneratedAt: meta.GeneratedAt, StateEOLSource: meta.Source,
		} {
			if _, err := q.ExecContext(ctx,
				"INSERT INTO worker_state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", k, v); err != nil {
				return err
			}
		}
		_, err := q.ExecContext(ctx, "DELETE FROM worker_state WHERE key=?", StateEOLLastError)
		return err
	})
	if err != nil {
		return fmt.Errorf("store endoflife.date catalogue: %w", err)
	}
	return nil
}

// EOLCatalog returns the cached endoflife.date catalogue (empty before the first refresh),
// products by name and releases in the API's order.
func (d *DB) EOLCatalog(ctx context.Context) ([]model.EOLProduct, error) {
	var products []model.EOLProduct
	index := map[string]int{}
	err := scanAll(ctx, d.sql, "SELECT name, label, category, aliases_json, identifiers_json, link FROM eol_products ORDER BY name", nil,
		func(s scanner) error {
			var p model.EOLProduct
			var aliases, ids string
			var link sql.NullString
			if err := s.Scan(&p.Name, &p.Label, &p.Category, &aliases, &ids, &link); err != nil {
				return err
			}
			if err := json.Unmarshal([]byte(aliases), &p.Aliases); err != nil {
				return fmt.Errorf("product %s aliases: %w", p.Name, err)
			}
			if err := json.Unmarshal([]byte(ids), &p.Identifiers); err != nil {
				return fmt.Errorf("product %s identifiers: %w", p.Name, err)
			}
			p.Link = link.String
			p.Releases = []model.EOLRelease{}
			index[p.Name] = len(products)
			products = append(products, p)
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("read endoflife.date catalogue: %w", err)
	}
	err = scanAll(ctx, d.sql, `SELECT product, name, label, codename, release_date, is_lts, eoas_from, eol_from, eoes_from, is_eol,
         is_maintained, latest, latest_date FROM eol_releases ORDER BY product, ord`, nil,
		func(s scanner) error {
			var product string
			var r model.EOLRelease
			var label, codename, released, eoas, eol, eoes, latest, latestDate sql.NullString
			var lts, isEOL, maintained int
			if err := s.Scan(&product, &r.Name, &label, &codename, &released, &lts, &eoas, &eol, &eoes, &isEOL, &maintained,
				&latest, &latestDate); err != nil {
				return err
			}
			r.Label, r.Codename, r.ReleaseDate = label.String, codename.String, released.String
			r.EOASFrom, r.EOLFrom, r.EOESFrom = eoas.String, eol.String, eoes.String
			r.Latest, r.LatestDate = latest.String, latestDate.String
			r.IsLTS, r.IsEOL, r.IsMaintained = lts != 0, isEOL != 0, maintained != 0
			if i, ok := index[product]; ok {
				products[i].Releases = append(products[i].Releases, r)
			}
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("read endoflife.date catalogue: %w", err)
	}
	return nonNil(products), nil
}

// EOLInputsFingerprint hashes what the evaluations depend on in the database: the catalogue's
// fetch time, every listed endpoint's current scan and digests, when each SBOM and OS fact was
// recorded, and the operating system external endpoints report. extra is mixed in (the day, the rules' version).
func (d *DB) EOLInputsFingerprint(ctx context.Context, extra string) (string, error) {
	h := sha256.New()
	h.Write([]byte(extra))
	fetched, err := d.GetState(ctx, StateEOLFetchedAt)
	if err != nil {
		return "", err
	}
	if fetched != nil {
		h.Write([]byte("\x00catalog " + *fetched))
	}
	queries := []string{
		`SELECT e.id || ' ' || COALESCE(e.current_scan_id, '') || ' ' || COALESCE(s.digests_json, '')
       FROM endpoints e LEFT JOIN scans s ON s.id = e.current_scan_id WHERE e.removed_at IS NULL ORDER BY e.id`,
		"SELECT digest || ' ' || generated_at FROM sboms ORDER BY digest",
		"SELECT digest || ' ' || recorded_at FROM sbom_os ORDER BY digest",
		`SELECT id || ' ' || COALESCE(json_extract(detail_json, '$.observed.os'), '') || ' ' || COALESCE(json_extract(detail_json, '$.observed.service'), '')
       FROM endpoints WHERE origin = 'external' AND removed_at IS NULL ORDER BY id`,
	}
	for _, query := range queries {
		h.Write([]byte("\x00"))
		err := scanAll(ctx, d.sql, query, nil, func(s scanner) error {
			var line string
			if err := s.Scan(&line); err != nil {
				return err
			}
			h.Write([]byte(line + "\n"))
			return nil
		})
		if err != nil {
			return "", fmt.Errorf("eol inputs: %w", err)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ReplaceEOLEvaluations replaces every stored evaluation with evals and records when they were
// computed and from what (inputs, see EOLInputsFingerprint), in one transaction. An item (an
// endpoint's container OS or component, by name) whose status differs from its stored
// evaluation gets an eol_changed event in the same transaction; items new or gone get none, and
// the first evaluation (nothing stored yet) records nothing.
func (d *DB) ReplaceEOLEvaluations(ctx context.Context, evals []model.EOLEvaluation, inputs string, now time.Time) error {
	computed := model.FormatTime(now)
	err := d.tx(ctx, func(q querier) error {
		before, err := storedEOLItems(ctx, q)
		if err != nil {
			return err
		}
		if _, err := q.ExecContext(ctx, "DELETE FROM eol_evaluations"); err != nil {
			return err
		}
		for _, e := range evals {
			var pkg any
			if e.Package != nil {
				b, err := json.Marshal(e.Package)
				if err != nil {
					return err
				}
				pkg = string(b)
			}
			if _, err := q.ExecContext(ctx,
				`INSERT INTO eol_evaluations (endpoint_id, scan_id, container, digest, kind, name, version, product, cycle, eol_date,
           status, basis, reason, distro, package_json, computed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				e.EndpointID, e.ScanID, e.Container, nullStr(e.Digest), e.Kind, e.Name, ptrArg(e.Version), ptrArg(e.Product),
				ptrArg(e.Cycle), ptrArg(e.EOLDate), e.Status, e.Basis, e.Reason, ptrArg(e.Distro), pkg, computed); err != nil {
				return err
			}
		}
		if err := eolEvents(ctx, q, before, evals, now); err != nil {
			return err
		}
		for k, v := range map[string]string{StateEOLComputedAt: computed, StateEOLInputs: inputs} {
			if _, err := q.ExecContext(ctx,
				"INSERT INTO worker_state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", k, v); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("store eol evaluations: %w", err)
	}
	return nil
}

// eolItem identifies an evaluated item across evaluations.
type eolItem struct {
	endpointID      int64
	container, kind string
	name            string
}

// eolState is what an item's evaluations say: its statuses, versions, cycles and end-of-life
// dates, each deduplicated and sorted.
type eolState struct {
	statuses, versions, cycles, dates []string
}

func addSorted(xs []string, x string) []string {
	i, found := slices.BinarySearch(xs, x)
	if found {
		return xs
	}
	return slices.Insert(xs, i, x)
}

func (s *eolState) add(status string, version, cycle, date *string) {
	s.statuses = addSorted(s.statuses, status)
	for _, p := range []struct {
		dst *[]string
		v   *string
	}{{&s.versions, version}, {&s.cycles, cycle}, {&s.dates, date}} {
		if p.v != nil {
			*p.dst = addSorted(*p.dst, *p.v)
		}
	}
}

func storedEOLItems(ctx context.Context, q querier) (map[eolItem]*eolState, error) {
	out := map[eolItem]*eolState{}
	err := scanAll(ctx, q, "SELECT endpoint_id, container, kind, name, status, version, cycle, eol_date FROM eol_evaluations", nil,
		func(s scanner) error {
			var it eolItem
			var status string
			var version, cycle, date sql.NullString
			if err := s.Scan(&it.endpointID, &it.container, &it.kind, &it.name, &status, &version, &cycle, &date); err != nil {
				return err
			}
			st := out[it]
			if st == nil {
				st = &eolState{}
				out[it] = st
			}
			st.add(status, strPtr(version), strPtr(cycle), strPtr(date))
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("stored eol evaluations: %w", err)
	}
	return out, nil
}

// listValue is a list's JSON value in an event: the element when there is one, else the list.
func listValue(xs []string) any {
	switch len(xs) {
	case 0:
		return nil
	case 1:
		return xs[0]
	}
	return xs
}

// eolEvents records an eol_changed event for each item of evals whose statuses differ from
// before's.
func eolEvents(ctx context.Context, q querier, before map[eolItem]*eolState, evals []model.EOLEvaluation, now time.Time) error {
	if len(before) == 0 {
		return nil
	}
	after := map[eolItem]*eolState{}
	var order []eolItem
	for i := range evals {
		e := &evals[i]
		it := eolItem{e.EndpointID, e.Container, e.Kind, e.Name}
		st := after[it]
		if st == nil {
			st = &eolState{}
			after[it] = st
			order = append(order, it)
		}
		st.add(e.Status, e.Version, e.Cycle, e.EOLDate)
	}
	keys := map[int64]string{}
	for _, it := range order {
		b, a := before[it], after[it]
		if b == nil || slices.Equal(b.statuses, a.statuses) {
			continue
		}
		key, ok := keys[it.endpointID]
		if !ok {
			if err := q.QueryRowContext(ctx, "SELECT key FROM endpoints WHERE id=?", it.endpointID).Scan(&key); err != nil {
				return fmt.Errorf("eol event: endpoint %d: %w", it.endpointID, err)
			}
			keys[it.endpointID] = key
		}
		changes := []model.FieldChange{change("status", listValue(b.statuses), listValue(a.statuses))}
		for _, f := range []struct {
			name   string
			before []string
			after  []string
		}{{"version", b.versions, a.versions}, {"cycle", b.cycles, a.cycles}, {"eolDate", b.dates, a.dates}} {
			if !slices.Equal(f.before, f.after) {
				changes = append(changes, change(f.name, listValue(f.before), listValue(f.after)))
			}
		}
		what := it.name
		if it.kind == "os" {
			what = "OS " + it.name
		}
		id := it.endpointID
		err := AppendEvent(ctx, q, Event{
			At: now, Kind: model.EventEOLChanged, Source: model.EventSourceEOL, EndpointKey: key, EndpointID: &id,
			Container: it.container, Component: it.name, Changes: changes,
			Summary: fmt.Sprintf("end of life: %s %s -> %s", what, strings.Join(b.statuses, ", "), strings.Join(a.statuses, ", ")),
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func ptrArg(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

// EOLFilter narrows ListEOLEvaluations; empty fields match everything. Status, Basis and Kind
// match any of their values.
type EOLFilter struct {
	Status   []string
	Basis    []string
	Kind     []string
	Endpoint string
	// Name matches the component or OS name, case-insensitively.
	Name string
}

func inClause(col string, vals []string, where *[]string, args *[]any) {
	if len(vals) == 0 {
		return
	}
	*where = append(*where, col+" IN ("+strings.TrimSuffix(strings.Repeat("?,", len(vals)), ",")+")")
	for _, v := range vals {
		*args = append(*args, v)
	}
}

// ListEOLEvaluations returns the stored evaluations of listed endpoints matching f, ordered by
// cluster, namespace, address, container and kind (os first).
func (d *DB) ListEOLEvaluations(ctx context.Context, f EOLFilter) ([]model.EOLEvaluation, error) {
	where := []string{"e.removed_at IS NULL"}
	var args []any
	inClause("v.status", f.Status, &where, &args)
	inClause("v.basis", f.Basis, &where, &args)
	inClause("v.kind", f.Kind, &where, &args)
	if f.Endpoint != "" {
		where = append(where, "e.key = ?")
		args = append(args, f.Endpoint)
	}
	if f.Name != "" {
		where = append(where, "lower(v.name) = lower(?)")
		args = append(args, f.Name)
	}
	var out []model.EOLEvaluation
	err := scanAll(ctx, d.sql, `SELECT v.endpoint_id, v.scan_id, e.key, e.address, e.cluster, e.namespace, v.container, v.digest, v.kind,
         v.name, v.version, v.product, v.cycle, v.eol_date, v.status, v.basis, v.reason, v.distro, v.package_json, v.computed_at
       FROM eol_evaluations v JOIN endpoints e ON e.id = v.endpoint_id
       WHERE `+strings.Join(where, " AND ")+`
       ORDER BY e.cluster, e.namespace, e.address, e.id, v.container, v.kind DESC, v.id`, args,
		func(s scanner) error {
			var e model.EOLEvaluation
			var digest, version, product, cycle, eolDate, distro, pkg sql.NullString
			if err := s.Scan(&e.EndpointID, &e.ScanID, &e.Endpoint.Key, &e.Endpoint.Address, &e.Endpoint.Cluster, &e.Endpoint.Namespace,
				&e.Container, &digest, &e.Kind, &e.Name, &version, &product, &cycle, &eolDate, &e.Status, &e.Basis, &e.Reason,
				&distro, &pkg, &e.ComputedAt); err != nil {
				return err
			}
			e.Digest = digest.String
			e.Version, e.Product, e.Cycle, e.EOLDate, e.Distro = strPtr(version), strPtr(product), strPtr(cycle), strPtr(eolDate), strPtr(distro)
			if pkg.Valid {
				e.Package = &model.OSPackage{}
				if err := json.Unmarshal([]byte(pkg.String), e.Package); err != nil {
					return fmt.Errorf("eol evaluation package: %w", err)
				}
			}
			out = append(out, e)
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("list eol evaluations: %w", err)
	}
	return nonNil(out), nil
}
