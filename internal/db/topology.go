package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// Keys of the worker_state table for the OSG Topology ingest.
const (
	// StateTopologyRepoURL is the topology repository the worker follows.
	StateTopologyRepoURL = "topology_repo_url"
	// StateTopologyCommit is the commit whose data the topology_* tables hold.
	StateTopologyCommit = "topology_commit"
	// StateTopologyCommitTime is that commit's committer time.
	StateTopologyCommitTime = "topology_commit_time"
	// StateTopologyIngestedAt is when that commit was stored.
	StateTopologyIngestedAt = "topology_ingested_at"
	// StateTopologyCheckedAt is the last successful fetch, whether or not the commit changed.
	StateTopologyCheckedAt = "topology_checked_at"
	// StateTopologyLastError is "<time> <message>" of the last failed fetch or ingest.
	StateTopologyLastError = "topology_last_error"
	// StateTopologyWarnings is a JSON list of what the last ingest skipped.
	StateTopologyWarnings = "topology_warnings"
)

// TopologyIngest is one commit of the topology repository and what was parsed from it.
type TopologyIngest struct {
	RepoURL    string
	Commit     string
	CommitTime time.Time
	Snapshot   *model.TopologySnapshot
	Warnings   []string
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func jsonOrDefault(v any, def string) (string, error) {
	if v == nil {
		return def, nil
	}
	b, err := model.MarshalJSON(v)
	if err != nil {
		return "", err
	}
	if string(b) == "null" {
		return def, nil
	}
	return string(b), nil
}

func nullRaw(r json.RawMessage) any {
	if len(r) == 0 || string(r) == "null" {
		return nil
	}
	return string(r)
}

func setStateQ(ctx context.Context, q querier, key, value string) error {
	_, err := q.ExecContext(ctx,
		"INSERT INTO worker_state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value)
	if err != nil {
		return fmt.Errorf("set state %s: %w", key, err)
	}
	return nil
}

// ReplaceTopology stores a topology commit in place of the previous one, in one transaction,
// together with the commit, its time, the warnings and the ingest time. It clears
// StateTopologyLastError.
func (d *DB) ReplaceTopology(ctx context.Context, in TopologyIngest, now time.Time) error {
	err := d.tx(ctx, func(q querier) error {
		for _, t := range []string{"topology_downtimes", "topology_services", "topology_resources", "topology_resource_groups",
			"topology_sites", "topology_facilities", "topology_vos", "topology_projects"} {
			if _, err := q.ExecContext(ctx, "DELETE FROM "+t); err != nil { // #nosec G202 -- fixed table names
				return fmt.Errorf("clear %s: %w", t, err)
			}
		}
		if err := insertTopology(ctx, q, in.Snapshot); err != nil {
			return err
		}
		warnings, err := jsonOrDefault(nonNilStrings(in.Warnings), "[]")
		if err != nil {
			return err
		}
		for k, v := range map[string]string{
			StateTopologyRepoURL:    in.RepoURL,
			StateTopologyCommit:     in.Commit,
			StateTopologyCommitTime: model.FormatTime(in.CommitTime),
			StateTopologyIngestedAt: model.FormatTime(now),
			StateTopologyCheckedAt:  model.FormatTime(now),
			StateTopologyWarnings:   warnings,
		} {
			if err := setStateQ(ctx, q, k, v); err != nil {
				return err
			}
		}
		_, err = q.ExecContext(ctx, "DELETE FROM worker_state WHERE key=?", StateTopologyLastError)
		return err
	})
	if err != nil {
		return fmt.Errorf("store topology commit %s: %w", in.Commit, err)
	}
	return nil
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func insertTopology(ctx context.Context, q querier, s *model.TopologySnapshot) error {
	if s == nil {
		return nil
	}
	facilityIDs := map[string]int64{}
	for _, f := range s.Facilities {
		res, err := q.ExecContext(ctx, "INSERT INTO topology_facilities (name, topology_id, institution_id) VALUES (?, ?, ?)",
			f.Name, f.ID, nullIfEmpty(f.InstitutionID))
		if err != nil {
			return fmt.Errorf("facility %s: %w", f.Name, err)
		}
		facilityIDs[f.Name], _ = res.LastInsertId()
	}
	type siteKey struct{ facility, site string }
	siteIDs := map[siteKey]int64{}
	for _, st := range s.Sites {
		fid, ok := facilityIDs[st.Facility]
		if !ok {
			return fmt.Errorf("site %s: unknown facility %s", st.Name, st.Facility)
		}
		res, err := q.ExecContext(ctx, `INSERT INTO topology_sites (facility_id, name, topology_id, long_name, description, city, state,
			country, latitude, longitude) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			fid, st.Name, st.ID, nullIfEmpty(st.LongName), nullIfEmpty(st.Description), nullIfEmpty(st.City),
			nullIfEmpty(st.State), nullIfEmpty(st.Country), st.Latitude, st.Longitude)
		if err != nil {
			return fmt.Errorf("site %s/%s: %w", st.Facility, st.Name, err)
		}
		siteIDs[siteKey{st.Facility, st.Name}], _ = res.LastInsertId()
	}
	type rgKey struct{ facility, site, rg string }
	rgIDs := map[rgKey]int64{}
	for _, g := range s.ResourceGroups {
		sid, ok := siteIDs[siteKey{g.Facility, g.Site}]
		if !ok {
			return fmt.Errorf("resource group %s: unknown site %s/%s", g.Name, g.Facility, g.Site)
		}
		res, err := q.ExecContext(ctx, `INSERT INTO topology_resource_groups (site_id, name, topology_id, description, production,
			disabled, support_center, file) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			sid, g.Name, g.ID, nullIfEmpty(g.Description), boolInt(g.Production), boolInt(g.Disabled),
			nullIfEmpty(g.SupportCenter), g.File)
		if err != nil {
			return fmt.Errorf("resource group %s: %w", g.Name, err)
		}
		rgIDs[rgKey{g.Facility, g.Site, g.Name}], _ = res.LastInsertId()
	}
	for i := range s.Resources {
		r := &s.Resources[i]
		gid, ok := rgIDs[rgKey{r.Facility, r.Site, r.ResourceGroup}]
		if !ok {
			return fmt.Errorf("resource %s: unknown resource group %s", r.Name, r.ResourceGroup)
		}
		if err := insertResource(ctx, q, gid, r); err != nil {
			return err
		}
	}
	for _, dt := range s.Downtimes {
		gid, ok := rgIDs[rgKey{dt.Facility, dt.Site, dt.ResourceGroup}]
		if !ok {
			return fmt.Errorf("downtime %s: unknown resource group %s", dt.ID, dt.ResourceGroup)
		}
		services, err := jsonOrDefault(nonNilStrings(dt.Services), "[]")
		if err != nil {
			return err
		}
		_, err = q.ExecContext(ctx, `INSERT INTO topology_downtimes (topology_id, resource_group_id, resource, class, severity,
			description, start_time, end_time, created_time, services_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			dt.ID, gid, dt.Resource, dt.Class, dt.Severity, nullIfEmpty(dt.Description), dt.Start, dt.End, dt.Created, services)
		if err != nil {
			return fmt.Errorf("downtime %s: %w", dt.ID, err)
		}
	}
	for _, vo := range s.VOs {
		fos, err := jsonOrDefault(nonNilStrings(vo.FieldsOfScience), "[]")
		if err != nil {
			return err
		}
		contacts, err := jsonOrDefault(vo.Contacts, "[]")
		if err != nil {
			return err
		}
		_, err = q.ExecContext(ctx, `INSERT INTO topology_vos (name, topology_id, long_name, description, community, primary_url,
			support_url, disabled, fields_of_science_json, contacts_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			vo.Name, vo.ID, nullIfEmpty(vo.LongName), nullIfEmpty(vo.Description), nullIfEmpty(vo.Community),
			nullIfEmpty(vo.PrimaryURL), nullIfEmpty(vo.SupportURL), boolInt(vo.Disabled), fos, contacts)
		if err != nil {
			return fmt.Errorf("vo %s: %w", vo.Name, err)
		}
	}
	for _, p := range s.Projects {
		_, err := q.ExecContext(ctx, `INSERT INTO topology_projects (name, topology_id, pi_name, organization, department,
			field_of_science, description) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			p.Name, nullIfEmpty(p.ID), nullIfEmpty(p.PIName), nullIfEmpty(p.Organization), nullIfEmpty(p.Department),
			nullIfEmpty(p.FieldOfScience), nullIfEmpty(p.Description))
		if err != nil {
			return fmt.Errorf("project %s: %w", p.Name, err)
		}
	}
	return nil
}

func insertResource(ctx context.Context, q querier, groupID int64, r *model.TopologyResource) error {
	var cols [5]string
	for i, v := range []any{nonNilStrings(r.FQDNAliases), nonNilStrings(r.Tags), r.VOOwnership, nonNilStrings(r.AllowedVOs), r.Contacts} {
		def := "[]"
		if i == 2 {
			def = "{}"
		}
		s, err := jsonOrDefault(v, def)
		if err != nil {
			return fmt.Errorf("resource %s: %w", r.Name, err)
		}
		cols[i] = s
	}
	res, err := q.ExecContext(ctx, `INSERT INTO topology_resources (resource_group_id, name, topology_id, fqdn, fqdn_aliases_json,
		description, active, disabled, dn, tags_json, vo_ownership_json, allowed_vos_json, contacts_json, wlcg_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		groupID, r.Name, r.ID, r.FQDN, cols[0], nullIfEmpty(r.Description), boolInt(r.Active), boolInt(r.Disabled),
		nullIfEmpty(r.DN), cols[1], cols[2], cols[3], cols[4], nullRaw(r.WLCG))
	if err != nil {
		return fmt.Errorf("resource %s: %w", r.Name, err)
	}
	rid, _ := res.LastInsertId()
	for _, s := range r.Services {
		_, err := q.ExecContext(ctx, `INSERT INTO topology_services (resource_id, type, host, port, port_source, uri, hidden,
			description, details_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rid, s.ServiceType, s.FQDN, s.Port, nullIfEmpty(s.PortSource), s.URI, boolInt(s.Hidden),
			nullIfEmpty(s.Description), nullRaw(s.Details))
		if err != nil {
			return fmt.Errorf("resource %s service %s: %w", r.Name, s.ServiceType, err)
		}
	}
	return nil
}

// RecordTopologyCheck notes a successful fetch that found the stored commit unchanged, and clears
// the last error.
func (d *DB) RecordTopologyCheck(ctx context.Context, now time.Time) error {
	return d.tx(ctx, func(q querier) error {
		if err := setStateQ(ctx, q, StateTopologyCheckedAt, model.FormatTime(now)); err != nil {
			return err
		}
		_, err := q.ExecContext(ctx, "DELETE FROM worker_state WHERE key=?", StateTopologyLastError)
		return err
	})
}

// RecordTopologyError keeps a failed fetch or ingest visible; the stored data stays as it was.
func (d *DB) RecordTopologyError(ctx context.Context, err error, now time.Time) error {
	return d.SetState(ctx, StateTopologyLastError, model.FormatTime(now)+" "+err.Error())
}

// GetTopologyStatus reports the stored commit, the last fetch and the row counts.
func (d *DB) GetTopologyStatus(ctx context.Context) (model.TopologyStatus, error) {
	st := model.TopologyStatus{Warnings: []string{}}
	for _, kv := range []struct {
		key string
		dst **string
	}{
		{StateTopologyCommit, &st.Commit}, {StateTopologyCommitTime, &st.CommitTime},
		{StateTopologyIngestedAt, &st.IngestedAt}, {StateTopologyCheckedAt, &st.CheckedAt},
		{StateTopologyLastError, &st.LastError},
	} {
		v, err := d.GetState(ctx, kv.key)
		if err != nil {
			return st, err
		}
		*kv.dst = v
	}
	repo, err := d.GetState(ctx, StateTopologyRepoURL)
	if err != nil {
		return st, err
	}
	if repo != nil {
		st.RepoURL = *repo
	}
	w, err := d.GetState(ctx, StateTopologyWarnings)
	if err != nil {
		return st, err
	}
	if w != nil {
		if err := json.Unmarshal([]byte(*w), &st.Warnings); err != nil {
			return st, fmt.Errorf("topology warnings: %w", err)
		}
	}
	c := &st.Counts
	for _, kv := range []struct {
		table string
		dst   *int
	}{
		{"topology_facilities", &c.Facilities}, {"topology_sites", &c.Sites}, {"topology_resource_groups", &c.ResourceGroups},
		{"topology_resources", &c.Resources}, {"topology_services", &c.Services}, {"topology_downtimes", &c.Downtimes},
		{"topology_vos", &c.VOs}, {"topology_projects", &c.Projects},
	} {
		if err := d.sql.QueryRowContext(ctx, "SELECT count(*) FROM "+kv.table).Scan(kv.dst); err != nil { // #nosec G202 -- fixed table names
			return st, fmt.Errorf("count %s: %w", kv.table, err)
		}
	}
	return st, nil
}

// TopologyCommit returns the stored topology commit, or "" before the first ingest.
func (d *DB) TopologyCommit(ctx context.Context) (string, error) {
	v, err := d.GetState(ctx, StateTopologyCommit)
	if err != nil || v == nil {
		return "", err
	}
	return *v, nil
}

func float64Ptr(n sql.NullFloat64) *float64 {
	if !n.Valid {
		return nil
	}
	return &n.Float64
}

func unmarshalCol(s string, dst any) error {
	if s == "" {
		return nil
	}
	return json.Unmarshal([]byte(s), dst)
}

// ListTopologyFacilities returns the facilities with their sites' names, by name.
func (d *DB) ListTopologyFacilities(ctx context.Context) ([]model.TopologyFacility, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT f.name, f.topology_id, f.institution_id,
		(SELECT json_group_array(name) FROM (SELECT s.name FROM topology_sites s WHERE s.facility_id=f.id ORDER BY s.name))
		FROM topology_facilities f ORDER BY f.name`)
	if err != nil {
		return nil, fmt.Errorf("list topology facilities: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []model.TopologyFacility{}
	for rows.Next() {
		var f model.TopologyFacility
		var id sql.NullInt64
		var inst sql.NullString
		var sites string
		if err := rows.Scan(&f.Name, &id, &inst, &sites); err != nil {
			return nil, fmt.Errorf("list topology facilities: %w", err)
		}
		f.ID, f.InstitutionID = int64Ptr(id), inst.String
		f.Sites = []string{}
		if err := unmarshalCol(sites, &f.Sites); err != nil {
			return nil, fmt.Errorf("facility %s sites: %w", f.Name, err)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListTopologySites returns the sites with their resource groups' names, by facility and name.
func (d *DB) ListTopologySites(ctx context.Context) ([]model.TopologySite, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT s.name, f.name, s.topology_id, s.long_name, s.description, s.city, s.state,
		s.country, s.latitude, s.longitude,
		(SELECT json_group_array(name) FROM (SELECT g.name FROM topology_resource_groups g WHERE g.site_id=s.id ORDER BY g.name))
		FROM topology_sites s JOIN topology_facilities f ON f.id=s.facility_id ORDER BY f.name, s.name`)
	if err != nil {
		return nil, fmt.Errorf("list topology sites: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []model.TopologySite{}
	for rows.Next() {
		var s model.TopologySite
		var id sql.NullInt64
		var long, desc, city, state, country sql.NullString
		var lat, lon sql.NullFloat64
		var groups string
		if err := rows.Scan(&s.Name, &s.Facility, &id, &long, &desc, &city, &state, &country, &lat, &lon, &groups); err != nil {
			return nil, fmt.Errorf("list topology sites: %w", err)
		}
		s.ID, s.LongName, s.Description, s.City, s.State, s.Country = int64Ptr(id), long.String, desc.String, city.String, state.String, country.String
		s.Latitude, s.Longitude = float64Ptr(lat), float64Ptr(lon)
		s.ResourceGroups = []string{}
		if err := unmarshalCol(groups, &s.ResourceGroups); err != nil {
			return nil, fmt.Errorf("site %s groups: %w", s.Name, err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ListTopologyResourceGroups returns the resource groups with their resources' names.
func (d *DB) ListTopologyResourceGroups(ctx context.Context) ([]model.TopologyResourceGroup, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT g.name, s.name, f.name, g.topology_id, g.description, g.production, g.disabled,
		g.support_center, g.file,
		(SELECT json_group_array(name) FROM (SELECT r.name FROM topology_resources r WHERE r.resource_group_id=g.id ORDER BY r.name))
		FROM topology_resource_groups g JOIN topology_sites s ON s.id=g.site_id JOIN topology_facilities f ON f.id=s.facility_id
		ORDER BY g.name`)
	if err != nil {
		return nil, fmt.Errorf("list topology resource groups: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []model.TopologyResourceGroup{}
	for rows.Next() {
		var g model.TopologyResourceGroup
		var id sql.NullInt64
		var desc, sc sql.NullString
		var resources string
		if err := rows.Scan(&g.Name, &g.Site, &g.Facility, &id, &desc, &g.Production, &g.Disabled, &sc, &g.File, &resources); err != nil {
			return nil, fmt.Errorf("list topology resource groups: %w", err)
		}
		g.ID, g.Description, g.SupportCenter = int64Ptr(id), desc.String, sc.String
		g.Resources = []string{}
		if err := unmarshalCol(resources, &g.Resources); err != nil {
			return nil, fmt.Errorf("resource group %s resources: %w", g.Name, err)
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ListTopologyResources returns every resource with its services, by name. Each service carries
// the resource's location and flags.
func (d *DB) ListTopologyResources(ctx context.Context) ([]model.TopologyResource, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT r.id, r.name, g.name, s.name, f.name, r.topology_id, r.fqdn, r.fqdn_aliases_json,
		r.description, r.active, r.disabled OR g.disabled, g.production, r.dn, r.tags_json, r.vo_ownership_json,
		r.allowed_vos_json, r.contacts_json, r.wlcg_json, g.file
		FROM topology_resources r JOIN topology_resource_groups g ON g.id=r.resource_group_id
		JOIN topology_sites s ON s.id=g.site_id JOIN topology_facilities f ON f.id=s.facility_id ORDER BY r.name`)
	if err != nil {
		return nil, fmt.Errorf("list topology resources: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []model.TopologyResource{}
	index := map[int64]int{}
	var files []string
	for rows.Next() {
		var r model.TopologyResource
		var rowID int64
		var id sql.NullInt64
		var aliases, tags, voOwn, allowed, contacts string
		var desc, dn, wlcg sql.NullString
		var file string
		if err := rows.Scan(&rowID, &r.Name, &r.ResourceGroup, &r.Site, &r.Facility, &id, &r.FQDN, &aliases, &desc, &r.Active,
			&r.Disabled, &r.Production, &dn, &tags, &voOwn, &allowed, &contacts, &wlcg, &file); err != nil {
			return nil, fmt.Errorf("list topology resources: %w", err)
		}
		r.ID, r.Description, r.DN = int64Ptr(id), desc.String, dn.String
		if wlcg.Valid {
			r.WLCG = json.RawMessage(wlcg.String)
		}
		r.FQDNAliases, r.Tags, r.AllowedVOs, r.Contacts = []string{}, []string{}, []string{}, []model.TopologyContact{}
		r.VOOwnership = map[string]any{}
		for _, c := range []struct {
			s   string
			dst any
		}{{aliases, &r.FQDNAliases}, {tags, &r.Tags}, {voOwn, &r.VOOwnership}, {allowed, &r.AllowedVOs}, {contacts, &r.Contacts}} {
			if err := unmarshalCol(c.s, c.dst); err != nil {
				return nil, fmt.Errorf("resource %s: %w", r.Name, err)
			}
		}
		r.Services = []model.TopologyService{}
		index[rowID] = len(out)
		out = append(out, r)
		files = append(files, file)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list topology resources: %w", err)
	}
	if err := d.attachServices(ctx, out, files, index); err != nil {
		return nil, err
	}
	return out, nil
}

// attachServices adds the stored services to resources; files are the resources' group files.
func (d *DB) attachServices(ctx context.Context, resources []model.TopologyResource, files []string, index map[int64]int) error {
	rows, err := d.sql.QueryContext(ctx,
		"SELECT resource_id, type, host, port, port_source, uri, hidden, description, details_json FROM topology_services ORDER BY id")
	if err != nil {
		return fmt.Errorf("list topology services: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var rid int64
		var s model.TopologyService
		var port sql.NullInt64
		var portSource, desc, details sql.NullString
		if err := rows.Scan(&rid, &s.ServiceType, &s.FQDN, &port, &portSource, &s.URI, &s.Hidden, &desc, &details); err != nil {
			return fmt.Errorf("list topology services: %w", err)
		}
		i, ok := index[rid]
		if !ok {
			continue
		}
		r := &resources[i]
		if port.Valid {
			p := int(port.Int64)
			s.Port = &p
		}
		s.PortSource, s.Description = portSource.String, desc.String
		if details.Valid {
			s.Details = json.RawMessage(details.String)
		}
		s.Resource, s.ResourceGroup, s.Site, s.Facility = r.Name, r.ResourceGroup, r.Site, r.Facility
		s.Active, s.Disabled, s.Production, s.ResourceFQDN = r.Active, r.Disabled, r.Production, r.FQDN
		s.VOs = resourceVOs(r)
		s.File = files[i]
		r.Services = append(r.Services, s)
	}
	return rows.Err()
}

// resourceVOs lists the VOs owning part of a resource, then those allowed on it, without
// repeats.
func resourceVOs(r *model.TopologyResource) []string {
	out := []string{}
	seen := map[string]bool{}
	owners := make([]string, 0, len(r.VOOwnership))
	for vo := range r.VOOwnership {
		owners = append(owners, vo)
	}
	slices.Sort(owners)
	for _, vo := range append(owners, r.AllowedVOs...) {
		if !seen[vo] {
			seen[vo] = true
			out = append(out, vo)
		}
	}
	return out
}

// RegisteredServices is every service registered in OSG Topology (resource, resource group,
// site, facility, service type, host, port, URI, active and disabled flags), ordered by
// resource then service type. Hidden services are included (see TopologyService.Hidden).
func (d *DB) RegisteredServices(ctx context.Context) ([]model.TopologyService, error) {
	resources, err := d.ListTopologyResources(ctx)
	if err != nil {
		return nil, err
	}
	out := []model.TopologyService{}
	for i := range resources {
		out = append(out, resources[i].Services...)
	}
	return out, nil
}

// ListTopologyDowntimes returns the downtimes ending at or after since (all of them when since
// is zero), latest start first. Timeframe is left empty.
func (d *DB) ListTopologyDowntimes(ctx context.Context, since time.Time) ([]model.TopologyDowntime, error) {
	from := ""
	if !since.IsZero() {
		from = model.FormatTime(since)
	}
	rows, err := d.sql.QueryContext(ctx, `SELECT dt.topology_id, dt.resource, g.name, s.name, f.name, dt.class, dt.severity,
		dt.description, dt.start_time, dt.end_time, dt.created_time, dt.services_json
		FROM topology_downtimes dt JOIN topology_resource_groups g ON g.id=dt.resource_group_id
		JOIN topology_sites s ON s.id=g.site_id JOIN topology_facilities f ON f.id=s.facility_id
		WHERE dt.end_time >= ? ORDER BY dt.start_time DESC, dt.id`, from)
	if err != nil {
		return nil, fmt.Errorf("list topology downtimes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []model.TopologyDowntime{}
	for rows.Next() {
		var dt model.TopologyDowntime
		var desc, created sql.NullString
		var services string
		if err := rows.Scan(&dt.ID, &dt.Resource, &dt.ResourceGroup, &dt.Site, &dt.Facility, &dt.Class, &dt.Severity, &desc,
			&dt.Start, &dt.End, &created, &services); err != nil {
			return nil, fmt.Errorf("list topology downtimes: %w", err)
		}
		dt.Description, dt.Created = desc.String, strPtr(created)
		dt.Services = []string{}
		if err := unmarshalCol(services, &dt.Services); err != nil {
			return nil, fmt.Errorf("downtime %s: %w", dt.ID, err)
		}
		out = append(out, dt)
	}
	return out, rows.Err()
}

// ListTopologyVOs returns the VOs by name.
func (d *DB) ListTopologyVOs(ctx context.Context) ([]model.TopologyVO, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT name, topology_id, long_name, description, community, primary_url, support_url,
		disabled, fields_of_science_json, contacts_json FROM topology_vos ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list topology vos: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []model.TopologyVO{}
	for rows.Next() {
		var v model.TopologyVO
		var id sql.NullInt64
		var long, desc, community, primary, support sql.NullString
		var fos, contacts string
		if err := rows.Scan(&v.Name, &id, &long, &desc, &community, &primary, &support, &v.Disabled, &fos, &contacts); err != nil {
			return nil, fmt.Errorf("list topology vos: %w", err)
		}
		v.ID, v.LongName, v.Description, v.Community = int64Ptr(id), long.String, desc.String, community.String
		v.PrimaryURL, v.SupportURL = primary.String, support.String
		v.FieldsOfScience, v.Contacts = []string{}, []model.TopologyContact{}
		if err := unmarshalCol(fos, &v.FieldsOfScience); err != nil {
			return nil, fmt.Errorf("vo %s: %w", v.Name, err)
		}
		if err := unmarshalCol(contacts, &v.Contacts); err != nil {
			return nil, fmt.Errorf("vo %s: %w", v.Name, err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ListTopologyProjects returns the projects by name.
func (d *DB) ListTopologyProjects(ctx context.Context) ([]model.TopologyProject, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT name, topology_id, pi_name, organization, department, field_of_science, description
		FROM topology_projects ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list topology projects: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []model.TopologyProject{}
	for rows.Next() {
		var p model.TopologyProject
		var id, pi, org, dept, fos, desc sql.NullString
		if err := rows.Scan(&p.Name, &id, &pi, &org, &dept, &fos, &desc); err != nil {
			return nil, fmt.Errorf("list topology projects: %w", err)
		}
		p.ID, p.PIName, p.Organization, p.Department, p.FieldOfScience, p.Description =
			id.String, pi.String, org.String, dept.String, fos.String, desc.String
		out = append(out, p)
	}
	return out, rows.Err()
}
