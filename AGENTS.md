# OSG Inventory: notes for agents

One Go binary, `cmd/osg-inventory`, with subcommands `worker`, `serve`, `mcp`, `seed-config` and
`auth`, plus a Next.js UI in `web/` built as a static export and embedded into the binary. The README
documents behavior and configuration; `web/AGENTS.md` has the rules for the UI.

```
cmd/osg-inventory/   main and subcommand dispatch
internal/config/     inventory.yaml and environment variables
internal/db/         SQLite schema (migrations), reads and writes; the worker is the only writer
internal/gitsync/    clone/fetch/reset of the GitOps repo (go-git)
internal/render/     kustomize, helm and Flux hops, as Flux renders the repo; seed-config
internal/extract/    endpoints from rendered manifests (Ingress, IngressRoute, LoadBalancer, host ports)
internal/sync/       one sync: render, extract, record (one repository or several, with includes)
internal/scan/       image catalogue (go-containerregistry, syft), evidence, LLM, validation
internal/dtrack/     Dependency-Track BOMs and push
internal/backup/     S3 snapshots of the database
internal/worker/     the worker's loops and startup housekeeping
internal/external/   external endpoints: OSG Topology services and observed services, reconciled
internal/search/     the query language (`tomcat<9.0.90`) and filtering
internal/versions/   version parsing and comparison
internal/export/     CSV/JSON export
internal/model/      shared types; JSON shapes the UI and MCP tools consume
internal/server/     HTTP: JSON API, export, static UI (webui/), /healthz, /mcp, the web login gate
internal/mcp/        MCP tools, stdio and streamable HTTP
internal/auth/       OAuth 2.1 authorization server for /mcp, CILogon login, web sessions (see doc.go)
testdata/            fixtures (a GitOps repo, charts, inventory.yaml)
docs/                design history
```

- Check: `make test lint` (go test -race, gofmt, go vet, golangci-lint, eslint), `npm run typecheck`
  in `web/`, and `make test-embedded` (builds the export, stages it into
  `internal/server/webui/dist`, runs the `TestEmbedded_*` tests). `make e2e` runs the Playwright
  browser tests of every page (`web/e2e`) against fixture databases. `make build-prod` is the release
  build; `dist/` holds only `.keep` in git.
- The database schema and the values stored in it (endpoint keys, hashes, JSON columns) must stay
  compatible with existing databases: a new worker takes over a production file in place.
- API and export JSON field names are camelCase and part of the UI's contract.
- No fork/exec where a Go library does the job. Errors wrap with `%w`; context on every I/O path.
- The inventory lists software versions of internet-facing services: never weaken the access
  checks (oauth2-proxy groups, `OIDC_ALLOWED_GROUPS`, the anchored `skip_auth_routes`, the web
  login gate's exact list of public paths in `internal/server/login.go`).
