# OSG Inventory

A website that lists every externally reachable endpoint defined in the OSG GitOps
repository ([tiger-osg-config](https://github.com/opensciencegrid/tiger-osg-config)),
across all clusters and namespaces. For each one it shows the important software behind
it, with versions, so the security team can answer "where are we running Tomcat < 9.0.90?"
in one search.

- **Endpoints** come from rendering the repository the way Flux does: Ingresses, Traefik
  IngressRoutes and IngressRouteTCPs, LoadBalancer Services, and hostNetwork/hostPort
  workloads (the OSDF Pelican/XRootD servers).
- **Software and versions** come from reading each container image (never running it):
  a syft SBOM, the image config, files inside the image, and the command, args, ports and
  config in the manifests. An NRP-hosted open-weight model picks out what matters (the
  server, framework and runtime, not openssl or tar) and must cite evidence for every
  version. Versions it cannot back up are marked unverified.
- **External endpoints** are OSG services outside the repository: the CEs, access points,
  Pelican and XRootD origins and caches, Squids and collectors that OSG Topology registers or
  that advertise their versions (see [External endpoints](#external-endpoints)).

Design: [`docs/superpowers/specs/2026-11-19-osg-inventory-design.md`](docs/superpowers/specs/2026-11-19-osg-inventory-design.md).

## How it runs

One Go binary, `osg-inventory`, in one image, run as two processes sharing a SQLite database:

| Process | Command | Job |
| --- | --- | --- |
| web | `osg-inventory serve` | The table, search, `/status`, the CSV/JSON export and, when configured, its own sign-in and MCP over HTTP. Opens the database read-only. The UI is a static export of [`web/`](web/) compiled into the binary. |
| worker | `osg-inventory worker` | **Sync** every 10 minutes: pull the repo, render the configured entry points (kustomize, helm, Flux hops), record endpoints. **Scan** one endpoint every 5 minutes: resolve image digests, pull and catalogue images (go-containerregistry, syft), ask the model, store the result. |

Kustomize, Helm, git, crane and syft are libraries inside the binary. The one outside program
is `git`, which the kustomize library runs to fetch remote bases (`github.com/...?ref=`); the
image includes it. The other subcommands are `mcp` (a stdio MCP server, see [MCP](#mcp)),
`seed-config` and `auth`.

## Searching

Type into the search box:

- `tomcat<9.0.90`, `nginx:1.25` (prefix: any 1.25.x), `pelican>=7.10`, `xrootd!=5.7.1`:
  software with a version condition. Operators: `= != < <= > >= :`.
- `origin:external` or `origin:gitops`: only [external endpoints](#external-endpoints), or only
  those from the GitOps repository (`htcondor-ce<25 origin:external`).
- `repo:<name>`: only the endpoints of one repository of a
  [multi-repository inventory](#several-repositories).
- `eol:yes`, `eol:approaching`, `eol:unknown` (also `eol:supported`, `eol:distro-supported`):
  endpoints with an [end-of-life](#end-of-life) evaluation of that status (an image's OS, a
  component, an external host's OS).
- Anything else (`osdf`, `hub.opensciencegrid.org`, `gracc-prod`) matches addresses,
  hosts, clusters, namespaces, images, summaries and software names.

Terms are combined with AND. Endpoints that run the software but whose version is unknown
are listed separately under "Running it, version unknown".

## Configuration

What gets inventoried is set by an entry-point file (`INVENTORY_CONFIG`), normally
[`config/inventory.yaml`](config/inventory.yaml):

- `entrypoints`: Flux roots (cluster, namespace, path). Flux Kustomizations and
  HelmReleases inside them are followed automatically, including `kubeConfig` hops to
  other clusters.
- `kubeconfigs`: maps a Flux `kubeConfig` secret name to a cluster label.
- `helmRepositories`: chart repositories defined outside tiger-osg-config (they live in
  CHTC/tiger-cluster-config).

Regenerate a starting point from a checkout with:

```bash
go run ./cmd/osg-inventory seed-config ~/git/tiger-osg-config > config/inventory.yaml
```

### Several repositories

One inventory can cover several GitOps repositories. List them under `repos` instead of
`repo`, `entrypoints` and `kubeconfigs` (mixing the two forms is an error):

```yaml
repos:
  - name: tiger-osg-config          # lowercase letters, digits, dashes; unique
    url: ssh://git@github.com/opensciencegrid/tiger-osg-config.git
    branch: master                  # default master
    sshKeyPath: /secrets/git/tiger-osg-config/identity   # default GIT_SSH_KEY_PATH
    entrypoints:
      - { cluster: tiger, namespace: osg, path: manifests/tiger/osg }
    kubeconfigs: { nautilus-kubeconfig: nautilus }
  - name: path-facility-config
    url: ssh://git@github.com/CHTC/path-facility-config.git
    branch: main
    sshKeyPath: /secrets/git/path-facility-config/identity
    entrypoints:
      - { cluster: path-fiu, namespace: flux-system, path: clusters/fiu }
    includes:                       # as the include list of a Flux GitRepository
      - url: https://github.com/opensciencegrid/osg-k8s-cvmfs.git
        branch: main                # default master
        fromPath: cvmfs-daemonset   # default: the repository's root
        toPath: manifests/base/cvmfs-daemonset
helmRepositories: [...]             # shared by all repositories
```

- Each repository is cloned into `$WORK_DIR/repos/<name>` with its own deploy key, and rendered
  with its own entry points and `kubeconfigs`. A sync renders all of them and records their
  endpoints in one run, so an endpoint that vanished from its repository is removed and one that
  moved between repositories is removed from one and added to the other.
- Endpoint keys start with the repository name (`tiger-osg-config/tiger/osg/Ingress/web/host`);
  `sourcePath` stays relative to the repository, and each endpoint has a `repo` field in the API,
  the exports (a `repo` column at the end of the CSV) and the MCP tools. The search takes
  `repo:<name>` (only in this form: in the single-repository form `repo:x` is a software term as
  before), `GET /api/inventory` and `/export` take `repo=`, and the UI has a Repository filter.
- Switching an existing database from the single-repository form to this one re-keys every
  endpoint: the old endpoints are removed and the new ones added (with `added` events). A
  repository that cannot be fetched on that first sync is not kept, as it has no endpoints under
  the new keys yet; its endpoints appear once it is fetched.
- A repository that cannot be fetched (or rendered, or one of its includes fetched) keeps its
  endpoints, noted `stale`, with the roots and render errors it had, and the error is recorded
  with the sync run; the other repositories are synced. A sync fails as a whole only when no
  repository can be fetched. A repository that was fetched but could not be rendered is rendered
  again by the next sync even when no commit changed.
- Each run records every repository's commit (and its includes' commits): `/api/status` lists them
  per sync run, the inventory header (`header.repos`) lists the commits the endpoints come from,
  and change events carry the commit and URL of their endpoint's repository. A run is skipped when
  no commit, include commit or config changed; its `commitSha` is a fingerprint of the commits,
  not a git commit.
- `includes` graft a directory of another repository into the checkout before rendering, as a
  Flux GitRepository's `include` does: the `fromPath` directory replaces `toPath`. Included
  repositories must be `https://` URLs: they are fetched without credentials into
  `$WORK_DIR/includes`, and the repository is
  rendered from a copy in `$WORK_DIR/render/<name>`, so the checkout itself is never modified.
- A Flux Kustomization whose GitRepository is another repository of the inventory is not followed
  and not reported as an error: list what it applies as entry points of that repository. One
  whose GitRepository is outside the inventory is reported as not followed, as before.
- Dependency-Track projects carry a `repo:<name>` tag, and project names that need the owning
  object to be unique name its repository (`https://host (repo:cluster/ns/Kind/name)`).

`seed-config` writes this form for several checkouts:

```bash
go run ./cmd/osg-inventory seed-config \
  --repo tiger-osg-config=$HOME/git/tiger-osg-config \
  --repo path-facility-config=$HOME/git/path-facility-config \
  --ssh-key-dir /secrets/git > inventory.yaml
```

`--repo NAME=PATH[=URL]` takes the URL from the checkout's `origin` when it is left out, and the
branch from `origin/HEAD` (or `--branch NAME=BRANCH`); `--ssh-key-dir DIR` writes
`sshKeyPath: DIR/NAME/identity`. Entry points are the `manifests/<cluster>/<dir>` kustomizations
of the known clusters, else the Flux bootstrap roots `clusters/<name>`, else the kustomizations
under `manifests/` (except `base`) on cluster `tiger`; the includes of the repository's own Flux
GitRepositories that follow a branch are carried over, fetched over HTTPS (one that follows a
tag, semver range or commit is left out with a warning). Unknown options are an error.

Durations take Go syntax (`90m`, `12h`) or a number of days (`7d`).

Worker environment:

| Variable | Default | Purpose |
| --- | --- | --- |
| `INVENTORY_CONFIG` | (required) | Entry-point file |
| `GIT_SSH_KEY_PATH` | | Deploy key for cloning the repo (in the multi-repository form, for repositories without `sshKeyPath`). Without `GIT_KNOWN_HOSTS`, GitHub's host key is recorded in `~/.ssh/known_hosts` on first contact; a changed key is refused |
| `GIT_KNOWN_HOSTS` | | A known_hosts file listing the git servers' host keys (for example a mounted ConfigMap). When set, every ssh fetch (with a deploy key or through the ssh agent) checks against it only: a host it does not list is refused and the file is never written. Listing any one of a host's key types is enough (GitHub's `ssh-ed25519` line alone works): the client offers only the key types the file has for the host |
| `REPO_PATH` | | Use an existing checkout instead of cloning (local development; single-repository form) |
| `REPO_PATHS` | | Existing checkouts for the multi-repository form, `name=path,name=path`, used as they are (local development); the other repositories are cloned |
| `SYNC_INTERVAL` | `10m` | How often to check the repo |
| `SCAN_INTERVAL` | `5m` | Time between endpoint scans |
| `RESCAN_AFTER` | `7d` | Refresh scans older than this |
| `NRP_API_BASE` | `https://ellm.nrp-nautilus.io/v1` | OpenAI-compatible NRP endpoint |
| `NRP_API_KEY` | | NRP token; scanning is off without it |
| `NRP_MODEL` | | Model name; scanning is off without it |
| `DB_PATH` | `data/inventory.db` | SQLite file (web reads the same variable) |
| `WORK_DIR` | `work` | Clone, chart cache, CycloneDX SBOMs (`sboms/`) |
| `TMP_DIR` | `$WORK_DIR/tmp` | Pulled image layouts (scratch space, emptied at startup) |
| `REGISTRY_AUTH` | | Docker config JSON for private registries |
| `DT_URL` | | Dependency-Track API server; with `DT_API_KEY`, the worker loads the inventory into it |
| `DT_API_KEY` | | API key of a Dependency-Track team (see [the prototype's README](prototypes/dependency-track/README.md)) |
| `DT_PUSH_INTERVAL` | `1h` | Time between pushes to Dependency-Track; only changed endpoints are sent |
| `BACKUP_S3_URL` | | S3-compatible bucket for snapshots, path-style: `https://host/bucket[/prefix]`. Backups are off without it (see [Backups](#backups)) |
| `BACKUP_S3_ACCESS_KEY_ID` | | Access key for that bucket (required with `BACKUP_S3_URL`) |
| `BACKUP_S3_SECRET_ACCESS_KEY` | | Secret key for that bucket (required with `BACKUP_S3_URL`) |
| `BACKUP_S3_REGION` | `us-east-1` | Region the requests are signed for |
| `BACKUP_INTERVAL` | `6h` | Time between snapshots |
| `EVENT_RETENTION` | `365d` | How long the endpoint change history is kept (see [Change history](#change-history)); `0d` keeps it forever |
| `TOPOLOGY_ENABLED` | `true` | Keep a copy of [OSG Topology](#osg-topology); `false` turns it off |
| `TOPOLOGY_REPO_URL` | `https://github.com/opensciencegrid/topology.git` | Public Topology repository (shallow clone over HTTPS, no key) |
| `TOPOLOGY_BRANCH` | `master` | Branch to follow |
| `TOPOLOGY_INTERVAL` | `1h` | How often to fetch it |
| `TOPOLOGY_REPO_PATH` | | Read an existing checkout instead of cloning (local development) |
| `OBSERVE_SOURCES` | `ce,ospool,pelican` | External services to poll for the versions they advertise (see [External services](#external-services)); `none` turns polling off |
| `OBSERVE_INTERVAL` | `1h` | Time between polls |
| `OBSERVE_RETENTION` | `30d` | How long census polls, and services no longer advertised, are kept |
| `OBSERVE_CE_COLLECTOR` | `collector1.opensciencegrid.org:9619,collector2.opensciencegrid.org:9619` | HTCondor-CE central collector; a comma-separated list is one highly available collector |
| `OBSERVE_OSPOOL_COLLECTOR` | `cm-1.ospool.osg-htc.org:9618,cm-2.ospool.osg-htc.org:9618` | OSPool central manager |
| `OBSERVE_PELICAN_DIRECTORS` | `https://osdf-director.osg-htc.org` | Comma-separated Pelican director URLs |
| `LIVECHECK_ENABLED` | `false` | `true` turns on live checks of the listed endpoints (see [Live checks](#live-checks)) |
| `LIVECHECK_INTERVAL` | `1h` | Time between live check runs |
| `LIVECHECK_TIMEOUT` | `5s` | Limit for each connection, TLS handshake and HTTP response |
| `LIVECHECK_CONCURRENCY` | `4` | Hosts probed at once (1 to 16); a host's ports are always probed one at a time |
| `LIVECHECK_SCOPE` | `gitops` | `gitops` probes the endpoints from the GitOps repositories; `all` adds the external endpoints |
| `EOL_ENABLED` | `true` | Keep an [endoflife.date](https://endoflife.date) catalogue and evaluate end-of-life status (see [End of life](#end-of-life)); `false` turns it off |
| `EOL_API_URL` | `https://endoflife.date/api/v1` | endoflife.date API v1 base URL |
| `EOL_REFRESH_INTERVAL` | `24h` | How often the catalogue is fetched (one request for every product); a failed fetch keeps the cached one and is retried after an hour |
| `EXTERNAL_ENABLED` | `true` | List the services in the Topology copy and the observations as [external endpoints](#external-endpoints); `false` removes them (with `removed` events) and stops |
| `EXTERNAL_INTERVAL` | `5m` | How often the worker checks whether the Topology commit or the observations changed (it reconciles only then) |

Web (`serve`) environment:

| Variable | Default | Purpose |
| --- | --- | --- |
| `DB_PATH` | `data/inventory.db` | The worker's SQLite file, opened read-only |
| `LISTEN_ADDR` | `:3000` | Address to listen on |
| `WEB_DIR` | | Directory with the UI's static export (`web/out`), for a binary built without `-tags embed_frontend`; ignored by one built with it (the image) |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` (also read by `mcp`) |

Web login and MCP over HTTP (`serve`; off unless `PUBLIC_URL` is set, see [Web login](#web-login)
and [MCP](#mcp)):

| Variable | Default | Purpose |
| --- | --- | --- |
| `PUBLIC_URL` | | https origin of the site, no path (`https://inventory.example.org`). Turns on web login and `/mcp` and makes the variables marked required below mandatory |
| `WEB_LOGIN` | `true` | With `PUBLIC_URL` set, every page and API request needs a signed-in session. `false` leaves the web UI and API to a proxy in front of the server. `true` without `PUBLIC_URL` is an error |
| `AUTH_SESSION_TTL` | `24h` | Web session lifetime from sign-in; the user signs in again after it |
| `OIDC_ISSUER` | `https://cilogon.org` | Upstream OpenID provider users sign in at |
| `OIDC_CLIENT_ID` | (required) | The site's client at that provider; its redirect URLs must include `PUBLIC_URL` + `OIDC_CALLBACK_PATH`, which web login and MCP share |
| `OIDC_CALLBACK_PATH` | `/mcp/oauth2/callback` | Path of that redirect URL. Without a login proxy in front, `/oauth2/callback` keeps the URL an oauth2-proxy client is already registered with. It may not be under `/api`, `/auth`, `/mcp` (other than the default), `/export`, `/healthz`, `/_next` or `/.well-known` |
| `OIDC_CLIENT_SECRET` | (required) | Its secret, or `OIDC_CLIENT_SECRET_FILE` naming a file that holds it |
| `OIDC_SCOPES` | `openid email org.cilogon.userinfo` | Scopes requested upstream; each must be approved for the client |
| `OIDC_ALLOWED_GROUPS` | (required) | Comma-separated groups; a user must be in one to sign in to the web UI (with web login) or authorize an MCP client. Use fully qualified COmanage names (`CO:COU:OSG-Staff:members:active`) |
| `OIDC_GROUPS_CLAIM` | `groups` | Claim holding the user's groups (ID token, else userinfo); CILogon's `isMemberOf` works too |
| `OIDC_USERNAME_CLAIM` | `eppn` | Claim used as the user's name in logs; falls back to email, then sub |
| `OIDC_ALLOWED_IDPS` | | Comma-separated identity providers (CILogon's `idp` claim, exact match); unset allows any |
| `AUTH_DB_PATH` | `data/auth.db` | SQLite file for MCP clients, tokens, web sessions and sealed signing secrets; not the inventory database |
| `AUTH_KEK_FILE` | (required) | Comma-separated key files, 32 bytes each, raw or hex (`openssl rand -hex 32`); mode 0600, 0400 or 0440. They encrypt the signing secrets in `AUTH_DB_PATH` |
| `AUTH_TRUSTED_PROXIES` | (required) | Addresses or CIDRs of every reverse proxy in front of the server (Traefik, and oauth2-proxy if used), `private` for all private ranges, or `none`. Rate limits key on the client address behind them |
| `AUTH_ACCESS_TOKEN_TTL` | `1h` | Access token lifetime |
| `AUTH_REFRESH_TOKEN_TTL` | `7d` | Refresh token lifetime, and the longest a grant lives before the user signs in again |
| `AUTH_CODE_TTL` | `10m` | Authorization code lifetime (at most 10m) |

The container image sets `DB_PATH=/data/inventory.db`, `WORK_DIR=/data/work`,
`AUTH_DB_PATH=/data/auth.db` and `HOME=/data/home`, so everything the processes write is on the
`/data` volume, the SSH `known_hosts` file included.

## Change history

The worker records what changed about each endpoint, in the same transaction as the change:

- **Syncs** record `added`, `removed`, `revived` (listed again after removal) and `changed`, with the
  sync run and commit. A change lists each differing field with its value before and after:
  `address`, `type`, `primaryImage`, `notes`, `rootChain`, `contextHash`, and `detail` and `backend`
  field by field (`backend.workloads[Deployment/web].containers[app].image`). Environment variables,
  mounted ConfigMap contents and custom resource specs are marked `redacted` without values, as the
  UI never shows them. A sync that writes the same values records nothing.
- **Scans** record, per container and component, `component_added`, `component_removed` and
  `version_changed` against the endpoint's previous scan, with the scan id. An endpoint's first scan
  records one `first_scan` event listing what it found instead of an event per component.
- **External endpoints** get the same events: `added`, `changed`, `removed` and `revived` with source
  `external` and the Topology commit, and the scan events of their `observe` scans when the
  versions they advertise change. When the service was last seen, the Topology commit and the
  advertised software (covered by the scan events) are not changes.
- **Live checks** record `check_changed` when a result's status or findings differ from the
  previous result's (before and after of each, the new and cleared findings in the summary; a new
  certificate with the same findings is not a change).
- **End of life** records `eol_changed` when an item's status (an endpoint's container OS or
  component, by name) differs from its previous evaluation, with the version, cycle and date when
  they changed too.

A first live check or evaluation of an item records nothing, so turning a feature on does not
flood the history.

In the multi-repository form a sync event has the `repo` of its endpoint, with that repository's
`commit` and `repoUrl`.

`GET /api/changes?since=&until=&endpoint=&repo=&kind=&limit=` returns the history newest first. `since`
(inclusive) and `until` (exclusive) take an RFC 3339 time, a date (`2026-12-01`) or a duration back
from now (`7d`); `endpoint` is an exact endpoint key; `kind` may be repeated or comma-separated;
`repo` keeps events about one repository's endpoints; `limit` defaults to 100 (at most 1000), and
`truncated` says whether more matched. The worker deletes
events older than `EVENT_RETENTION` once a day.

## OSG Topology

The worker also keeps a copy of [OSG Topology](https://github.com/opensciencegrid/topology), the
public registry of OSG facilities, sites, resource groups, resources and their services, downtimes,
VOs and projects. Every `TOPOLOGY_INTERVAL` it fetches the repository (a shallow clone in
`$WORK_DIR/topology`) and, when the commit changed, replaces the `topology_*` tables with what it
parses. A file that does not parse is skipped and listed in the status; a commit with no resources
never replaces the stored copy. Only what the repository publishes is kept: contacts carry their
names and Topology IDs, never email addresses.

Each service gets a host and port: the `uri_override` or `endpoint_override` in its Details when
there is one (`portSource: topology`), else the resource's FQDN and, for a few service types, their
usual port (`portSource: conventional`: CE 9619, Submit Node and Condor Collector 9618, Squid 3128,
GridFtp 2811, XRootD origin 1094, XRootD cache, CVMFS Stratum-1 and Software Repo Mirror 8000).
Inventory endpoints are linked to the resources registered on their host names (resource FQDN,
FQDN alias, or a service host).

Read API (all `GET`, read from the database, never from upstream):

| Path | Returns |
| --- | --- |
| `/api/topology/status` | Stored commit, ingest and fetch times, last error, skipped files, row counts |
| `/api/topology/search?q=&limit=` | Resources, resource groups, sites, facilities, VOs and projects matching every term |
| `/api/topology/resource?name=` | One resource by name or host: services, downtimes, contacts, linked inventory endpoints |
| `/api/topology/services?type=&vo=&facility=&site=&resourceGroup=&resource=&host=&active=&disabled=&hidden=&limit=` | Registered services |
| `/api/topology/downtimes?when=&resource=&site=&facility=&host=&limit=` | Downtimes; `when` is `current`, `future`, `upcoming` (default), `past` or `all` |
| `/api/topology/links?endpoint=&resource=` | Inventory endpoints linked to Topology resources, and those whose hosts Topology does not list |

## External services

Besides the GitOps repository, the worker records what OSG services run elsewhere advertise about
themselves, every `OBSERVE_INTERVAL`:

| Source | Queried | Recorded |
| --- | --- | --- |
| `ce` | Schedd ads in the HTCondor-CE central collector | Each CE: HTCondor-CE and HTCondor versions, OS, architecture, OSG resource, resource group, batch system |
| `ospool` | Schedd and startd ads in the OSPool central manager | Each access point: HTCondor version, OS. The execute points as a census: startds, slots and CPUs per site, resource, OS (`OpSysAndVer`, the OS jobs see, which is the pilot container's when there is one), HTCondor version, host kernel and architecture |
| `pelican` | The director's server list (`/api/v1.0/director_ui/servers`) | The director, each origin and cache: Pelican version, URL, storage type, health |

Collectors are queried anonymously (no credential is presented and the host's HTCondor
configuration is not read) with explicit projections. The latest observation of each service is
kept with when it was first and last seen and when its versions last changed; the census is kept
per poll. A source that cannot be reached is recorded as a failed poll and what it last reported
stays. The collectors listen on ports 9618 and 9619, so a network policy that allows only 22 and
443 out (as [`deploy/networkpolicy.yaml`](deploy/networkpolicy.yaml) does) leaves only `pelican`
working. `GET /api/observations?source=&service=&software=&q=&stale=1&census=0` and the MCP tool
`service_versions` read the results.

## External endpoints

OSG services that are not in the GitOps repository are listed as endpoints of origin `external`
(`origin` is `gitops` for the others) in cluster `external`, built from the stored Topology copy
and the observations, and kept in step with them: every `EXTERNAL_INTERVAL` the worker checks
whether the Topology commit or an observation source's latest poll changed, and if so reconciles
through the same writes as the GitOps sync. Each writer only removes or notes endpoints of its own
origin, so a sync never removes an external endpoint and the reconcile never a GitOps one. The
reconcile waits for the first Topology ingest when Topology is enabled.

| Role | Topology service types | Observed as | Key | Live check |
| --- | --- | --- | --- | --- |
| CE | `CE` | `htcondor-ce` (CE collector) | `external/ce/<host>` | TCP (9619) |
| Access point | `Submit Node` | `schedd` (OSPool) | `external/ap/<host>` | TCP (9618) |
| Origin | `Pelican origin`, `XRootD origin server` | `origin` (director) | `external/origin/<host>` | HTTPS on the advertised URL's port, else TCP (1094) |
| Cache | `Pelican cache`, `XRootD cache server` | `cache` (director) | `external/cache/<host>` | HTTPS on the advertised URL's port, else TCP (8000) |
| Director | | `director` | `external/director/<host>` | HTTPS |
| Collector | `Condor Collector` | | `external/collector/<host>` | TCP (9618) |
| XRootD | `XRootD component` | | `external/xrootd/<host>` | TCP (1094) |
| Squid | `Squid` | | `external/squid/<host>` | TCP (3128) |

Other service types (perfSONAR, GridFTP, SRM, execution endpoints, ...) are not listed.

- **Registered** services: a Topology service of one of these types whose resource is active and
  not disabled, and that Topology does not hide. Namespace is the Topology site, source kind the
  service type, source name the resource, source path its resource group's file (linked to the
  Topology commit in the export). Services of one role on one host (two resources, or a resource
  registered as both Pelican and XRootD origin) are one endpoint listing all of them.
- **Matching** an observation to Topology: the resource it names (a CE ad's resource, a Pelican
  server's registered name), then the service on its host registering its port, then, when it is
  the only observation of its role on the host, every service of that role there. A matched
  service Topology lists as inactive, disabled or hidden is kept, with a note.
- **Unregistered** services are observed but match nothing in Topology: namespace `unregistered`,
  source kind the role (`CE`, `Access Point`, `Pelican origin`, `Pelican cache`,
  `Pelican director`), source path `observe:<source>`. An observation the latest successful poll
  of its source missed is kept for a day before its endpoint is removed.
- **Ports**: the port the service advertises (CE and schedd address, Pelican URL); for one never
  observed, Topology's port or the service type's conventional one. The key carries `:<port>` only
  when several observations of a role share a host (several origins on one machine), so a service
  keeps its key when it is first observed or registered.
- **Versions**: what a service advertises (`htcondor-ce`, `htcondor`, `pelican`) is recorded as a
  scan with model `observe`, written when it changes; the evidence names the ad attribute
  (`HTCondorCEVersion`, `CondorVersion`) or the director's field, with high confidence. So
  `htcondor-ce<25`, software versions and the change history cover them. The image scanner never
  picks them (they have no image); the coverage header counts one with advertised versions as
  scanned and one without as not scannable, and `external` counts them all.
- **Detail**: `detail.topology` lists the Topology services behind the endpoint and
  `detail.observed` the latest observation (source, service, name, OS, architecture, software,
  stable attributes such as URLs and resource names, first and last seen).
- **End of life**: the OS a service reports (`AlmaLinux9`) is evaluated as an `os` item and each
  advertised version as a component (HTCondor, HTCondor-CE and Pelican have no endoflife.date
  lifecycle and stay `unknown`).
- External endpoints are not loaded into Dependency-Track.

`GET /api/inventory?origin=external` (or `gitops`) filters by origin; `/api/status` reports the
last reconcile under `external`. `/api/changes`, `/api/checks`, `/api/eol` and
`/api/topology/links` take an external endpoint's key like any other.

## Live checks

With `LIVECHECK_ENABLED=true`, the worker probes what each listed endpoint exposes, every
`LIVECHECK_INTERVAL`, and keeps the latest result per endpoint and host:port. External
endpoints are other sites' hosts and are probed only with `LIVECHECK_SCOPE=all`; with the default
`gitops`, their stored results are removed.

- **DNS**: A, AAAA and CNAME of the endpoint's host. Only publicly routable addresses are
  contacted; a host that resolves only to private ones is reported as `not_public`.
- **TCP** connect to each TCP port of LoadBalancer Services and host-network pods, 443 for
  Ingresses with TLS and IngressRouteTCPs, 80 for plain-HTTP Ingresses.
- **TLS** where the port is recognizably TLS (443, 8443, 636, names such as `https`,
  `pelican`, `ldaps`): negotiated version and cipher, the certificate's subject, SANs, issuer
  and expiry, whether the chain verifies against the system roots and covers the host name, and
  whether a TLS 1.0 or TLS 1.1 handshake is accepted.
- **HTTP** `GET /` on HTTP(S) ports: status, the redirect target (redirects to another host,
  port or scheme are not followed), `Server`/`X-Powered-By`-style headers and HSTS. No body is
  read and no credentials are sent; the User-Agent starts with `osg-inventory-livecheck`.

Other ports (SSH, HTCondor, rsync, databases) get a TCP connect only; external endpoints are probed
by role (see [External endpoints](#external-endpoints)). Endpoints sharing a
host and port are probed once per run. Findings are derived when read: `cert_expired`,
`cert_expiring`, `cert_untrusted`, `cert_name_mismatch`, `legacy_tls`, `old_tls`,
`version_header`, `plain_http` (HTTP that does not redirect to HTTPS),
`redirect_to_http` (HTTPS that redirects to plain HTTP),
`unreachable`, `dns_error`, `not_public`, `tls_error`, `http_error`.

Read them at `GET /api/checks?finding=&status=&endpoint=&days=` (`finding=any` keeps checks with
a finding; `days` is the `cert_expiring` window, default 30) or with the MCP tool
`exposure_checks`. Results of a run stay stored when live checks are turned off.

The example [`deploy/networkpolicy.yaml`](deploy/networkpolicy.yaml) lets the pod reach only
ports 22 and 443; widen its egress rule before enabling live checks, or the other ports show as
`unreachable`.

## End of life

The worker caches the [endoflife.date](https://endoflife.date) catalogue (API v1, `/products/full`,
one request a day) in the database and, every 10 minutes when scans, SBOMs, the catalogue or the
date changed, works out the end-of-life status of each scanned image's operating system and of
each software component, and of the operating system and versions external endpoints report. `GET /api/eol` and the MCP tool `eol_report` read the result; neither
calls endoflife.date. A status is `eol`, `approaching` (end of life within 180 days), `supported`,
`distro-supported` or `unknown`, with the basis it comes from and a sentence explaining it:

| Basis | When | Status from |
| --- | --- | --- |
| `distro` | The component is a distribution package (rpm, deb, apk in the image's SBOM) built by the image's distribution (rpm `Vendor` of RHEL, AlmaLinux, Rocky, CentOS, Oracle, Fedora, Amazon, SUSE; deb and apk of Debian, Ubuntu, Alpine) | The distribution release: openssl 1.1.1 from RHEL 8 is `distro-supported` until RHEL 8's end of life, not end-of-life with upstream 1.1.1. Each image's OS row (`kind: os`) has this basis too |
| `distro-module` | A RHEL AppStream module package (syft's `modularityLabel`) | `unknown` unless the distribution release has ended: module streams have shorter lifecycles endoflife.date does not list; the reason gives upstream's status |
| `third-party` | A distribution package the distribution did not build: EPEL (`Vendor: Fedora Project` in a RHEL-family image), the OSG repository (`Koji`), vendor repositories (nginx.org, Docker, PGDG, recognised in deb versions) | Upstream's lifecycle |
| `upstream` | Not a distribution package, or a different version than the distribution's (built from source, language packages, static binaries) | The upstream product's release cycle for that version |
| `none` | No endoflife.date product | `unknown` |

A component maps to a product only by exact name, alias, the product's purl identifiers or the
table in [`internal/eol/products.json`](internal/eol/products.json); it needs a trusted version
(not unverified or low-confidence) for an upstream verdict. Scans record the OS release and each
distribution package's vendor, maintainer and module from syft; images catalogued before that
get their OS from release packages (`redhat-release`, `alpine-release`, Debian's `base-files`) and
rpm-backed components stay `unknown` until the image's SBOM is refreshed (`RESCAN_AFTER`).
Ubuntu's `main`/`universe` split and Alpine's `main`/`community` split are not in the SBOM, so
their packages count as the distribution's.

`GET /api/eol?status=eol,approaching&basis=&kind=os|component&endpoint=<key>&name=&limit=`
returns the catalogue's state, counts per status, groups per product release with the number of
endpoints, and the items (end-of-life first).

## Backups

A lost database can be rebuilt from git, the registries and the model, but a full rescan takes one
`SCAN_INTERVAL` per endpoint, and the history (when an endpoint appeared or went away) is gone. With
`BACKUP_S3_URL` set, the worker uploads a snapshot every `BACKUP_INTERVAL`, once a sync has finished:

| Object | Contents |
| --- | --- |
| `latest/inventory.db.gz` | The SQLite database: a consistent copy that opens on its own (no `-wal` or `-shm` file) |
| `latest/inventory.json.gz` | The whole inventory as the JSON export gives it |
| `latest/manifest.json` | Time, commit, schema version, and the size and SHA-256 of the two files |
| `daily/YYYY-MM-DD/` | The same three files, from the last snapshot of that day (UTC) |

Nothing deletes `daily/`: give the bucket a lifecycle rule that expires it. Put the bucket somewhere
the inventory does not cover (not on tiger, so not Harbor's S3 either), and keep it private: a
snapshot lists the software versions of internet-facing services. `/status` shows when the last
snapshot was uploaded and the last error.

Read the inventory while the site is down:

```bash
aws s3 cp --endpoint-url https://HOST s3://BUCKET/PREFIX/latest/inventory.json.gz - | gunzip \
  | jq -r '.endpoints[] | "\(.address)\t\([.software[] | "\(.name) \(.version // "?")"] | join(", "))"'
```

or download `latest/inventory.db.gz`, gunzip it and point `osg-inventory mcp --db` at it.

Restore: stop the worker, write the gunzipped `latest/inventory.db.gz` to `DB_PATH` (removing any
`DB_PATH-wal` and `DB_PATH-shm` beside it), and start it again. The worker picks up where the
snapshot left off: the next sync brings the endpoints up to date, and scans older than
`RESCAN_AFTER` are redone.

## Web login

With `PUBLIC_URL` and the `OIDC_*` and `AUTH_*` settings, `serve` signs browser users in itself:
every page, `/api/*` and `/export` need a signed-in session, and oauth2-proxy in front is optional.
A browser without a session is sent to `/auth/login`, which signs in at CILogon and returns to the
page; an API or export request without one gets 401. The user must be in one of
`OIDC_ALLOWED_GROUPS` (and sign in through one of `OIDC_ALLOWED_IDPS`, when set); otherwise the
login ends on a 403 page. The check is repeated on every request.

Only these paths answer without a session: `/healthz`, `/mcp` (bearer tokens), the
authorization server's endpoints under `/mcp/oauth2/`, the upstream callback
(`OIDC_CALLBACK_PATH`), the `/.well-known/oauth-*` metadata documents, `/auth/login` and
`/auth/logout`.

Web login and MCP use the same CILogon client and the same redirect URL,
`PUBLIC_URL/mcp/oauth2/callback` by default. A deployment that replaces oauth2-proxy with web
login can set `OIDC_CALLBACK_PATH=/oauth2/callback` and keep the proxy's client and redirect URL
unchanged. A session lasts `AUTH_SESSION_TTL` (default 24h) from sign-in,
in a `__Host-` cookie (Secure, HttpOnly, SameSite=Lax); the server keeps only a hash of its ID in
`AUTH_DB_PATH`. The header of every page shows the signed-in user and a Sign out button, which
ends the session on the server. Session cookies do not authorize `/mcp`, and MCP access tokens
do not authorize the web UI or API.

`WEB_LOGIN=false` turns web login off and leaves the web UI and API open to whatever reaches the
server: put an authenticating proxy (oauth2-proxy) in front. `serve` logs a warning at startup
whenever web login is off.

## MCP

The inventory is also an MCP server with read-only tools:

- `search_inventory` (the search box, same query language and the same three groups, with an
  `origin` filter), `get_endpoint` (one endpoint with each version's evidence; an external one
  with its Topology services and latest observation), `software_versions` (every version of one
  product and where it runs, each with its origin) and `inventory_status` (sync, render and scan
  health). All of them cover [external endpoints](#external-endpoints).
- `recent_changes`: the [change history](#change-history).
- `exposure_checks`: the latest [live checks](#live-checks).
- `eol_report`: [end-of-life status](#end-of-life).
- `service_versions`: what [external OSG services](#external-services) advertise.
- `topology_search`, `get_topology_resource`, `topology_services` (by service type, VO, site, ...),
  `topology_downtimes`, `topology_links` (which inventory endpoints Topology registers, and which
  it does not) and `topology_status`: the stored [OSG Topology](#osg-topology) copy.

Every list result stays under about 40,000 characters of JSON. The list tools take `limit` (at
most 200) and `offset`: a result that leaves rows out has `truncated`, `nextOffset` and a `note`
saying how many matched; summary fields (counts, totals, facets) always cover every match.
`exposure_checks` keeps of each check's result only what its findings rest on, unless called with
`detail: true`.

Tool results go to whichever model the MCP client uses, and the inventory is a list of
internet-facing software versions, so pick the client accordingly.

### Local (stdio)

`osg-inventory mcp` opens a database read-only. The database is `--db`, else `DB_PATH`, else
`data/inventory.db`: the file a local worker writes, or a backup snapshot. A live database is in
WAL mode, so SQLite creates its `-wal`/`-shm` files beside it and the directory must be writable;
a snapshot has no such need.

```bash
make build
claude mcp add osg-inventory -- /path/to/osg-inventory/bin/osg-inventory mcp --db /path/to/inventory.db
```

With `docker compose`, the database is in the `data` volume; run the server in the container:
`claude mcp add osg-inventory -- docker compose -f /path/to/osg-inventory/compose.yaml exec -T web osg-inventory mcp`.

### Remote (HTTP)

With `PUBLIC_URL` set, `serve` also answers MCP at `PUBLIC_URL/mcp` and is the OAuth 2.1
authorization server for it (metadata discovery, dynamic client registration, PKCE). Users sign
in through CILogon (`OIDC_*`) and must be in one of `OIDC_ALLOWED_GROUPS`; the check is repeated
on every request and refresh, so removing someone from the group ends their access within
`AUTH_REFRESH_TOKEN_TTL`. The authorization server's endpoints are under `/mcp/oauth2/`
(clear of oauth2-proxy's `/oauth2/`), and `PUBLIC_URL` + `OIDC_CALLBACK_PATH` (default
`/mcp/oauth2/callback`) must be a redirect URL of the CILogon client (the same one web login
uses). `AUTH_KEK_FILE` and `AUTH_TRUSTED_PROXIES` are required once `PUBLIC_URL` is
set: `serve` refuses to start without them.

```bash
claude mcp add --transport http osg-inventory https://HOST/mcp
```

The client opens a browser for the CILogon login and a consent page, then keeps a refresh token.

Never set `OIDC_ALLOWED_GROUPS` to a group every CILogon account can join: with web login on, it
is the only check on the web UI. Behind oauth2-proxy,
`/mcp`, the `/mcp/oauth2/` endpoints and the metadata documents must skip the proxy's login
(anchored `skip_auth_routes` in
[`deploy/oauth2-proxy-helmrelease.yaml`](deploy/oauth2-proxy-helmrelease.yaml)): the inventory
checks those requests itself.

Rotate the token-signing secret (tokens signed with the previous one stay valid until they
expire), then restart `serve`:

```bash
osg-inventory auth rotate-secret      # same environment as serve
kubectl -n NAMESPACE exec deploy/osg-inventory -c web -- osg-inventory auth rotate-secret
```

## Local development

Go (the version in `go.mod`) and, for the UI, Node.js 24. `make help` lists the targets.

```bash
make build test lint            # bin/osg-inventory (no UI), go test -race, gofmt/vet/golangci-lint/eslint
```

Sync a local checkout into `data/inventory.db` without scanning:

```bash
make dev-worker REPO_PATH=~/git/tiger-osg-config
```

Then, in two more terminals, the API and the UI with hot reload on http://localhost:3000:

```bash
make dev                        # osg-inventory serve on :8080 (serve's default :3000 is next dev's)
make frontend-install dev-frontend   # next dev, forwarding /api and /export to :8080
```

`next dev` forwards to `OSG_INVENTORY_BACKEND` (default `http://localhost:8080`). Add `NRP_API_KEY`
and `NRP_MODEL` to the worker's environment to turn scanning on.

One binary with the UI inside, as the image ships it:

```bash
make build-prod                 # web/out -> internal/server/webui/dist, go build -tags embed_frontend
bin/osg-inventory serve         # everything on :3000
```

`internal/server/webui/dist` holds only `.keep` in git; `make clean-frontend` restores that.
A binary built with the tag but without the export compiles and serves no UI, so
`make test-embedded` (CI runs [`.github/scripts/embedded-assets-tests.sh`](.github/scripts/embedded-assets-tests.sh))
checks that the pages and `_next/static` assets are served from the embedded copy. In `web/`,
`npm run mock` serves the export with canned API responses (see `web/scripts/mock-server.mjs`).

`make e2e` builds that binary, writes synthetic fixture databases
(`go run ./internal/dbtest/cmd/fixturedb`, example.org hosts, no network) and opens every page in
Chromium with Playwright (`web/e2e`) at desktop and phone width, light and dark, against a full
database, one with only a GitOps sync, and none. A page fails on a JavaScript or console error, a
horizontal overflow, or a loading state that never ends; full-page screenshots go to
`web/e2e-shots`. CI runs it in [`.github/workflows/e2e.yml`](.github/workflows/e2e.yml).

## Run locally with Docker

`compose.yaml` runs the same image as production: the website on
http://localhost:3000 and the worker, which reads a local checkout of the GitOps repo
(read-only) and keeps its SQLite database in a named Docker volume.

```bash
cp .env.example .env
```

Put `NRP_API_KEY` and `NRP_MODEL` in `.env` to turn scanning on; leave them empty to
only sync and render. Then:

```bash
docker compose up --build
```

The worker inventories `../tiger-osg-config` by default. Point it somewhere else with
`GITOPS_REPO=/path/to/checkout docker compose up`, and change the web port with
`WEB_PORT`. The entry points come from `./config/inventory.yaml`, mounted live, so edits
there apply on the worker's next sync.

Run the test suite inside a container (Go tests, plus lint, type check and build of the UI):

```bash
docker compose --profile test run --rm test
```

Start over with an empty database:

```bash
docker compose down --volumes
```

## Deployment

Example manifests for tiger are in [`deploy/`](deploy/). They run one pod (web +
worker, `strategy: Recreate`) on a ReadWriteOnce volume, behind oauth2-proxy with CILogon.
The access group, hostname and namespace are left as `CHANGE-ME`: the inventory lists
software versions of internet-facing services, so it must never ship open to every
CILogon account. [`deploy/sealed-secrets.README.md`](deploy/sealed-secrets.README.md)
lists the secrets to create. [`deploy/networkpolicy.yaml`](deploy/networkpolicy.yaml) fits a
namespace that denies all traffic by default, as osgdev does: only the login proxy may reach the
pod, and the pod may reach public addresses on ports 22 and 443 (GitHub, the NRP LLM API,
registries, chart repositories, CILogon), plus OSG's Harbor and its S3 storage, which run on tiger
itself. MCP over HTTP is commented out in `deployment.yaml` and `oauth2-proxy-helmrelease.yaml`;
turn both on together. That block sets `WEB_LOGIN=false`, so the web UI stays behind oauth2-proxy
alone; without it the inventory signs users in itself as well (see [Web login](#web-login)).
These manifests run in tiger's `osgdev` namespace at https://osg-inventory.osgdev.chtc.io
(tiger-osg-config, `manifests/development/osg-inventory/`).

The image runs as uid/gid 1000, which owns the files of volumes written by earlier releases, so a
new release takes over the existing volume and database in place.

### Container image

[`.github/workflows/container.yml`](.github/workflows/container.yml) vets, lints and race-tests the
Go code, lints, type-checks and builds the UI, runs the test suite in the image's `test` target,
then publishes a linux/amd64 image of `main` to `ghcr.io/djw8605/osg-inventory`. The package is public, so
tiger pulls it without a pull secret. The image is Alpine with the binary, CA certificates, tzdata
and git.

| Event | Tags |
|---|---|
| GitHub Release `vX.Y.Z` published | `X.Y.Z`, `X.Y`, `latest` (linux/amd64 and linux/arm64) |
| GitHub prerelease `vX.Y.Z-rc.N` published | `X.Y.Z-rc.N` only |
| push to `main` | `main`, `main-<UTC YYYYMMDDHHmmss>` (for Flux image automation), `sha-<short>` |
| pull request | built and tested, not published |

### Releases

Release with a GitHub Release, not by pushing a tag:

```bash
gh release create v0.3.0 --target <commit on main> --generate-notes
```

[`.github/workflows/release.yml`](.github/workflows/release.yml) then builds that commit and
publishes the image above (with build provenance and an SBOM) and attaches
`osg-inventory_X.Y.Z_<os>_<arch>.tar.gz` for linux and darwin on amd64 and arm64 (the binary with
the web UI embedded, plus this README) and `SHA256SUMS` to the release. The tarballs have GitHub
build attestations: `gh attestation verify osg-inventory_X.Y.Z_linux_amd64.tar.gz --repo <owner>/osg-inventory`.
`osg-inventory version` prints the version and commit a binary was built from. Then set the new
tag on both containers in `deploy/deployment.yaml` in tiger-osg-config.
