# OSG Inventory — Design

Date: 2026-11-19
Status: draft, awaiting approval

## Intent

OSG runs a lot of internet-facing services across several Kubernetes clusters,
all managed by Flux from one GitOps repo (`opensciencegrid/tiger-osg-config`,
local clone at `~/git/tiger-osg-config`). Nobody has a single view of what is
exposed and what software is behind it.

The primary audience is the **security team**. When a CVE lands (for example in
Tomcat 9.0.x or Pelican 7.x) their question is "where are we running that, at
which version?" They care about the software that matters for the service —
the Tomcat version for a Tomcat app, the nginx version for a static nginx site —
not every OS package (openssl, gzip, tar) in the image.

OSG Inventory is a small website that:

1. Periodically renders a configured set of Flux entry points in the GitOps repo
   the same way Flux does, and lists every externally reachable endpoint across
   all clusters and namespaces.
2. Slowly works through those endpoints, using NRP-hosted open-weight LLMs plus
   static inspection of the container images and the rendered manifests, to
   produce a short summary of each service and a structured list of its
   important software and versions.
3. Lets the security team search by software name and version constraint.

## Goals

- One table, one row per external endpoint, across every configured cluster and
  namespace.
- Columns: endpoint type, external address, primary container image, AI summary
  of the service, AI-selected important software with versions.
- Clicking a row expands it to show full details (see Web UI).
- Search across all rows by software and version, e.g. `tomcat<9.0.90`.
- Stays current without human effort: re-render when the repo changes, rescan
  endpoints when their image or manifests change, and periodically refresh
  everything else.
- Runs on the tiger cluster, deployed through tiger-osg-config, behind a login.

## Non-goals

- **No CVE matching.** The site tells you what is running; the security team
  matches it against advisories using the version search.
- **No change history or export** in v1. (Considered and deliberately not
  chosen; the data model should not make them hard to add later.)
- **No live cluster access.** Git is the source of truth. The app never talks to
  a Kubernetes API server and never probes the external endpoints.
- **No running of images.** Images are pulled and read, never executed.
- **Internal-only exposure is out of scope:** ClusterIP and NodePort services
  are not listed. (hostNetwork and hostPort workloads **are** in scope; see
  "host" endpoints.)
- **No full package listing in the UI.** The SBOM is stored for the scanner's
  use, not displayed.
- **No second repo.** tiger-cluster-config is not cloned; what it would have
  provided comes from the entry-point config instead.

## Anti-goals (would be a failure even if it "works")

- The inventory is reachable without authentication, or by anyone with a
  CILogon account. It is a map of internet-facing software versions.
- Rows drown in base-OS package noise, so the important software is hard to find.
- The AI states a version it has no evidence for. Every component carries the
  evidence it came from. If there is no evidence, the version is `unknown`,
  not a guess.
- Endpoints silently disappear because a root or chart failed to render. Every
  failure is visible.
- The scanner hammers the NRP LLM service or the image registries.
- A broken scan or a broken render takes the website down.

## Constraints

- **Next.js** for the website.
- **SQLite** for storage, as a single file on a ReadWriteOnce PVC.
- **tiger-osg-config is private.** It is cloned over SSH with a deploy key.
- **Rendering must mirror Flux:** `kustomize build --load-restrictor
  LoadRestrictionsNone` for each root. A plain `kubectl kustomize` fails on
  several roots without that flag. Some roots use deprecated `bases:` and
  `vars:`, which kustomize v5.6 still accepts. The repo does not use Flux
  `postBuild` substitution, so there is no need to implement it.
- **HelmReleases do not render with kustomize alone.** About 45 HelmReleases
  matter: pelican-cache ×12, jupyterhub ×4, harbor, oauth2-proxy and others.
  They must go through `helm template`. Several reference HelmRepositories that
  are defined outside tiger-osg-config (in CHTC/tiger-cluster-config). Their
  URLs must come from config.
- **NRP LLM API:** OpenAI-compatible at `https://ellm.nrp-nautilus.io/v1`,
  served by LiteLLM, with a bearer token. The model catalog rotates. Models
  observed in use recently: `qwen3`, `gpt-oss`, `glm-5`, `kimi`, `minimax-m2`,
  `deepseek-v4-flash`. The model name is configuration, never hard-coded.
- **Deployment target:** tiger cluster, Traefik ingress, oauth2-proxy with
  CILogon (the pattern already used in the repo), and SealedSecrets for all
  secrets.

### What the repos look like today (recon, 2026-11-19)

- **Roots.** tiger-osg-config roots follow `manifests/<cluster>/<namespace>/`,
  about 56 of them. All render except `path-tacc/osgdev`, whose
  kustomization is empty.
  - `manifests/base`, `manifests/production` and `manifests/development` are
    shared sources that roots point at, sometimes via symlink: `tiger/osg →
    ../production`, `tiger/osgdev → ../development`, `river/osg-prod →
    production`.
- **Who applies the tiger roots.** The Flux Kustomizations that apply the tiger
  roots live in a different repo, **CHTC/tiger-cluster-config**:
  - Its tenants point at `manifests/production` (namespace osg) and
    `manifests/tiger/{osdf,jupyter,uwdf,gracc,nautilus,path-tacc,glidein-manager,gfactory,jlab}-*`.
  - It also defines the HelmRepositories that several releases need:
    `jupyterhub`, `harbor`, `harbor-osg`, `harbor-osg-htc`, `harbor-pelican` and
    others.
  - Other clusters (river, tempest, path-*) run their own Flux, configured
    outside both repos. path-sdsc is the exception: its bootstrap is in
    tiger-osg-config.
- **Remote hops.** Some tiger roots contain Flux `Kustomization` objects and
  HelmReleases with `spec.kubeConfig` that deploy to other clusters. For
  example, `tiger/nautilus-prod` deploys `manifests/nautilus/osg-services` to
  Nautilus namespace `osg-services`, and 8 pelican-cache HelmReleases with
  `hostNetwork: true` go to Nautilus. The kubeconfig secret names identify the
  target cluster: `osg-services-nautilus-kubeconfig`, `geddes-kubeconfig`,
  `path-tacc-kubeconfig`.
- **Exposure, counted across all roots:**
  - 99 `Ingress` objects (93 traefik, 3 haproxy, 3 with no class) and 16
    Traefik `IngressRoute`/`IngressRouteTCP`.
  - 127 `Service`s of type LoadBalancer. 113 have an
    `external-dns.alpha.kubernetes.io/hostname` annotation; the rest have only
    a MetalLB IP or pool annotation.
  - About 50 internet-facing Pelican/XRootD servers with **no Service at all**,
    exposed through `hostNetwork` (42 on Nautilus osg-services, 8
    pelican-cache HelmReleases) or `hostPort` (5). Their hostname appears in a
    cert-manager `Certificate`'s `dnsNames`, in `PELICAN_SERVER_HOSTNAME` env,
    or in the HelmRelease's `values.serverHostname`.
  - Three geddes Pelican Deployments have their Services deleted and are not
    hostNetwork. How they are exposed is not visible in git.
- **Operator-managed backends.** Some public endpoints point at Services that
  an operator creates:
  - gracc.opensciencegrid.org → OpenSearchCluster `prod1`.
  - elastic.osg.chtc.io and elastic-adstash.osg.chtc.io → ECK `Elasticsearch`
    and `Kibana`.
  - Crunchy `PostgresCluster` resources work the same way.
  - The custom resource states the version, but there is no workload in git.
- **Image tags.** Many images use moving tags (`3.6-release`, `latest`), so a
  tag alone does not identify what is deployed.
- **Traefik on tiger** is one copy per namespace. Each copy is namespace-scoped
  and has its own LoadBalancer IP.

## Approaches considered

**A. Web and worker as two processes in one pod, sharing one SQLite file —
CHOSEN.** One image with two entrypoints: the Next.js server (read-only DB
access) and a TypeScript worker that is the only writer. The worker does the
slow, failure-prone work: git, kustomize, helm, registry pulls, syft and LLM
calls. SQLite in WAL mode handles one writer with concurrent readers. A crashed
or hung scan never affects the site. Chosen because it keeps SQLite simple and
isolates failures.

**B. Everything inside the Next.js server process,** using background timers.
This has the fewest moving parts. It was rejected because long helm/syft runs
and LLM calls would share fate with the UI, and a second web replica would
duplicate the scanner.

**C. Next.js plus Kubernetes CronJobs for render and scan.** This gives
Kubernetes-native scheduling. It was rejected because CronJob pods would have
to land on the PVC's node, and SQLite over network storage risks corruption.
It really wants Postgres, which works against the "simple SQLite" requirement.

**Source of truth, also decided:** a configurable list of entry points. Two
alternatives were rejected:
- Walking every directory in the repo, because it lists dead roots and cannot
  see Helm repos defined elsewhere.
- Cloning tiger-cluster-config as well, because it needs a second deploy key
  and still doesn't cover clusters with their own Flux.

## Design

### Components

- **web**: Next.js (App Router, TypeScript). It serves the table, row details,
  search and `/status`, and opens the DB read-only. It has no login of its own;
  oauth2-proxy sits in front.
- **worker**: Node + TypeScript, in the same repo and image, started with a
  different command. It runs two independent loops, **sync** and **scan**, and
  is the only process that writes to the DB.
- **Shared code**: DB schema and types, the config loader, the endpoint model,
  and the version parsing and comparison used by search.
- **Tools baked into the image**: `git` and `openssh-client`, `kustomize`
  (standalone, v5.x), `helm` (v3), `syft`, and one of `crane` or `skopeo` for
  pulling images into a local OCI layout.

### Entry-point config

One YAML file, path set by `INVENTORY_CONFIG`. In the cluster it is a ConfigMap
kept in tiger-osg-config, so changing what is inventoried is a git change.

```yaml
repo:
  url: ssh://git@github.com/opensciencegrid/tiger-osg-config.git
  branch: master

# Each entry point is one Flux root: what Flux applies, where.
entrypoints:
  - { cluster: tiger,    namespace: osg,          path: manifests/production }
  - { cluster: tiger,    namespace: osgdev,       path: manifests/development }
  - { cluster: tiger,    namespace: osdf-prod,    path: manifests/tiger/osdf-prod }
  - { cluster: tiger,    namespace: nautilus-prod, path: manifests/tiger/nautilus-prod }
  - { cluster: river,    namespace: osg-prod,     path: manifests/river/production }
  # ...
  # optional per entry: enabled: false, note: "why"

# Flux kubeConfig secret name -> cluster label, used when following remote hops.
kubeconfigs:
  osg-services-nautilus-kubeconfig: nautilus
  nautilus-kubeconfig: nautilus
  geddes-kubeconfig: geddes
  path-tacc-kubeconfig: path-tacc
  # the per-namespace *-nautilus-kubeconfig secrets also map to nautilus

# HelmRepositories defined outside the repo (e.g. in CHTC/tiger-cluster-config).
# Looked up by name, then namespace (empty namespace = matches any).
helmRepositories:
  - { name: jupyterhub,     url: https://jupyterhub.github.io/helm-chart/ }
  - { name: harbor,         url: https://helm.goharbor.io }
  - { name: harbor-osg,     url: oci://hub.opensciencegrid.org/opensciencegrid }
  - { name: harbor-osg-htc, url: oci://hub.opensciencegrid.org/osg-htc }
  - { name: harbor-pelican, url: oci://hub.opensciencegrid.org/pelican_platform }
  - { name: dex-k8s-authenticator, url: https://charts.sagikazarmark.dev }
  # ...
```

- The worker re-reads the file at the start of each sync. A config change
  triggers a sync even if the repo commit has not changed.
- A helper command (`npm run seed-config -- <repo-path>`) writes a starting
  `entrypoints` list by walking `manifests/<cluster>/<namespace>/` and
  de-duplicating symlinks. A human then prunes it.
  - The shipped default config is that seed for tiger-osg-config as of
    2026-11-19.
  - The tiger entries match the paths CHTC/tiger-cluster-config actually
    applies.
  - `helmRepositories` is copied from tiger-cluster-config.

### Sync loop (render the repo and extract endpoints)

Runs every `SYNC_INTERVAL` (default 10 min).

1. `git fetch` and reset to `origin/<branch>`. If both the HEAD commit and the
   config hash are unchanged since the last successful sync, stop.
2. **Render each enabled entry point** with `kustomize build --load-restrictor
   LoadRestrictionsNone <path>`. Objects are labeled with the entry point's
   `cluster`. Their namespace is the object's own `metadata.namespace`,
   otherwise the entry point's `namespace`. A failure is recorded as a render
   error and the sync continues with the other entry points.
3. **Follow Flux hops found in the output,** as Flux itself would.
   - A Flux `Kustomization` with `spec.path` (sourceRef'd to this repo) becomes
     an additional root:
     - Its cluster is `kubeconfigs[spec.kubeConfig.secretRef.name]` if it has a
       kubeConfig, else the parent's cluster.
     - Its namespace is `spec.targetNamespace`, else the parent's namespace.
   - Roots are de-duplicated on (cluster, namespace, resolved real path), so
     listing a path that is also reached by a hop is harmless.
   - An unmapped kubeconfig secret name is a render error that names the
     missing mapping. The objects are still rendered with cluster
     `unknown:<secret-name>`.
   - Sources that are not this repo are recorded as "not followed".
4. **Render HelmReleases** found in any root's output:
   - Find the chart source: `spec.chart.spec.sourceRef` → a `HelmRepository`
     from the rendered output (matched by name and namespace), otherwise from
     config `helmRepositories`. `spec.chartRef` → an `OCIRepository` the same
     way.
   - Run `helm template <release> <chart> --version <ver> --namespace <ns>`
     with the inline `spec.values`.
   - Apply `spec.valuesFrom` ConfigMaps present in the render. `valuesFrom`
     Secrets are skipped and noted on the endpoint.
   - Apply `spec.postRenderers` kustomize patches if practical. Otherwise note
     that they were skipped.
   - Cluster and namespace follow `spec.kubeConfig` and `spec.targetNamespace`
     with the same rules as step 3.
   - Cache charts on disk by repo, chart and version.
   - An unresolvable source or a template failure is a render error and is not
     fatal.
5. **Extract endpoints.** Each endpoint has a stable key:
   `cluster/namespace/kind/name[/host]`.
   - `Ingress` (networking.k8s.io/v1): one endpoint per (Ingress, host).
     - Type `http`.
     - Address `https://<host>` if a TLS block covers the host, else
       `http://<host>`.
     - Paths and backend services come from that host's rules, plus
       `defaultBackend`.
   - Traefik `IngressRoute` (traefik.io or traefik.containo.us): one endpoint
     per (IngressRoute, `Host(...)` value in its match rules).
     - Type `http`. Backends are the services in its routes.
     - `IngressRouteTCP` with `HostSNI(...)` becomes type `tcp` the same way.
   - `Service` with `type: LoadBalancer`: one endpoint per Service.
     - Type `loadbalancer`.
     - Address comes from the external-dns hostname annotation (it may be a
       comma-separated list). Otherwise the MetalLB `loadBalancerIPs`
       annotation or `spec.loadBalancerIP`. Otherwise `(dynamic IP)`.
     - All ports with their protocol are recorded.
   - **`host` endpoints**: one per workload (Deployment, StatefulSet,
     DaemonSet) whose pod template has `hostNetwork: true` or any container
     `hostPort`.
     - Ports are the container ports (for hostNetwork) or the hostPorts.
     - The address is inferred, using the first source that yields an FQDN:
       1. `dnsNames` of a cert-manager `Certificate` whose `secretName` is
          mounted by the pod.
       2. Env vars whose name ends in `HOSTNAME` or `_HOST` and whose value
          looks like an FQDN (e.g. `PELICAN_SERVER_HOSTNAME`).
       3. A `nodeSelector`/affinity `kubernetes.io/hostname` value that is an
          FQDN.
     - If none of those work, the address is `(unknown host)`.
     - The UI marks every host-endpoint address as inferred and shows which
       source it came from.
   - Workloads already reachable through an Ingress or LoadBalancer endpoint
     still get a `host` endpoint if they also use hostNetwork or hostPort,
     because that is a separate exposure.
6. **Resolve backends** for http, tcp and loadbalancer endpoints.
   - Map Service → selector → workloads in the same root whose pod template
     labels match.
     - The **primary container** is the one that exposes the Service's
       `targetPort`, matched by number or by port name. If none matches, use
       the first container. All other containers are recorded as sidecars.
   - **Operator adapters:** if no workload matches, try the known operator
     custom resources in the same namespace whose generated Service names or
     labels match:
     - `OpenSearchCluster` (opensearch.opster.io)
     - `Elasticsearch` and `Kibana` (ECK, k8s.elastic.co)
     - `PostgresCluster` (Crunchy, postgres-operator.crunchydata.com)

     Each adapter turns the custom resource into a pseudo-workload: its image
     (from the spec's `image`, or the operator's default image for the stated
     `version`) and the version itself. That gives the scanner an image to
     inspect and strong evidence for the version. Adding an adapter is a small,
     self-contained module.
   - Services that are still unresolved (no selector, `ExternalName`, no match)
     are listed with an "unresolved backend" note and are not scanned.
7. **Upsert endpoints.**
   - Endpoints no longer present get `removed_at` set and drop out of the main
     view.
   - Compute a `context_hash` per endpoint over the rendered objects that matter
     for it: the ingress, route or service, the backing workload or custom
     resource spec, mounted ConfigMaps, and Certificates. A changed hash marks
     the endpoint for rescan.

### Scan loop (understand what each endpoint runs)

Runs every `SCAN_INTERVAL` (default 5 min) and processes **one endpoint per
tick**. Queue priority:

1. Never scanned.
2. `context_hash` changed, or an image digest changed, since the last scan.
3. Last successful scan older than `RESCAN_AFTER` (default 7 days), oldest
   first.
4. Failed scans retry with backoff (1 h, then 6 h, then 24 h).

With about 300 endpoints at 5 minutes each, the first full pass takes roughly a
day. That is acceptable, and the interval is configurable.

For the chosen endpoint:

1. **Resolve each container image tag to a digest** using the registry API.
   This is anonymous by default. Optional pull credentials come from a mounted
   docker config (`REGISTRY_AUTH`) for private projects, for example on
   hub.opensciencegrid.org.
2. **Pull and inspect, never run.** Pull the image once into a temporary local
   OCI layout using crane or skopeo, then:
   - Read the image config: entrypoint, cmd, env, labels, exposed ports and
     working directory.
   - Run `syft` on the local layout to produce the SBOM. Store a compact form
     (name, version, type, location) in `sboms` keyed by digest. An image
     shared by many endpoints (for example the 12 pelican-caches) is
     catalogued once.
   - Serve the model's file-read tool calls from the layers.
   - Delete the layout after the scan.
   - If the digest's SBOM is already stored and fresh, skip the syft run. Only
     pull if the model asks to read files.
3. **Build the evidence bundle** for the model. Per the user, clues from the
   rendered manifests matter as much as the image:
   - The endpoint: type, addresses (and how a host address was inferred),
     hosts, paths, ports, and the source objects' kind and name.
   - The workload or custom resource kind and name, and for each container:
     image ref and digest, command and args, container ports and hostPorts,
     env (literal values; `secretKeyRef` and `configMapKeyRef` shown by name
     only), and mounted ConfigMap files with their content truncated to a cap.
   - For operator-backed endpoints: the custom resource's spec (version,
     image, plugins) instead of a pod template.
   - The image config for each container.
   - An SBOM overview:
     - Counts by package type.
     - All non-OS packages (java-archive, go-module, binary, python, npm, gem,
       and so on), up to a cap.
     - OS packages whose name matches a binary named in the entrypoint,
       command or args.
4. **LLM conversation** (OpenAI-compatible chat completions, with tools):
   - Tools (budget about 8 calls per scan):
     - `search_packages(pattern)` over the full SBOM.
     - `list_dir(path)` in the image filesystem.
     - `read_file(path)`, size-capped.
   - System prompt rules:
     - Identify what the service is.
     - Pick only the important software: the process serving the exposed
       port; the application server or framework; the language runtime when
       the app is custom code; and the notable server-side components the
       service exists to run (Pelican, XRootD, HTCondor, Tomcat, nginx, Apache
       httpd, Traefik, Grafana, OpenSearch, Elasticsearch, PostgreSQL and the
       like).
     - Exclude general OS utilities and libraries (openssl, gzip, tar, glibc,
       and so on).
     - Use the command, args and ports to decide which process is actually
       serving.
     - Every component needs evidence. If the version cannot be established,
       leave it null.
   - Required structured output:
     `summary` (2–4 sentences: what it is, what it is for, who uses it), and
     `components[]`, where each component has:
     - `name`: normalized lowercase canonical name, e.g. `tomcat`, `nginx`,
       `pelican`, `xrootd`, `openjdk`.
     - `display_name`
     - `version` (string or null)
     - `role`: `server` | `framework` | `runtime` | `application` | `proxy` |
       `sidecar`
     - `container`: which container it is in
     - `evidence`: a short string naming the source
     - `confidence`: `high` | `medium` | `low`
5. **Validate** the model output.
   - Reject malformed output and retry once.
   - Hallucination check: if a component's version string does not appear
     anywhere in the evidence the model saw (SBOM, image config, env,
     command, custom resource spec, files read), downgrade its confidence to
     `low` and mark it `unverified`.
6. **Store** the scan (model name, digests, context hash, summary, components,
   status). On success, point the endpoint's `current_scan_id` at it.

**Politeness:**
- One LLM conversation and one image pull at a time.
- Honor HTTP 429 and `Retry-After` from NRP. Exponential backoff on other
  errors.
- Registry calls use the cached digest when the same image was resolved in
  this sync.

**Trust:** model output is untrusted text. The UI renders it as plain text,
never as HTML or markdown. File contents from images are data in the prompt,
never instructions.

### Data model (SQLite, WAL mode)

- `sync_runs`: id, commit_sha, config_hash, started_at, finished_at, status,
  roots_ok, roots_failed.
- `roots`: sync_run_id, cluster, namespace, path, origin (`entrypoint` |
  `flux-kustomization` | `helmrelease`), parent, status.
- `render_errors`: sync_run_id, cluster, namespace, path, stage
  (`kustomize`|`helm`|`hop`), object, message.
- `endpoints`: id, key (unique), cluster, namespace, source_kind, source_name,
  source_path (repo path of the root), type (`http`|`tcp`|`loadbalancer`|`host`),
  address (primary display string), address_source (for host endpoints),
  detail_json (hosts, paths, ports, TLS), backend_json (services → workloads or
  custom resources → containers with image ref, command, args, ports),
  primary_image, notes_json (skipped valuesFrom, unresolved backend, and so on),
  context_hash, current_scan_id, first_seen, last_seen, removed_at,
  next_scan_at, scan_failures.
- `images`: ref, digest, resolved_at.
- `sboms`: digest (PK), generated_at, syft_version, image_config_json,
  packages_json.
- `scans`: id, endpoint_id, started_at, finished_at, status, error, model,
  context_hash, digests_json, summary.
- `components`: id, scan_id, endpoint_id, container, name, display_name,
  version, version_key (a sortable normalized form, for range search), role,
  evidence, confidence, unverified. Indexed on (name, version_key).

The current state is `endpoints` joined to `components` through
`current_scan_id`. Old scans may be pruned. The builder picks the retention.

### Web UI

One page, plus a small `/status` page.

**Header**
- Last sync: commit SHA (linked to GitHub) and time.
- Scan coverage: "212 of 298 endpoints scanned, 9 queued for rescan".
- Render error count, linked to `/status`.

**Search bar.** Space-separated terms are combined with AND.
- Plain words match host, address, cluster, namespace, image, summary and
  component names.
- Component terms use the form `name OP version`:
  - `OP` is one of `=`, `!=`, `<`, `<=`, `>`, `>=`, or `:` (prefix match, so
    `tomcat:9.0` means 9.0.x). A bare `name` matches any version.
- Version comparison:
  - Strip a leading `v`, then compare dot- or dash-separated segments
    numerically where possible, lexically otherwise.
  - Rows where the component is present but its version is unknown are not
    hidden. They appear under a separate "version unknown" note, so the
    security team never misses a possible match.

**Filters:** cluster, namespace and type dropdowns.

**Table columns:**

| Column | Content |
| --- | --- |
| Type | Badge: `http`, `tcp`, `loadbalancer` or `host` |
| External address | Primary hostname or IP, plus a count of extra hosts or ports. Host-endpoint addresses are marked "inferred" |
| Cluster / namespace | e.g. `nautilus / osg-services` |
| Image | Primary container image: repository, tag and short digest |
| Summary | AI summary, truncated to one line. Shows `pending scan` until scanned |
| Important software | Chips like `tomcat 9.0.85` and `openjdk 17.0.10`. Low-confidence or unverified chips are visually muted |

**Expanded row:**
- The full summary.
- All addresses, paths and ports, and for host endpoints, where the address
  came from.
- The backend chain: Ingress → Service:port → Workload or custom resource →
  containers.
- Per container: image, digest, command and args, and a components table
  (name, version, role, confidence, evidence).
- A link to the source root in GitHub at the synced commit, and how it was
  reached (entry point, or which Flux hop).
- The last scan time and model, plus notes: scan errors, skipped valuesFrom,
  unresolved backend.

About 300 rows, so no pagination is needed.

**`/status`:**
- Recent sync runs.
- The resolved roots: entry points plus followed hops, each with its status.
- Render errors, including unmapped kubeconfigs and unresolvable chart
  sources.
- Failed scans and the scan queue.

### Configuration (environment variables)

| Variable | Purpose |
| --- | --- |
| `INVENTORY_CONFIG` | Path to the entry-point config YAML |
| `GIT_SSH_KEY_PATH` | Path to the deploy key |
| `REPO_PATH` | Local dev: use an existing checkout and skip fetching |
| `SYNC_INTERVAL` | Default 10m |
| `SCAN_INTERVAL` | Default 5m |
| `RESCAN_AFTER` | Default 7d |
| `NRP_API_BASE` | Default `https://ellm.nrp-nautilus.io/v1` |
| `NRP_API_KEY` | NRP LLM token |
| `NRP_MODEL` | Default chosen during implementation (below) |
| `DB_PATH` | Path to the SQLite file |
| `WORK_DIR` | Clone, chart cache and temporary OCI layouts |
| `REGISTRY_AUTH` | Optional docker config JSON for private registries |

### Deployment

- **Dockerfile:** multi-stage, Node LTS runtime plus the tools above, running
  as non-root. One image; the web and worker containers use different
  commands.
- **`deploy/` example kustomize manifests,** to be copied into tiger-osg-config
  in a separate PR:
  - A Deployment with 1 replica and `strategy: Recreate` (RWO PVC), with
    containers `web` and `worker`, sharing the PVC for the DB and work
    directory.
  - The PVC.
  - The Service.
  - The entry-point ConfigMap.
  - A Traefik Ingress, protected by oauth2-proxy with CILogon, following the
    existing pattern in the repo.
  - SealedSecret placeholders for the deploy key, the NRP token, and the
    oauth2-proxy client and cookie secrets.
- **Access is decided at deploy time.** The example oauth2-proxy config sets
  `allowed_groups = ["CHANGE-ME"]` and must not ship with `email_domains =
  ["*"]` and no group restriction. The tiger-osg-config PR settles the tiger
  namespace, hostname, CILogon client registration and the allowed group. The
  worker needs egress to GitHub over SSH, the NRP LLM API and the image
  registries, so the chosen namespace's NetworkPolicies must allow that.

### Testing

- **Unit tests:**
  - Config loading.
  - Flux hop following: kubeConfig → cluster mapping, targetNamespace,
    de-duplication, unmapped secret.
  - HelmRepository resolution from the render vs. config.
  - Endpoint extraction for Ingress, IngressRoute, IngressRouteTCP, LB Service
    and host workloads (each address-inference source), using fixtures copied
    from real rendered manifests.
  - Backend and primary-container resolution: numeric and named ports,
    sidecars, operator adapters, unresolved backends.
  - The search query parser and version comparison.
  - LLM output validation and the hallucination check.
- **Integration test:** a sync run against a small fixture repo with
  kustomize and helm available, including one remote hop and one HelmRelease.
- The LLM and the registry are mocked in tests. One manual smoke test runs
  against the real NRP endpoint and a real public image.

## Calls I made (correct any of these)

- **Following Flux hops.** Nested Flux Kustomizations and HelmReleases found
  inside an entry point's render are followed automatically, including
  `kubeConfig` hops to other clusters, labeled through the `kubeconfigs` map.
  Entry points are where rendering starts, not a complete list of every root.
- **Operator adapters** for OpenSearch, ECK Elasticsearch/Kibana and Crunchy
  Postgres. Other operators show as "unresolved backend" until someone adds an
  adapter.
- **Host-endpoint addresses** are inferred from Certificate `dnsNames`, then
  hostname-ish env vars, then the nodeSelector hostname, and are always
  labeled as inferred.
- **The geddes Pelican Deployments** with deleted Services and no hostNetwork
  are listed only if one of the rules above finds them. Otherwise they do not
  appear, since git does not show how they are exposed.
- **HelmRelease details:** they are rendered with `helm template`.
  `valuesFrom` Secrets are skipped, since they are sealed anyway.
- **Row splitting:** an Ingress with several hosts becomes one row per host. A
  LoadBalancer Service with several hostnames stays one row.
- **Sent to the model:** ConfigMap contents and non-secret env values go to the
  NRP-hosted model.
- **Defaults:** one scan every 5 minutes, a 7-day refresh, and a sync every 10
  minutes.
- **Config storage:** the entry-point config is a file (a ConfigMap in the
  cluster), edited through git rather than in the web UI.
- **Single repo:** one git repo per deployment. Supporting several repos would
  be a small extension to the config, but it is not built in v1.

## Left to the builder

- ORM or query layer (Drizzle, Kysely, or raw better-sqlite3), the UI component
  library and styling.
- Exact prompt wording, caps (env value length, ConfigMap truncation, SBOM
  overview size, file-read size) and the tool-call budget.
- **Default `NRP_MODEL`:** test the models then listed at `/v1/models` on
  three or four real endpoints (one Tomcat-ish, one nginx static, one
  pelican-cache, one custom Python app). Pick the one that reliably does tool
  calls and structured output.
- crane vs. skopeo, and the kustomize, helm and syft versions to pin.
- How operator adapters match their generated Services: the naming
  conventions of each operator.
- Scan retention, logging format, and the health and readiness endpoints for
  both containers.
