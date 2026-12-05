# Prototype: Dependency-Track as the inventory's store and UI

A throwaway look at whether [OWASP Dependency-Track](https://dependencytrack.org/) (v5.2.2) could replace the
custom web UI, with the existing worker as the glue that feeds it.

## Run it

```bash
docker compose -f prototypes/dependency-track/compose.yaml up -d
npx tsx prototypes/dependency-track/configure.ts --webhook http://alert-sink:9000/
npx tsx prototypes/dependency-track/push.ts --max-images 10
```

`push.ts` imports the TypeScript worker's `src/worker/dtrack/bom.ts`, which the Go port removed: run it
from a checkout of release 0.2.0 (`git worktree add ../osg-inventory-0.2.0 v0.2.0`, then `npm install`
there). The worker itself now does the push (`DT_URL`, `DT_API_KEY`; step 5 under the deployment below).

- UI: http://localhost:8081, user `admin`. The first script to log in replaces the default `admin/admin`
  with a random password and saves it in `prototypes/dependency-track/.dt-admin-password` (git-ignored).
  Any other instance (`--dt URL`) gets its own file, `.dt-admin-password-<host>-<port>`, so working
  against a second instance never overwrites this one's password. `DT_API_KEY` in the environment
  (a DT team's API key) skips the admin login altogether.
- `configure.ts` sets up everything else this prototype relies on: the vulnerability feeds, the
  worklist and AlmaLinux policies, the alert rules (with `--webhook`), and telemetry off. It changes only
  what differs, so it is safe to re-run; `--dry-run` lists what it would change.
- API: http://localhost:8080 (OpenAPI at `/api/openapi.json`, v2 at `/api/v2/openapi.yaml`).
- `push.ts` reads the inventory's JSON export from http://localhost:3000, so the inventory's
  `docker compose` stack must be up. Re-running it updates projects in place.
- SBOMs are cached in `prototypes/dependency-track/.cache/sboms/` (git-ignored); syft reads images
  straight from their registries on the host.
- Stop and delete everything: `docker compose -f prototypes/dependency-track/compose.yaml down -v`.

## How the inventory maps onto Dependency-Track

| Inventory | Dependency-Track |
|---|---|
| cluster | collection project (rolls up its children's risk) |
| cluster/namespace | collection project under the cluster |
| endpoint | `Container` project named by address (plus the owning object when several endpoints share an address) |
| the image an endpoint runs | a version of that project, named by image tag, with the digest in property `osg/digest` |
| type, cluster, namespace, software names | project tags (`type:loadbalancer`, `sw:traefik`, `scanned`) |
| AI summary | project description (clipped to DT's 255 characters) and an `osg/summary` property |
| hosts, ports, image, source, scan details | project properties in group `osg` |
| image contents | syft CycloneDX SBOM of the image pinned to its digest, file entries removed |
| the products an endpoint runs | one component per product in group `osg-inventory`, with the version that matters, a CPE and package ID from [products.json](../../internal/dtrack/products.json), and `osg:source` saying where the version came from: the AI scan, a server package syft found (`xrootd-server`, the nginx package, the traefik binary), or the image tag |

### Image history

Each run of `push.ts` resolves every image's current digest with `crane` and keeps one active
version per endpoint:

- **New image tag:** the new tag becomes the active, latest version; the previous image stays as an
  inactive version with its packages and findings.
- **Same tag, new digest:** the old image is renamed `<tag> (<first 12 of its digest>)` and set
  inactive; the tag's version is created fresh from the new image.
- **Endpoint gone from the inventory:** its project stays, inactive. Only clusters present in the
  current export are touched.

Inactive versions drop out of portfolio metrics and default searches ("Show inactive projects" brings
them back), so "what ran at this address last month" can still be answered. Uploading a BOM to an
existing version replaces its package list. SBOMs are cached per digest, so an unchanged image is not
re-scanned.

The local instance also has the OSV source turned on (Go, PyPI, npm, Maven) and one demo policy,
"OpenSearch older than 2.12", to show how version questions are asked there.

## What we learned

- **Vulnerability matching comes for free.** NVD, OSV, GitHub advisories, EPSS and KEV feeds mirror in a
  few minutes. With SBOMs for 10 images (91 of 300 endpoints) the portfolio shows thousands of findings,
  about one in eight critical; a single endpoint gets well over a hundred, with severities, EPSS, audit
  workflow and VEX.
- **But nearly all of it is the noise the security team asked to avoid.** Findings are on transitive Go
  libraries and RPMs, and some are wrong (a Go client library matched a years-old CVE in the server of
  the same name). Nothing in the UI separates "the server we expose" from "a library inside it"; our
  `osg:important` marks are only visible inside each component's properties.
- **SBOM versions are not product versions.** syft lists Pelican as a Go pseudo-version
  (`v0.0.0-<date>-<commit>+dirty`) and Grafana as version UNKNOWN, so `push.ts` adds each
  product as its own component (see "Asking which versions we run" below).
- **No version ranges in search.** Component search filters by name and version *contains*. "Who runs
  OpenSearch below 2.12" becomes a policy with a `COORDINATES` condition, and its hits appear under
  Policy Violation Audit after the next analysis. The name is a pattern, so the demo policy also flags
  every `opensearch-*-dashboards` plugin, which carry their own versions.
- **Image history fits its project model.** Projects have versions, an "is latest" flag and an active
  switch, which is enough to keep every image an endpoint has run without it counting as current.
  The glue has to manage that itself (see Image history above); DT does not know when a tag moved.
- **Endpoint details are buried.** Hosts, ports, the summary and the source link live in a Properties
  dialog behind View Details. There is no address-first view and no place for the "not checked" and
  "missing source" groups.
- **Scale and weight.** A 13,000-entry SBOM per image (syft lists every file) and a JVM API server with a
  2 GB limit plus Postgres, against one SQLite file today.

## Walkthrough: a security contact asking "do we run X, and which versions?"

Tested on 2026-11-19 with SBOMs for 10 of 115 images (91 of 300 endpoints) and AI scans of 13 endpoints.

| Question | Dependency-Track UI | Inventory app | What is actually deployed |
|---|---|---|---|
| XRootD, which versions? | Name search: 1,037 rows, 10 per page, led by `xrootd-monitoring-shoveler`. Only the package-URL filter `pkg:rpm/almalinux/xrootd@` (a strict prefix that must be a valid purl; `/xrootd@` is rejected) gives the right rows, one per endpoint with an SBOM. No count per version; page through and tally. | The few endpoints whose image or name says xrootd, all "not scanned yet". Misses XRootD inside Pelican images. | XRootD inside every Pelican origin and cache as well; DT only knows the endpoints with SBOMs. |
| nginx, which versions? | "No matching records found, 0 total rows." Project search finds one endpoint, by hostname. | Every nginx endpoint, versions unknown (floating `alpine` / `mainline` tags), marked "not scanned yet". | |
| Grafana, which versions? | 354 rows; the first pages are bundled plugins with their own version, which reads like the server version. The real server rows (from our AI scan) are deep in the list, and an old release pinned by its image tag is absent. | Every Grafana endpoint: scanned ones with the version as a chip, the rest (a custom image, the old release) as "not checked". A version filter puts the old release under "not checked". | |
| Log4j, anything old? | A handful of clean rows: log4j-core inside OpenSearch, with group and purl. | "Nothing in the inventory matches." Libraries are not tracked. | |
| Are we affected by CVE-X? | One page: "Affected Projects" with a count, CVSS, EPSS, advisory text and references. | Not possible. | |

Findings:

1. **DT says a confident "no" when it simply has not looked.** Component search cannot tell "not present"
   from "image never catalogued". Until every image has an SBOM, a "no" from DT is not an answer.
2. **Finding a product means knowing package names.** Name search is substring-only, so product names drag in
   plugins, Go modules and helper tools; the exact answer needs package-URL syntax and the distro namespace.
3. **No "versions of X" summary.** Results are one row per package per endpoint; the contact has to count.
   The inventory app has the same gap (it lists endpoints, not a version tally).
4. **Bundled pieces mislead.** Grafana's plugins carry their own version; Pelican's Go module carries a
   pseudo-version. Without the AI scan's components the server version is hard to see.
5. **DT is clearly better for libraries and CVEs** (log4j, golang.org/x/crypto, "affected projects"), which
   the inventory app does not attempt.

### Why the answers were wrong, and what fixes each

| Cause | Example | Fix |
|---|---|---|
| Image never catalogued | nginx: "0 rows" | SBOM every image. After `--images nginx:alpine,nginx:mainline`, the same search lists every nginx endpoint and the real version behind the `alpine`/`mainline` tags. |
| Substring name search | xrootd: 1,037 rows | Search by product CPE. The API's `cpe=:xrootd:xrootd:` returns exactly one row per endpoint with its version. The UI's CPE filter is exact-match only, so this needs the API or a small lookup tool. |
| No version in the binary | Grafana: syft lists `github.com/grafana/grafana`, version UNKNOWN | Done: product components (below). |
| No version tally anywhere | "which versions?" | A lookup that runs the CPE query and counts versions. |

## Asking "which versions of X do we run?"

In the UI: **Components → Add filter → Group** contains `osg-inventory`, then **Name** contains the product.
That lists one row per endpoint with the product's version, instead of every package with the name in it:

| Product | Before (name only) | With the group filter |
|---|---|---|
| Grafana | 354 rows, plugins first, the old release missing | one row per endpoint with the server version, the old release included, plus one plugin the scan named |
| XRootD | 1,037 rows | one row per endpoint with its XRootD version |
| nginx | 0 rows | one row per endpoint with the real version |

Because the product components carry CPEs and package IDs, DT now matches CVEs against the product
version: products that showed no findings before now show dozens each, and an old release shows
critical ones.

Where a product's version comes from, best first:

1. the AI scan;
2. a server package syft found, by the `packages` patterns in products.json, as its upstream version
   (`xrootd-server 1:5.9.0-1.osg25.el9` → 5.9.0). Only server packages count: the `openldap` client
   library in every EL9 image, the `elasticsearch` JavaScript client and OpenSearch plugins named
   `prometheus` are not products;
3. the image tag, when the repository is a known product and the tag is a version (`grafana:X.Y.Z-ubuntu`).
   Floating tags give less: `traefik:vX.Y` → X.Y.

Still missing: endpoints whose version none of these can tell, such as `ospool-grafana:25-release`.
They have no product row, and DT has no way to show "not checked"; the inventory app does. Adding a
product to [products.json](../../internal/dtrack/products.json) (CPE checked against NVD) is how coverage grows.

Fixed along the way: which images get an SBOM is chosen per run, and the chosen set moves as scans
finish. A cached SBOM is now always used, so an endpoint never loses its packages on a later run.

## Services, and cutting the noise (2026-11-20)

### Services tab

`push.ts` now adds each endpoint to its BOM as a CycloneDX **service**: the URLs it answers on
(`https://host`, `tcp://host:port`, IPv6 in brackets; the inventory's `(any host)` / `(dynamic IP)`
placeholders become a property), marked as crossing the trust boundary, with type, cluster, namespace
and ports as properties. It shows on each project's **Services** tab and links to the products in the
dependency data.

It is inventory only: DT does not match vulnerabilities to services (their risk score is always 0)
and has no portfolio-wide service search. Worth keeping because it is cheap; more useful once the
inventory knows whether an endpoint requires login (CycloneDX `authenticated`), e.g. from oauth2-proxy
annotations on the Ingress.

Every endpoint now gets a BOM (at least its service), so projects are tagged `sbom:syft` or
`sbom:none`; the tag is the only way to tell "nothing found" from "never looked".

### Where the findings come from

With SBOMs for 16 images (145 endpoints): 12,359 findings, 75% on Go modules, only ~5% on the products
we run. The same issue arrives up to three times (GitHub advisory, OSV, NVD).

| Lever | Effect measured here | Where |
|---|---|---|
| OSV alias sync on | DT links CVE / GHSA / GO ids: 12,359 findings are 7,745 once merged, 657 distinct issues | OSV source setting |
| Version-less packages stop matching | 375 findings → 0, including two false "known exploited" hits on a Go module syft lists without a version | `push.ts` drops the CPE and package ID from packages with no version |
| A worklist policy | 283 rows: 28 packages on 107 endpoints, instead of 657 issues | Policy (CEL expression), shown in **Policy Violation Audit** |
| Vulnerability policies | Mark a whole class of matches false positive / not affected, with a justification, optionally suppressed; LOG mode for a dry run; bundles can sync from a git URL | v2 API `/vuln-policies` |

The worklist policy, "Needs attention":

```
(vulns.exists(v, v.epss_score >= 0.1 || v.is_kev) && !component.purl.matches("^pkg:(rpm|deb|apk)/"))
|| (component.group == "osg-inventory" && vulns.exists(v, v.severity in ["CRITICAL", "HIGH"]))
```

i.e. likely exploited (EPSS ≥ 10% or on a KEV list) outside base-OS packages, or critical/high on a
product we run. Base-OS packages are left to image rebuilds, matching the security team's "Tomcat yes,
openssl/tar no" scope. The list is short enough to act on: a few bundled libraries in one widely
deployed image make up most of it, followed by products running a few releases behind.

### Base-OS packages: what did not work

NVD matches RPMs by upstream version and ignores backports: a base-OS library CVE with a high EPSS
score was flagged on about a hundred endpoints although the distro had very likely backported the
fix. Mirroring OSV's AlmaLinux advisories does not fix it in DT 5.2.2: they are matched without the
EL major release, so on one EL9 image 252 of 310 matches came from AlmaLinux 8/10 advisories (an
EL9 package flagged by a fix released for EL10). The AlmaLinux feed is off again, and a
vulnerability policy marks leftover `ALSA-` matches false positive. A distro-aware scanner is the way to cover OS packages if the team wants
them: DT's Trivy analyzer (`scanOs`) backed by a Trivy server.

### Not tried yet, worth doing

- **Notifications** to the security channel or a webhook (Slack, Teams, Jira, email, webhook
  publishers) for new worklist violations only.
- **Outdated products**: a `VERSION_DISTANCE` policy on products (e.g. flag anything a major
  release or more behind).
- **VEX from the people who know**: the team that builds an image records "not affected" for a bundled
  library once, as a vulnerability policy or VEX, instead of every endpoint being triaged.
- **Access**: OIDC login (CILogon) with teams per namespace. (Automation is done: the worker pushes
  with a team's API key, see "Running it on tiger".)

## Worklist alerts

Two notification rules send the **"Needs attention"** worklist to the security team. In this prototype
both go to a stand-in webhook receiver (`alert-sink` in compose.yaml, received alerts at
http://localhost:8082):

| Rule | When | What |
|---|---|---|
| **Worklist: new item** | as it happens | one message per *new* worklist violation: package, version, endpoint, policy. A filter (`subject.policy_violation.condition.policy.name.startsWith("Needs attention")`) keeps other policies, such as the OpenSearch demo, quiet. |
| **Worklist: weekday digest** | 14:00 UTC Mon–Fri, skipped when nothing is new | DT's "New Policy Violations Summary": counts, then each new violation grouped by endpoint. Scoped to the `tiger` and `nautilus` cluster projects with children included, so every endpoint under them counts; `push.ts` attaches any new cluster project automatically. |

Tested 2026-11-20:

- a test endpoint with log4j-core 2.14.1 (Log4Shell) produced one immediate alert; the OpenSearch 2.10.0
  on the same endpoint violated the demo policy too and was correctly not sent;
- re-uploading the same BOM, and a full `push.ts` run over all 300 endpoints, sent nothing again;
- the digest included an endpoint two levels below its cluster project (cluster → namespace → endpoint)
  and nothing outside it.

Things to know:

- Only new violations alert. The 283 worklist items that existed before the rules were created never
  will; the current list lives in **Policy Violation Audit**.
- A new image is a new project version, so its findings are "new": an endpoint upgraded to a new
  release that still ships the same vulnerable library alerts again. Arguably right ("still there after
  the upgrade"), but it repeats.
- The digest counts every policy, not only the worklist (DT's summary ignores the rule's filter). Keep
  other policies at INFO or remove them if the digest should be worklist-only.
- Scheduled rules need explicit projects; tags alone are ignored ("Rule has no projects configured").

To send these somewhere real, re-run `configure.ts` with the destination, e.g.
`--publisher Slack --webhook <incoming-webhook URL>` (the publisher names are DT's: `Slack`,
`Microsoft Teams`, `Mattermost`, `Webhook`), or edit the two rules under
**Administration → Notifications → Alerts** and switch the publisher:

| Destination | Rule setting | Also needed |
|---|---|---|
| Slack, Microsoft Teams, Mattermost | `destinationUrl`: the channel's incoming-webhook URL | a webhook created in that workspace |
| Email | `recipientAddresses`, optional `subjectPrefix` | SMTP settings once, under the email publisher (host, port, sender, credentials) |
| Webhook (any service) | `destinationUrl`, optional auth header and HMAC signing secret | |

## Running it on tiger (for others to try)

[`deploy/`](deploy/) has example manifests for the `osgdev` namespace, next to the inventory's own
([`../../deploy/`](../../deploy/)). Both sit behind oauth2-proxy with CILogon, limited to one
COmanage group: they list internet-facing services, their versions and their known vulnerabilities.
Both run there now, at https://dependency-track.osgdev.chtc.io and
https://osg-inventory.osgdev.chtc.io (tiger-osg-config, `manifests/development/`).

```
https://dependency-track.osgdev.chtc.io ── oauth2-proxy (CILogon, group CHANGE-ME)
                                              ├── /api/... → dependency-track-apiserver:8080 ── PostgresCluster dependency-track-db
                                              └── /...     → dependency-track-frontend:8080
```

| File | What |
|---|---|
| `postgres.yaml` | Postgres 15 run by the Crunchy operator; weekly backups to a volume (the data can be rebuilt) |
| `postgres-init-sql.configmap.yaml` | run once by the operator: makes `dtrack` the owner of its database, which DT needs to create its tables |
| `apiserver.yaml` | DT API server, 1 replica, 1.5–3 GiB; database login from the operator's Secret; telemetry off |
| `frontend.yaml` | the UI; `API_BASE_URL` is the public hostname, since the proxy serves `/api` on the same host |
| `oauth2-proxy-helmrelease.yaml` | the login, with `/api/` routed to the API server and everything else to the UI |
| `certificate.yaml` | Let's Encrypt certificate, as other osgdev apps get theirs |
| `networkpolicy.yaml` | for osgdev's deny-everything default: only DT's own proxy reaches DT; only the API server reaches the database; the API server may go out on HTTPS to public addresses; the database pods reach each other and the Kubernetes API |
| `sealed-secrets.README.md` | the two secrets to create (the key DT encrypts stored secrets with, and the CILogon client), and what DT reaches outside the cluster |

Tested locally, without a cluster (2026-11-20):

- **A fresh instance:** DT 5.2.2 on Postgres 15 (what tiger's Crunchy images run), with TLS-only
  connections as the operator's Postgres requires (`sslmode=require`: 17 of 17 connections
  encrypted), the encryption key from an environment variable, and telemetry off from the first
  start. `configure.ts` made 9 changes on it, and a second run made none; `push.ts` then loaded
  all 300 endpoints and attached both clusters to the digest.
- **The proxy:** oauth2-proxy v7.1.3 (chart 4.1.0, as tiger uses) routes `/api/...` to the API server
  with the path unchanged, and passes the UI's own `Authorization` header through (a logged-in
  call returned 200).
- **The manifests:** `kustomize build` renders them; the proxy's upstreams match Services; each TLS
  secret has a Certificate. Nothing was applied to a cluster.
- **The network policies,** in a simulation of Kubernetes (and Calico) policy rules with everything
  that applies in osgdev: the namespace's `default-deny` and DNS policies from tiger-cluster-config,
  the base Traefik policies, and both sites' policies, with the proxy's pod labels from `helm template`
  and the operator's pod labels for the database, its repo host and its backup jobs. All 20
  connections the two sites need are allowed, at both ends, and 16 that must not happen are blocked:
  Traefik straight to an app (bypassing the login), one site's proxy to the other site, other osgdev
  pods to either site or the database, either app to other pods in the cluster. The inventory's
  previous policy failed 4 of them (its proxy label was wrong and its worker had no way out).

What the local tests missed, found on the first deploy to tiger (2026-11-20) and fixed here:

- **No default storage class on tiger:** the inventory's volume never bound until it named one
  (`3x-replica-hdd-raddus`, as the database already did).
- **Database ownership:** the operator creates `dtrack` as an ordinary user, and on Postgres 15 only
  the database owner may create tables in `public`, so DT's first migration failed with
  "permission denied for schema public". Locally, compose runs Postgres with `dtrack` as its
  superuser, which hid this. `postgres-init-sql.configmap.yaml` makes `dtrack` the owner.
- **The inventory worker's scratch directory:** at startup the worker deleted and recreated
  `TMP_DIR`, which fails when it is a volume's mount point. The worker now empties it instead, and
  `TMP_DIR` points at a subdirectory, which also works with image 0.1.0.
- **Services on tiger itself:** the simulation treated OSG's Harbor as an outside host. Inside the
  cluster, a tiger LoadBalancer address leads to the serving pods' private addresses, which the
  inventory's egress rule blocks, so its first sync hung on every Harbor chart. The policy now
  names Harbor's Traefik pods and the S3 gateway Harbor redirects downloads to.
- **CILogon groups:** the login proxies saw no groups until the CILogon client in COmanage was
  given a `groups` claim (source Groups, JSON array).

After these, the inventory's first sync found the same 300 endpoints as locally.

Steps:

1. Pick the COmanage group and set `allowed_groups`; check the hostname (four places, listed in
   `deploy/kustomization.yaml`).
2. Create the two SealedSecrets (`deploy/sealed-secrets.README.md`) and add them to the kustomization.
3. Copy `deploy/` to `manifests/development/dependency-track/` in tiger-osg-config, list it in
   `manifests/development/kustomization.yaml`, and open a PR.
4. Once Flux has applied it, **claim the admin account before anyone else can** and set it up:

   ```bash
   kubectl -n osgdev port-forward svc/dependency-track-apiserver 18080:8080
   npx tsx prototypes/dependency-track/configure.ts --dt http://localhost:18080 --ui-url https://dependency-track.osgdev.chtc.io
   ```

   The admin password lands in `prototypes/dependency-track/.dt-admin-password-localhost-18080`
   (git-ignored, mode 600). Add `--webhook` (and
   `--publisher`) to `configure.ts` once there is a real channel for the alerts; the local
   `alert-sink` is not deployed.
5. Let the inventory's worker load the data. In DT, create a team for it (**Administration → Access
   Management → Teams**) with the permissions VIEW_PORTFOLIO, PORTFOLIO_MANAGEMENT_CREATE,
   PORTFOLIO_MANAGEMENT_READ, PORTFOLIO_MANAGEMENT_UPDATE and BOM_UPLOAD (add
   SYSTEM_CONFIGURATION_READ and SYSTEM_CONFIGURATION_UPDATE to have new clusters added to the
   digest), and give it an API key. Seal the key as `dependency-track-push`
   (`deploy/sealed-secrets.README.md`), then set `DT_URL` and `DT_API_KEY` on the inventory's worker
   (commented out in `../../deploy/deployment.yaml`). This directory's network policy already lets
   the worker reach the API server. The worker pushes at startup and then hourly
   (`DT_PUSH_INTERVAL`), sending only endpoints whose project or BOM changed; its log shows `dt.done`
   with the counts after each run.
6. Give the others access inside DT: either one shared account with only the view permissions
   (**Administration → Access Management → Teams**), or per-person accounts through CILogon (the
   commented `DT_OIDC_*` and `OIDC_*` settings in `apiserver.yaml` and `frontend.yaml`; untested).
   DT's UI runs that login in the browser, so it needs a second CILogon client registered as a
   public client (no secret), with the same `groups` claim. It adds personal accounts; it does not
   replace the proxy, which keeps everyone outside the group from reaching DT at all.

Differences from the local instance: there is no OpenSearch demo policy, so the digest is
worklist-only; the vulnerability feeds take a while to mirror on first start (NVD the longest), so
findings fill in over the first hours. SBOMs come from the worker's scans: an endpoint's BOM gets its
image's packages once that image has been scanned (until then it is tagged `sbom:none` and holds
the endpoint's service and products only), so coverage grows as the scans work through the queue.
`push.ts` stays for loading a local instance from a laptop.
