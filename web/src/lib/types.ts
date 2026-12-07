/**
 * The JSON the server returns from GET /api/inventory and GET /api/status. Field names, optional
 * (omitted) fields and nullable fields follow the server exactly: `?` means the key may be absent,
 * `| null` means the key is present with a null value.
 */

export type Op = "=" | "!=" | "<" | "<=" | ">" | ">=" | ":";

export type RootOrigin = "entrypoint" | "flux-kustomization" | "helmrelease";

export interface RootSummary {
  cluster: string;
  namespace: string;
  path: string;
  origin: RootOrigin;
  parent?: string;
  status: "ok" | "failed";
  /** The repository of a multi-repository inventory the root is in. */
  repo?: string;
}

export interface RenderError {
  cluster: string;
  namespace: string;
  path: string;
  stage: "kustomize" | "helm" | "hop";
  object?: string;
  message: string;
  /** The repository of a multi-repository inventory the source is in. */
  repo?: string;
}

/** An include of a repository: another repository's directory grafted in before rendering. */
export interface IncludeState {
  url: string;
  branch: string;
  fromPath?: string;
  toPath: string;
  commit?: string;
}

/** One repository of a multi-repository inventory, at a sync. */
export interface RepoState {
  name: string;
  url: string;
  branch: string;
  /** The commit its endpoints come from (absent when it was never fetched). */
  commit?: string;
  /** Why the latest sync could not fetch or render it: its endpoints are kept as they were. */
  error?: string;
  includes?: IncludeState[];
}

export type EndpointType = "http" | "tcp" | "loadbalancer" | "host";

export interface PortInfo {
  port: number;
  protocol: string;
  name?: string;
}

export interface ContainerInfo {
  name: string;
  image: string;
  primary: boolean;
  command?: string[];
  args?: string[];
  ports: { name?: string; containerPort: number; hostPort?: number; protocol?: string }[];
  /** Always empty in API responses: environment values stay on the server. */
  env: { name: string; value?: string; from?: string }[];
  /** ConfigMap contents are never sent to the browser, only where they are mounted. */
  mounts: {
    mountPath: string;
    configMap?: string;
    secret?: string;
  }[];
}

export interface BackendWorkload {
  kind: string;
  name: string;
  containers: ContainerInfo[];
  /** The custom resource's spec is never sent to the browser. */
  customResource?: { kind: string; name: string; version?: string };
}

export interface Backend {
  services: { name: string; port: string | number }[];
  workloads: BackendWorkload[];
  unresolved?: string;
}

export interface EndpointDetail {
  hosts: string[];
  paths: string[];
  ports: PortInfo[];
  tls: boolean;
  /** External endpoints: the OSG Topology service and resource this endpoint is registered as. */
  topology?: Record<string, unknown> | null;
  /** External endpoints: what the service last advertised about itself. */
  observed?: ObservedSummary | null;
}

/** The latest observation of an external endpoint, as its detail carries it. */
export interface ObservedSummary {
  source?: string;
  name?: string;
  os?: string | null;
  arch?: string | null;
  software?: { name: string; version: string }[] | null;
  lastSeen?: string;
  [key: string]: unknown;
}

export interface EndpointRecord {
  key: string;
  cluster: string;
  namespace: string;
  sourceKind: string;
  sourceName: string;
  sourcePath: string;
  type: EndpointType;
  address: string;
  addressSource?: string;
  detail: EndpointDetail;
  backend: Backend;
  primaryImage?: string;
  notes: string[];
  contextHash: string;
  /** Root paths this endpoint was reached through; a failure of any of them keeps it. */
  rootChain?: string[];
  /** The repository of a multi-repository inventory it comes from; sourcePath is relative to it. */
  repo?: string;
}

/** Where an endpoint comes from: the GitOps repository, or a service observed elsewhere. */
export type Origin = "gitops" | "external";

export interface EndpointRow extends EndpointRecord {
  id: number;
  /** Absent from servers that predate external endpoints: treat as "gitops". */
  origin?: Origin;
  currentScanId: number | null;
  firstSeen: string;
  lastSeen: string;
  removedAt: string | null;
  nextScanAt: string | null;
  needsRescan: boolean;
  lastScannedAt: string | null;
  scanFailures: number;
}

export type Role = "server" | "framework" | "runtime" | "application" | "proxy" | "sidecar";
export type Confidence = "high" | "medium" | "low";

export interface Component {
  container: string;
  name: string;
  displayName: string;
  version: string | null;
  role: Role;
  evidence: string;
  confidence: Confidence;
  unverified: boolean;
}

export interface EndpointView extends EndpointRow {
  summary: string | null;
  scannedAt: string | null;
  model: string | null;
  digests: Record<string, string>;
  /** True once a scan has succeeded for this endpoint. */
  scanned: boolean;
  /** Error from the latest failed scan, while scans keep failing. */
  lastScanError: string | null;
  components: Component[];
  rootOrigin?: RootOrigin;
  rootParent?: string;
}

/** Query string of GET /api/inventory and GET /export; empty values mean "no filter". */
export interface InventoryParams {
  q?: string;
  cluster?: string;
  namespace?: string;
  type?: string;
  origin?: string;
  repo?: string;
}

export interface InventoryHeader {
  commitSha?: string;
  syncedAt?: string;
  total: number;
  scanned: number;
  queued: number;
  /** Endpoints with no image to scan (unresolved backends, operator resources without an image). */
  notScannable: number;
  renderErrors: number;
  repoUrl?: string;
  /** The repositories of a multi-repository inventory; commitSha is then a fingerprint, not a commit. */
  repos?: RepoState[];
  scanDisabled: string | null;
}

export interface ParsedQuery {
  text: string[];
  components: { name: string; op: Op; version: string }[];
}

export interface InventoryResult {
  header: InventoryHeader;
  /** How the search box was read, and which software names no scan has identified yet. */
  query: ParsedQuery & { unidentified: string[] };
  /** Confirmed matches (or every listed endpoint when the search has no software term). */
  rows: EndpointView[];
  versionUnknown: EndpointView[];
  notChecked: EndpointView[];
  /** Sources that failed to render in the latest sync: their endpoints are not in the inventory. */
  missing: RenderError[];
  facets: Facets;
}

export interface Facets {
  clusters: string[];
  namespaces: string[];
  types: string[];
  software: string[];
  /** Present for a multi-repository inventory. */
  repos?: string[];
}

export interface SyncRunView {
  id: number;
  commitSha: string;
  startedAt: string;
  finishedAt: string | null;
  status: string;
  rootsOk: number;
  rootsFailed: number;
  error: string | null;
  /** A multi-repository sync's repositories; commitSha is then a fingerprint. */
  repos?: RepoState[];
}

export interface StatusView {
  syncRuns: SyncRunView[];
  roots: RootSummary[];
  renderErrors: RenderError[];
  failedScans: { key: string; error: string; at: string; failures: number }[];
  queue: { key: string; reason: "never" | "changed" | "stale" }[];
  scanDisabled: string | null;
  rateLimitedUntil: string | null;
  lastSyncError: string | null;
  /** Off-cluster backups: null when the worker has no BACKUP_S3_URL. */
  backup: { target: string; lastOk: string | null; lastError: string | null } | null;
}

/* ---------- GET /api/changes ---------- */

export interface FieldChange {
  field: string;
  /** Absent when the field did not exist before (added) or no longer does (removed). */
  before?: unknown;
  after?: unknown;
  redacted?: boolean;
}

export interface ChangeEvent {
  id: number;
  at: string;
  kind: string;
  source: string;
  endpointKey: string;
  endpointId: number | null;
  address?: string;
  cluster?: string;
  namespace?: string;
  syncRunId?: number;
  commit?: string;
  /** The repository of a multi-repository inventory the endpoint comes from; commit is its commit. */
  repo?: string;
  repoUrl?: string;
  scanId?: number;
  sourceRef?: string;
  container?: string;
  component?: string;
  summary: string;
  changes: FieldChange[];
  changesOmitted?: number;
}

export interface ChangesResult {
  changes: ChangeEvent[];
  truncated: boolean;
}

/* ---------- GET /api/checks ---------- */

export interface LiveTLS {
  version?: string;
  cipherSuite?: string;
  error?: string;
  subject?: string;
  sans: string[] | null;
  issuer?: string;
  notBefore?: string;
  notAfter?: string;
  chainValid: boolean;
  chainError?: string;
  hostnameMatch: boolean;
  tls10: boolean | null;
  tls11: boolean | null;
}

export interface LiveHTTP {
  url: string;
  status?: number;
  error?: string;
  location?: string;
  offHost?: boolean;
  finalStatus?: number;
  headers: Record<string, string> | null;
  hsts?: string;
}

export interface LiveCheckResult {
  host: string;
  port: number;
  probe: string;
  status: string;
  ip?: string;
  error?: string;
  dns: { cname?: string; a: string[] | null; aaaa: string[] | null; error?: string };
  tls?: LiveTLS;
  http?: LiveHTTP;
}

export interface LiveCheck {
  source: string;
  subject: string;
  address?: string;
  cluster?: string;
  namespace?: string;
  type?: EndpointType;
  checkedAt: string;
  changedAt: string;
  findings: string[];
  result: LiveCheckResult;
}

export interface LiveCheckRun {
  startedAt: string;
  finishedAt: string;
  endpoints: number;
  targets: number;
  noAddress: number;
  excluded?: number;
  changed: number;
}

export interface LiveCheckReport {
  lastRun: LiveCheckRun | null;
  expiringDays: number;
  counts: Record<string, number>;
  total: number;
  matched: number;
  checks: LiveCheck[];
}

/* ---------- GET /api/eol ---------- */

export type EOLStatus = "eol" | "approaching" | "unknown" | "distro-supported" | "supported";

export interface EOLEvaluation {
  endpoint: { key: string; address: string; cluster: string; namespace: string };
  container: string;
  digest?: string;
  kind: "os" | "component" | string;
  name: string;
  version: string | null;
  product: string | null;
  cycle: string | null;
  eolDate: string | null;
  status: EOLStatus | string;
  basis: string;
  reason: string;
  distro: string | null;
  package?: { name: string; version: string; type: string; vendor?: string; maintainer?: string; module?: string };
  computedAt: string;
}

export interface EOLGroup {
  kind: string;
  name: string;
  product: string | null;
  cycle: string | null;
  eolDate: string | null;
  status: string;
  basis: string;
  endpoints: number;
}

export interface EOLReport {
  catalog: {
    source: string | null;
    fetchedAt: string | null;
    generatedAt: string | null;
    products: number;
    lastError: string | null;
  };
  computedAt: string | null;
  counts: Record<string, number>;
  groups: EOLGroup[];
  total: number;
  truncated?: boolean;
  items: EOLEvaluation[];
}

/* ---------- GET /api/observations ---------- */

export interface ServiceObservation {
  source: string;
  fqdn: string;
  port: number;
  service: string;
  name: string;
  os: string | null;
  arch: string | null;
  software: { name: string; version: string }[] | null;
  attrs: Record<string, string> | null;
  firstSeen: string;
  lastSeen: string;
  changedAt: string;
  current: boolean;
}

export interface ObservePoll {
  source: string;
  target: string;
  startedAt: string;
  finishedAt: string;
  status: "ok" | "partial" | "failed" | string;
  error: string | null;
  observed: number;
}

export interface CensusCount {
  value: string;
  startds: number;
  slots: number;
  cpus: number;
}

export interface CensusView {
  polledAt: string;
  target: string;
  totals: CensusCount;
  byOs: CensusCount[] | null;
  byCondorVersion: CensusCount[] | null;
  byKernel: CensusCount[] | null;
  bySite: CensusCount[] | null;
}

export interface ObservationsResult {
  sources: { source: string; latest: ObservePoll; lastOk: ObservePoll | null }[];
  observations: ServiceObservation[];
  census: CensusView | null;
}

/* ---------- /api/topology/* ---------- */

export interface TopologySource {
  commit: string | null;
  commitTime: string | null;
  ingestedAt: string | null;
}

export interface TopologyStatus {
  repoUrl?: string;
  commit: string | null;
  commitTime: string | null;
  ingestedAt: string | null;
  checkedAt: string | null;
  lastError: string | null;
  warnings: string[] | null;
  counts: {
    facilities: number;
    sites: number;
    resourceGroups: number;
    resources: number;
    services: number;
    downtimes: number;
    vos: number;
    projects: number;
  };
}

export interface TopologyService {
  resource: string;
  resourceGroup: string;
  site: string;
  facility: string;
  serviceType: string;
  fqdn: string;
  port: number | null;
  portSource?: "topology" | "conventional";
  uri: string;
  active: boolean;
  disabled: boolean;
  production: boolean;
  hidden: boolean;
  description?: string;
  resourceFqdn: string;
  vos: string[] | null;
}

export interface TopologyContact {
  type: string;
  rank?: string;
  name: string;
  id?: string;
}

export interface TopologyResource {
  name: string;
  resourceGroup: string;
  site: string;
  facility: string;
  fqdn: string;
  fqdnAliases: string[] | null;
  description?: string;
  active: boolean;
  disabled: boolean;
  production: boolean;
  tags: string[] | null;
  voOwnership: Record<string, unknown> | null;
  allowedVos: string[] | null;
  contacts: TopologyContact[] | null;
  services: TopologyService[] | null;
}

export interface TopologyDowntime {
  id: string;
  resource: string;
  class: string;
  severity: string;
  description?: string;
  start: string;
  end: string;
  services: string[] | null;
  timeframe?: "past" | "current" | "future";
}

export interface TopologyLink {
  endpointKey: string;
  endpointAddress: string;
  cluster: string;
  namespace: string;
  host: string;
  resource: string;
  resourceGroup: string;
  site: string;
  facility: string;
  match: "fqdn" | "alias" | "service" | string;
  serviceTypes: string[] | null;
  ports: number[] | null;
  active: boolean;
  disabled: boolean;
}

export interface UnmatchedEndpoint {
  endpointKey: string;
  endpointAddress: string;
  cluster: string;
  namespace: string;
  hosts: string[] | null;
}

export interface TopologyLinks {
  source: TopologySource;
  links: TopologyLink[];
  unmatched: UnmatchedEndpoint[];
}

export interface TopologyPage<T> {
  total: number;
  truncated?: boolean;
  rows: T[];
}

export interface TopologyResourceBrief {
  name: string;
  resourceGroup: string;
  site: string;
  facility: string;
  fqdn: string;
  active: boolean;
  disabled: boolean;
  production: boolean;
  serviceTypes: string[] | null;
}

export interface TopologySearch {
  source: TopologySource;
  query: string;
  resources: TopologyPage<TopologyResourceBrief>;
  resourceGroups: TopologyPage<{ name: string; site: string; facility: string; resources: string[] | null; file: string; disabled: boolean }>;
  sites: TopologyPage<{ name: string; facility: string; longName?: string; city?: string; state?: string; country?: string; resourceGroups: string[] | null }>;
  facilities: TopologyPage<{ name: string; sites: string[] | null }>;
  vos: TopologyPage<{ name: string; longName?: string; disabled: boolean }>;
  projects: TopologyPage<{ name: string; piName?: string; organization?: string; fieldOfScience?: string }>;
}

export interface TopologyResourceDetail {
  source: TopologySource;
  resource: TopologyResource;
  downtimes: TopologyDowntime[] | null;
  inventoryEndpoints: TopologyLink[] | null;
}
