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
}

export interface RenderError {
  cluster: string;
  namespace: string;
  path: string;
  stage: "kustomize" | "helm" | "hop";
  object?: string;
  message: string;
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
}

export interface EndpointRow extends EndpointRecord {
  id: number;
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
  facets: { clusters: string[]; namespaces: string[]; types: string[]; software: string[] };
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
