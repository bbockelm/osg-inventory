import type { EndpointView, InventoryResult } from "./types";

/**
 * An endpoint row with every list present and an origin: external endpoints may come without
 * the GitOps-only parts (backend, image, hosts), and older servers send no origin.
 */
export function normalizeEndpoint(ep: EndpointView): EndpointView {
  const detail = ep.detail ?? { hosts: [], paths: [], ports: [], tls: false };
  const backend = ep.backend ?? { services: [], workloads: [] };
  return {
    ...ep,
    origin: ep.origin === "external" ? "external" : "gitops",
    detail: { ...detail, hosts: detail.hosts ?? [], paths: detail.paths ?? [], ports: detail.ports ?? [], tls: Boolean(detail.tls) },
    backend: {
      ...backend,
      services: backend.services ?? [],
      workloads: (backend.workloads ?? []).map((w) => ({ ...w, containers: w.containers ?? [] })),
    },
    notes: ep.notes ?? [],
    components: ep.components ?? [],
    digests: ep.digests ?? {},
  };
}

export function normalizeInventory(inv: InventoryResult): InventoryResult {
  return {
    ...inv,
    rows: (inv.rows ?? []).map(normalizeEndpoint),
    versionUnknown: (inv.versionUnknown ?? []).map(normalizeEndpoint),
    notChecked: (inv.notChecked ?? []).map(normalizeEndpoint),
    missing: inv.missing ?? [],
  };
}

export function isExternal(ep: { origin?: string }): boolean {
  return ep.origin === "external";
}
