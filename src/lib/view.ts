import type { EndpointView } from "./db/read";

/**
 * What the browser receives for a row: everything the table and detail show, without env values
 * or mounted ConfigMap contents (those stay server-side and only feed the scanner).
 */
export function slimEndpoint(ep: EndpointView): EndpointView {
  return {
    ...ep,
    backend: {
      ...ep.backend,
      workloads: ep.backend.workloads.map((w) => ({
        ...w,
        customResource: w.customResource ? { ...w.customResource, spec: undefined } : undefined,
        containers: w.containers.map((c) => ({
          ...c,
          env: [],
          mounts: c.mounts.map(({ mountPath, configMap, secret }) => ({ mountPath, configMap, secret })),
        })),
      })),
    },
  };
}
