/* eslint-disable @typescript-eslint/no-explicit-any */
import type { Backend, BackendWorkload, ContainerInfo, K8sObject } from "@/lib/types";
import { matchOperator } from "./operators";

export const TRUNCATED = "…[truncated]";
const ENV_CAP = 512;
const CM_FILE_CAP = 4096;
const CM_CONTAINER_CAP = 16384;

const WORKLOAD_KINDS = new Set(["Deployment", "StatefulSet", "DaemonSet"]);

export function truncate(s: string, cap: number): string {
  return s.length > cap ? s.slice(0, cap) + TRUNCATED : s;
}

function envEntry(e: any): ContainerInfo["env"][number] {
  if (e.value !== undefined) return { name: e.name, value: truncate(String(e.value), ENV_CAP) };
  const vf = e.valueFrom ?? {};
  if (vf.secretKeyRef) return { name: e.name, from: `secret:${vf.secretKeyRef.name}/${vf.secretKeyRef.key}` };
  if (vf.configMapKeyRef) return { name: e.name, from: `configMap:${vf.configMapKeyRef.name}/${vf.configMapKeyRef.key}` };
  if (vf.fieldRef) return { name: e.name, from: `field:${vf.fieldRef.fieldPath}` };
  if (vf.resourceFieldRef) return { name: e.name, from: `resource:${vf.resourceFieldRef.resource}` };
  return { name: e.name };
}

function findConfigMap(scope: K8sObject[], name: string): K8sObject | undefined {
  return scope.find((o) => o.kind === "ConfigMap" && o.metadata.name === name);
}

function configMapData(cm: K8sObject, items: any[] | undefined, budget: { left: number }): Record<string, string> {
  const data = cm.data ?? {};
  const keys = items && items.length > 0 ? items.map((i) => i.key) : Object.keys(data);
  const out: Record<string, string> = {};
  for (const k of keys) {
    if (budget.left <= 0) break;
    const v = data[k];
    if (v === undefined) continue;
    const cap = Math.min(CM_FILE_CAP, budget.left);
    out[k] = truncate(v, cap);
    budget.left -= Math.min(v.length, cap);
  }
  return out;
}

function mountsFor(c: any, podSpec: any, scope: K8sObject[]): ContainerInfo["mounts"] {
  const volumes = new Map<string, any>((podSpec.volumes ?? []).map((v: any) => [v.name, v]));
  const budget = { left: CM_CONTAINER_CAP };
  const out: ContainerInfo["mounts"] = [];
  for (const vm of c.volumeMounts ?? []) {
    const vol = volumes.get(vm.name);
    if (!vol) continue;
    if (vol.configMap?.name) {
      const m: ContainerInfo["mounts"][number] = { mountPath: vm.mountPath, configMap: vol.configMap.name };
      const cmObj = findConfigMap(scope, vol.configMap.name);
      if (cmObj) m.configMapData = configMapData(cmObj, vol.configMap.items, budget);
      out.push(m);
    } else if (vol.secret?.secretName) {
      out.push({ mountPath: vm.mountPath, secret: vol.secret.secretName });
    } else if (vol.projected?.sources) {
      for (const src of vol.projected.sources) {
        if (src.configMap?.name) {
          const m: ContainerInfo["mounts"][number] = { mountPath: vm.mountPath, configMap: src.configMap.name };
          const cmObj = findConfigMap(scope, src.configMap.name);
          if (cmObj) m.configMapData = configMapData(cmObj, src.configMap.items, budget);
          out.push(m);
        } else if (src.secret?.name) {
          out.push({ mountPath: vm.mountPath, secret: src.secret.name });
        }
      }
    }
  }
  return out;
}

function ownsPort(c: any, port: string | number): boolean {
  return (c.ports ?? []).some((p: any) => (typeof port === "number" ? p.containerPort === port : p.name === port));
}

export function containerInfos(podSpec: any, scope: K8sObject[], primaryPort?: string | number): ContainerInfo[] {
  const containers: any[] = podSpec?.containers ?? [];
  let primaryIdx = primaryPort === undefined ? -1 : containers.findIndex((c) => ownsPort(c, primaryPort));
  if (primaryIdx < 0) primaryIdx = 0;
  return containers.map((c, i) => {
    const info: ContainerInfo = {
      name: c.name,
      image: c.image ?? "",
      primary: i === primaryIdx,
      ports: (c.ports ?? []).map((p: any) => {
        const out: ContainerInfo["ports"][number] = { containerPort: Number(p.containerPort) };
        if (p.name) out.name = p.name;
        if (p.hostPort !== undefined) out.hostPort = Number(p.hostPort);
        if (p.protocol) out.protocol = p.protocol;
        return out;
      }),
      env: [
        ...(c.env ?? []).map(envEntry),
        ...(c.envFrom ?? []).map((ef: any) => ({
          name: "*",
          from: ef.secretRef ? `secret:${ef.secretRef.name}` : `configMap:${ef.configMapRef?.name}`,
        })),
      ],
      mounts: mountsFor(c, podSpec, scope),
    };
    if (c.command) info.command = c.command.map(String);
    if (c.args) info.args = c.args.map(String);
    return info;
  });
}

function labelsMatch(selector: Record<string, string>, labels: Record<string, string> | undefined): boolean {
  return Object.entries(selector).every(([k, v]) => labels?.[k] === v);
}

const POD_NAME = "statefulset.kubernetes.io/pod-name";

/** Selector match against a workload's pod template, understanding the per-pod label StatefulSets add at runtime. */
function workloadMatches(selector: Record<string, string>, w: K8sObject): boolean {
  const podName = selector[POD_NAME];
  if (podName !== undefined) {
    const prefix = `${w.metadata.name}-`;
    if (w.kind !== "StatefulSet" || !podName.startsWith(prefix) || !/^\d+$/.test(podName.slice(prefix.length))) return false;
    const rest = { ...selector };
    delete rest[POD_NAME];
    return labelsMatch(rest, w.spec?.template?.metadata?.labels);
  }
  return labelsMatch(selector, w.spec?.template?.metadata?.labels);
}

export function mountedConfigMaps(podSpec: any, scope: K8sObject[]): K8sObject[] {
  const names = new Set<string>();
  for (const v of podSpec?.volumes ?? []) {
    if (v.configMap?.name) names.add(v.configMap.name);
    for (const s of v.projected?.sources ?? []) if (s.configMap?.name) names.add(s.configMap.name);
  }
  return [...names].map((n) => findConfigMap(scope, n)).filter((o): o is K8sObject => Boolean(o));
}

export function resolveBackend(
  serviceRefs: { name: string; port: string | number }[],
  scope: K8sObject[],
): { backend: Backend; related: K8sObject[] } {
  const workloads: BackendWorkload[] = [];
  const related: K8sObject[] = [];
  const reasons: string[] = [];
  const seenWorkloads = new Set<string>();
  const addRelated = (o: K8sObject) => {
    if (!related.includes(o)) related.push(o);
  };

  for (const ref of serviceRefs) {
    const svc = scope.find((o) => o.kind === "Service" && o.metadata.name === ref.name);
    if (!svc) {
      const op = matchOperator(ref.name, scope);
      if (op) {
        addRelated(op.cr);
        const k = `${op.workload.kind}/${op.workload.name}/${op.workload.containers[0].name}`;
        if (!seenWorkloads.has(k)) {
          seenWorkloads.add(k);
          workloads.push(op.workload);
        }
      } else {
        reasons.push(`service ${ref.name} not found`);
      }
      continue;
    }
    addRelated(svc);
    const selector = svc.spec?.selector;
    if (!selector || Object.keys(selector).length === 0) {
      reasons.push(`service ${ref.name} has no selector`);
      continue;
    }
    const ports: any[] = svc.spec?.ports ?? [];
    const sp =
      (ref.port === "*"
        ? ports[0]
        : ports.find((p) => (typeof ref.port === "number" ? p.port === ref.port : p.name === ref.port))) ?? ports[0];
    const targetPort: string | number | undefined = sp ? (sp.targetPort ?? sp.port) : undefined;

    const matches = scope.filter((o) => WORKLOAD_KINDS.has(o.kind) && workloadMatches(selector, o));
    if (matches.length === 0) {
      reasons.push(`no workload matches the selector of service ${ref.name}`);
      continue;
    }
    for (const w of matches) {
      const k = `${w.kind}/${w.metadata.name}`;
      if (seenWorkloads.has(k)) continue;
      seenWorkloads.add(k);
      addRelated(w);
      const podSpec = w.spec?.template?.spec;
      for (const cmObj of mountedConfigMaps(podSpec, scope)) addRelated(cmObj);
      workloads.push({ kind: w.kind, name: w.metadata.name, containers: containerInfos(podSpec, scope, targetPort) });
    }
  }

  const backend: Backend = { services: serviceRefs, workloads };
  if (workloads.length === 0) backend.unresolved = reasons.join("; ") || "no backend services";
  return { backend, related };
}
