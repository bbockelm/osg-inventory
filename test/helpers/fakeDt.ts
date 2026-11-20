/**
 * In-memory stand-in for the parts of Dependency-Track's REST API the push uses, behind a fetch
 * function. Enough of DT's behavior to test the push: projects by name and version, properties,
 * BOM uploads, notification rules, and the X-Api-Key check.
 */
export interface FakeProject {
  uuid: string;
  name: string;
  version?: string;
  classifier?: string;
  collectionLogic?: string;
  active: boolean;
  isLatest: boolean;
  description?: string;
  parent?: string;
  tags: string[];
  externalReferences?: unknown;
  properties: Map<string, string>;
}

export function fakeDt(o: { apiKey?: string; rules?: "forbidden" | { name: string }[]; failBom?: boolean } = {}) {
  const apiKey = o.apiKey ?? "odt_test";
  const projects: FakeProject[] = [];
  const boms: { project: string; bom: unknown }[] = [];
  const rules = o.rules === "forbidden" ? null : (o.rules ?? []).map((r, i) => ({ uuid: `rule-${i}`, name: r.name, projects: [] as string[] }));
  const calls: string[] = [];
  let next = 1;

  const json = (status: number, body?: unknown) =>
    new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  // Like DT 5.2.2: a collection project (cluster, namespace) comes back without a classifier.
  const view = (p: FakeProject) => ({
    uuid: p.uuid,
    name: p.name,
    version: p.version,
    classifier: p.collectionLogic ? undefined : p.classifier,
    collectionLogic: p.collectionLogic,
    active: p.active,
    isLatest: p.isLatest,
    description: p.description,
    tags: p.tags.map((name) => ({ name })),
  });
  const byUuid = (uuid: string) => projects.find((p) => p.uuid === uuid);

  const fetch = async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
    const url = new URL(String(input));
    const method = (init.method ?? "GET").toUpperCase();
    const p = url.pathname.replace(/^\/api/, "");
    calls.push(`${method} ${p}`);
    const headers = new Headers(init.headers);
    if (headers.get("x-api-key") !== apiKey) return json(401);
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    const q = url.searchParams;
    let m: RegExpExecArray | null;

    if (method === "GET" && p === "/v1/project/lookup") {
      const found = projects.find((x) => x.name === q.get("name") && (x.version ?? null) === (q.get("version") ?? null));
      return found ? json(200, view(found)) : json(404);
    }
    if (method === "GET" && p === "/v1/project") {
      let list = projects;
      if (q.get("name")) list = list.filter((x) => x.name === q.get("name"));
      if (q.get("excludeInactive") === "true") list = list.filter((x) => x.active);
      const size = Number(q.get("pageSize") ?? 100);
      const page = Number(q.get("pageNumber") ?? 1);
      return json(200, list.slice((page - 1) * size, page * size).map(view));
    }
    if (method === "PUT" && p === "/v1/project") {
      if (projects.some((x) => x.name === body.name && (x.version ?? null) === (body.version ?? null))) return json(409);
      const proj: FakeProject = {
        uuid: `p-${next++}`,
        name: body.name,
        version: body.version,
        classifier: body.classifier,
        collectionLogic: body.collectionLogic,
        active: body.active ?? true,
        isLatest: body.isLatest ?? false,
        description: body.description,
        parent: body.parent?.uuid,
        tags: (body.tags ?? []).map((t: { name: string }) => t.name),
        externalReferences: body.externalReferences,
        properties: new Map(),
      };
      projects.push(proj);
      return json(201, view(proj));
    }
    if (method === "POST" && p === "/v1/project") {
      const proj = byUuid(body.uuid);
      if (!proj) return json(404);
      Object.assign(proj, {
        name: body.name,
        version: body.version,
        classifier: body.classifier,
        active: body.active ?? proj.active,
        isLatest: body.isLatest ?? proj.isLatest,
        description: body.description,
        parent: body.parent?.uuid,
        tags: (body.tags ?? []).map((t: { name: string }) => t.name),
        externalReferences: body.externalReferences,
      });
      return json(200, view(proj));
    }
    if (method === "PATCH" && (m = /^\/v1\/project\/([^/]+)$/.exec(p))) {
      const proj = byUuid(m[1]);
      if (!proj) return json(404);
      // Like DT: name and version together are unique.
      if ("version" in body && projects.some((x) => x !== proj && x.name === proj.name && x.version === body.version)) return json(409);
      for (const k of ["version", "active", "isLatest"] as const) if (k in body) Object.assign(proj, { [k]: body[k] });
      return json(200, view(proj));
    }
    if ((m = /^\/v1\/project\/([^/]+)\/property$/.exec(p))) {
      const proj = byUuid(m[1]);
      if (!proj) return json(404);
      if (method === "GET") {
        return json(200, [...proj.properties].map(([propertyName, propertyValue]) => ({ groupName: "osg", propertyName, propertyValue })));
      }
      if (body.groupName !== "osg") return json(400);
      if (method === "PUT" && proj.properties.has(body.propertyName)) return json(409);
      if (method === "POST" && !proj.properties.has(body.propertyName)) return json(404);
      proj.properties.set(body.propertyName, body.propertyValue);
      return json(method === "PUT" ? 201 : 200, body);
    }
    if (method === "PUT" && p === "/v1/bom") {
      if (!byUuid(body.project)) return json(404);
      if (o.failBom) return json(500, { error: "BOM processing unavailable" });
      boms.push({ project: body.project, bom: JSON.parse(Buffer.from(body.bom, "base64").toString("utf8")) });
      return json(200, { token: `t-${boms.length}` });
    }
    if (method === "GET" && p === "/v1/notification/rule") {
      return rules ? json(200, rules.map((r) => ({ ...r, projects: r.projects.map((uuid) => ({ uuid })) }))) : json(403);
    }
    if (method === "POST" && (m = /^\/v1\/notification\/rule\/([^/]+)\/project\/([^/]+)$/.exec(p))) {
      const rule = rules?.find((r) => r.uuid === m![1]);
      if (!rule) return json(403);
      rule.projects.push(m[2]);
      return json(200);
    }
    return json(404, { error: `fake DT has no ${method} ${p}` });
  };

  return {
    fetch: fetch as typeof globalThis.fetch,
    /** Make BOM uploads fail (true) or work again (false). */
    failBoms: (v: boolean) => {
      o.failBom = v;
    },
    projects,
    boms,
    rules,
    calls,
    apiKey,
    /** Endpoint projects (one per endpoint and image), as "name@version" with an inactive mark. */
    containers: () =>
      projects
        .filter((x) => x.classifier === "CONTAINER")
        .map((x) => `${x.name}@${x.version}${x.active ? "" : " (inactive)"}`)
        .sort(),
    project: (name: string, version?: string) => projects.find((x) => x.name === name && (version === undefined || x.version === version)),
    remove: (uuid: string) => projects.splice(projects.findIndex((x) => x.uuid === uuid), 1),
  };
}
