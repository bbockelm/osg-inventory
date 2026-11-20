/**
 * Bring a Dependency-Track instance to the setup the OSG inventory prototype relies on.
 * Safe to re-run: each setting is compared first and only changed when it differs.
 *
 *   npx tsx prototypes/dependency-track/configure.ts [--dt http://localhost:8080] [--ui-url URL]
 *       [--webhook URL] [--publisher Webhook] [--password-file FILE] [--dry-run]
 *
 * What it sets (see README.md, "Services, and cutting the noise" and "Worklist alerts", for why):
 * - Vulnerability feeds: NVD, OSV for Go/PyPI/npm/Maven with alias sync (OSV also brings the GitHub
 *   advisories, so DT's own GitHub mirror and its token are not needed), EPSS, and the CISA and ENISA
 *   known-exploited lists. OSV's AlmaLinux feed stays off: DT 5.2 matches it across EL releases.
 * - Telemetry to the DT project off; the UI's base URL (used in alert links) when --ui-url is given.
 * - The worklist policy, and a vulnerability policy that marks AlmaLinux advisories false positives.
 * - The two worklist alert rules, only when --webhook is given (the publisher's destination URL:
 *   http://alert-sink:9000/ for the local stand-in, or a Slack/Teams/Mattermost incoming webhook).
 *   push.ts attaches each cluster project to the digest, since scheduled rules need explicit projects.
 */
import { arg, connect, LOCAL_DT, passwordFileFor, type Dt } from "./dt-client";

const DT_URL = arg("dt", LOCAL_DT).replace(/\/$/, "");
const UI_URL = arg("ui-url", DT_URL === LOCAL_DT ? "http://localhost:8081" : "");
const WEBHOOK = arg("webhook", "");
const PUBLISHER = arg("publisher", "Webhook");
const PASSWORD_FILE = arg("password-file", passwordFileFor(DT_URL));
const DRY_RUN = process.argv.includes("--dry-run");

/** The alert filter matches on this name's prefix: keep "Needs attention" at the start. */
const WORKLIST_POLICY = {
  name: "Needs attention: likely exploited (not base OS), or critical/high on a product we run",
  operator: "ANY",
  violationState: "FAIL",
  condition:
    `(vulns.exists(v, v.epss_score >= 0.1 || v.is_kev) && !component.purl.matches("^pkg:(rpm|deb|apk)/"))` +
    ` || (component.group == "osg-inventory" && vulns.exists(v, v.severity in ["CRITICAL", "HIGH"]))`,
};

const ALMALINUX_POLICY = {
  name: "AlmaLinux advisories are matched across EL releases",
  description:
    "DT 5.2 compares EL9 packages against AlmaLinux 8 and 10 fixes too (252 of 310 matches on an EL9 image). Mark them false positives.",
  author: "osg-inventory prototype",
  condition: `vuln.id.startsWith("ALSA-")`,
  analysis: {
    state: "FALSE_POSITIVE",
    details: "AlmaLinux advisory matched without regard to the EL major release.",
    suppress: true,
  },
  operation_mode: "APPLY",
};

/** Extension settings, merged into whatever else the extension has. */
const EXTENSIONS: { point: string; name: string; config: Record<string, unknown>; mirror?: string }[] = [
  { point: "vuln-data-source", name: "nvd", config: { enabled: true }, mirror: "vuln-data-sources" },
  {
    point: "vuln-data-source",
    name: "osv",
    config: { enabled: true, ecosystems: ["Go", "PyPI", "npm", "Maven"], aliasSyncEnabled: true, incrementalMirroringEnabled: false },
    mirror: "vuln-data-sources",
  },
  { point: "vuln-data-source", name: "github", config: { enabled: false } },
  { point: "kev-data-source", name: "cisa", config: { enabled: true }, mirror: "kev-data-sources" },
  { point: "kev-data-source", name: "enisa", config: { enabled: true }, mirror: "kev-data-sources" },
  { point: "vuln-analyzer", name: "internal", config: { enabled: true } },
];

const PROPERTIES: { group: string; name: string; value: string }[] = [
  { group: "telemetry", name: "submission.enabled", value: "false" },
  { group: "vuln-source", name: "epss.enabled", value: "true" },
  ...(UI_URL ? [{ group: "general", name: "base.url", value: UI_URL }] : []),
];

const ALERT_FILTER = `subject.policy_violation.condition.policy.name.startsWith("Needs attention")`;
const EVENT_RULE = "Worklist: new item";
const DIGEST_RULE = "Worklist: weekday digest";
const DIGEST_CRON = "0 14 * * 1-5"; // 14:00 UTC, 8 am US Central, weekdays

// ---------- helpers ----------

let changes = 0;
async function change(what: string, act: () => Promise<unknown>): Promise<void> {
  changes++;
  console.log(`${DRY_RUN ? "would change" : "change"}: ${what}`);
  if (!DRY_RUN) await act();
}
const ok = (what: string) => console.log(`ok: ${what}`);

/** Equal as JSON, ignoring the order of arrays of plain values (e.g. OSV ecosystems). */
function same(a: unknown, b: unknown): boolean {
  const norm = (x: unknown): unknown =>
    Array.isArray(x)
      ? x.every((v) => typeof v !== "object") ? [...x].sort() : x.map(norm)
      : x && typeof x === "object"
        ? Object.fromEntries(Object.entries(x).sort(([k1], [k2]) => k1.localeCompare(k2)).map(([k, v]) => [k, norm(v)]))
        : x;
  return JSON.stringify(norm(a)) === JSON.stringify(norm(b));
}
const differing = (cur: Record<string, unknown>, want: Record<string, unknown>) =>
  Object.keys(want).filter((k) => !same(cur[k], want[k]));

// ---------- steps ----------

async function extensions(dt: Dt): Promise<void> {
  for (const e of EXTENSIONS) {
    const p = `/v2/extension-points/${e.point}/extensions/${e.name}/config`;
    const cur = (await dt.json<{ config: Record<string, unknown> }>("GET", p)).config;
    const keys = differing(cur, e.config);
    if (!keys.length) {
      ok(`${e.point}/${e.name}`);
      continue;
    }
    await change(`${e.point}/${e.name}: ${keys.map((k) => `${k}=${JSON.stringify(e.config[k])}`).join(", ")}`, async () => {
      await dt.json("PUT", p, { config: { ...cur, ...e.config } });
      // A feed that was just turned on or changed is mirrored now rather than at its next schedule.
      if (e.mirror && e.config.enabled !== false) {
        const r = await dt.call("POST", `/v2/${e.mirror}/${e.name}/mirror-runs`);
        console.log(`  mirror run for ${e.name}: ${r.status}`);
      }
    });
  }
}

async function properties(dt: Dt): Promise<void> {
  const all = await dt.json<{ groupName: string; propertyName: string; propertyValue?: string }[]>("GET", "/v1/configProperty");
  for (const want of PROPERTIES) {
    const cur = all.find((p) => p.groupName === want.group && p.propertyName === want.name);
    if (cur?.propertyValue === want.value) {
      ok(`${want.group}.${want.name}`);
      continue;
    }
    await change(`${want.group}.${want.name}=${want.value}`, () =>
      dt.json("POST", "/v1/configProperty", { groupName: want.group, propertyName: want.name, propertyValue: want.value }),
    );
  }
  if (!UI_URL) console.log("note: pass --ui-url https://<frontend host> so alert links point at the UI");
}

interface Condition { uuid: string; subject: string; operator: string; value: string; violationType?: string }
interface Policy { uuid: string; name: string; operator: string; violationState: string; policyConditions?: Condition[] }

async function worklistPolicy(dt: Dt): Promise<void> {
  const want = WORKLIST_POLICY;
  const policies = await dt.json<Policy[]>("GET", "/v1/policy");
  let pol = policies.find((p) => p.name === want.name);
  if (!pol) {
    await change(`create policy "${want.name}"`, async () => {
      pol = await dt.json<Policy>("PUT", "/v1/policy", { name: want.name, operator: want.operator, violationState: want.violationState });
    });
    if (DRY_RUN) return;
  } else if (pol.operator !== want.operator || pol.violationState !== want.violationState) {
    const p = pol;
    await change(`policy "${want.name}": ${want.operator}/${want.violationState}`, () =>
      dt.json("POST", "/v1/policy", { ...p, operator: want.operator, violationState: want.violationState }),
    );
  }
  const conditions = pol!.policyConditions ?? [];
  const match = (c: Condition) => c.subject === "EXPRESSION" && c.value === want.condition && c.violationType === "SECURITY";
  for (const c of conditions.filter((c) => !match(c))) {
    await change(`policy "${want.name}": remove condition ${c.subject} ${c.value.slice(0, 60)}`, () =>
      dt.call("DELETE", `/v1/policy/condition/${c.uuid}`),
    );
  }
  if (conditions.some(match)) ok(`policy "${want.name}"`);
  else {
    await change(`policy "${want.name}": set its CEL condition`, () =>
      dt.json("PUT", `/v1/policy/${pol!.uuid}/condition`, {
        subject: "EXPRESSION",
        operator: "MATCHES",
        value: want.condition,
        violationType: "SECURITY",
      }),
    );
  }
}

async function vulnPolicy(dt: Dt): Promise<void> {
  const want = ALMALINUX_POLICY;
  const list = await dt.json<{ items: { uuid: string; name: string }[] }>("GET", "/v2/vuln-policies?limit=1000");
  const found = list.items.find((p) => p.name === want.name);
  if (!found) {
    await change(`create vulnerability policy "${want.name}"`, () => dt.json("POST", "/v2/vuln-policies", want));
    return;
  }
  const cur = await dt.json<Record<string, unknown>>("GET", `/v2/vuln-policies/${found.uuid}`);
  const keys = differing(cur, want);
  if (!keys.length) {
    ok(`vulnerability policy "${want.name}"`);
    return;
  }
  await change(`vulnerability policy "${want.name}": ${keys.join(", ")}`, () =>
    dt.json("PUT", `/v2/vuln-policies/${found.uuid}`, { ...want, priority: cur.priority ?? 0 }),
  );
}

interface Rule {
  uuid: string; name: string; enabled: boolean; notifyOn?: string[]; publisherConfig?: string; filterExpression?: string;
  scheduleCron?: string; scheduleSkipUnchanged?: boolean; notifyChildren?: boolean; logSuccessfulPublish?: boolean;
  publisher?: { uuid: string; name: string }; projects?: { uuid: string; name: string }[];
}

async function alertRules(dt: Dt): Promise<void> {
  if (!WEBHOOK) {
    console.log("skip: alert rules (pass --webhook URL to create or update them)");
    return;
  }
  const publishers = await dt.json<{ uuid: string; name: string }[]>("GET", "/v1/notification/publisher");
  const publisher = publishers.find((p) => p.name === PUBLISHER);
  if (!publisher) throw new Error(`no notification publisher named "${PUBLISHER}" (have: ${publishers.map((p) => p.name).join(", ")})`);
  const publisherConfig = JSON.stringify({ destinationUrl: WEBHOOK });
  const common = { scope: "PORTFOLIO", notificationLevel: "INFORMATIONAL", publisher: { uuid: publisher.uuid } };
  const wanted = [
    {
      name: EVENT_RULE,
      create: "/v1/notification/rule",
      fields: { enabled: true, notifyOn: ["POLICY_VIOLATION"], filterExpression: ALERT_FILTER, logSuccessfulPublish: true },
    },
    {
      name: DIGEST_RULE,
      create: "/v1/notification/rule/scheduled",
      fields: { enabled: true, notifyOn: ["NEW_POLICY_VIOLATIONS_SUMMARY"], scheduleCron: DIGEST_CRON, scheduleSkipUnchanged: true, notifyChildren: true },
    },
  ];
  const rules = await dt.json<Rule[]>("GET", "/v1/notification/rule");
  for (const w of wanted) {
    let rule = rules.find((r) => r.name === w.name);
    const fields: Record<string, unknown> = { ...w.fields, publisherConfig };
    if (!rule) {
      await change(`create alert rule "${w.name}" -> ${PUBLISHER}`, async () => {
        rule = await dt.json<Rule>("PUT", w.create, { name: w.name, ...common });
      });
      if (DRY_RUN) continue;
    }
    const cur = rule as unknown as Record<string, unknown>;
    const keys = differing(cur, fields).filter((k) => k !== "publisherConfig" || !same(JSON.parse(String(cur.publisherConfig ?? "{}")), { destinationUrl: WEBHOOK }));
    const wrongPublisher = rule!.publisher?.uuid !== publisher.uuid;
    if (!keys.length && !wrongPublisher) {
      ok(`alert rule "${w.name}"`);
      continue;
    }
    // Only name the keys: publisherConfig may hold a Slack/Teams webhook URL, which is a secret.
    await change(`alert rule "${w.name}": ${[...keys, ...(wrongPublisher ? ["publisher"] : [])].join(", ")}`, () =>
      dt.json("POST", "/v1/notification/rule", { ...rule, ...fields, publisher: { uuid: publisher.uuid } }),
    );
  }
}

async function main() {
  const dt = await connect(DT_URL, PASSWORD_FILE);
  console.log(`Dependency-Track at ${dt.url} as ${dt.auth}${DRY_RUN ? " (dry run: nothing is changed)" : ""}`);
  await extensions(dt);
  await properties(dt);
  await worklistPolicy(dt);
  await vulnPolicy(dt);
  await alertRules(dt);
  console.log(changes ? `${changes} ${DRY_RUN ? "change(s) to make" : "change(s) made"}` : "already configured: nothing to change");
}

main().catch((e) => {
  console.error(e instanceof Error ? e.message : e);
  process.exit(1);
});
