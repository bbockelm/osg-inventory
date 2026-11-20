// Stand-in for the security team's channel: receives Dependency-Track webhook notifications,
// logs a one-line summary per alert and lists them, newest first, at GET / (http://localhost:8082).
// Replace it by pointing the notification rule at Slack, Teams, Mattermost or email.
import fs from "node:fs";
import http from "node:http";

const LOG = process.env.ALERT_LOG ?? "/data/alerts.jsonl";
const MAX_BODY = 5 * 1024 * 1024;

function summarize(body) {
  const n = body?.notification ?? body ?? {};
  const s = n.subject ?? {};
  const pv = s.policyViolation ?? s.policy_violation;
  const policy = pv?.policyCondition?.policy?.name ?? pv?.condition?.policy?.name;
  const comp = s.component ? `${s.component.name}@${s.component.version ?? "?"}` : "";
  const proj = s.project ? `${s.project.name} ${s.project.version ?? ""}`.trim() : "";
  return [n.group, n.level, comp && `${comp} on ${proj}`, policy && `(${policy})`, !comp && n.title].filter(Boolean).join(" ");
}

http
  .createServer((req, res) => {
    if (req.method === "GET") {
      const lines = fs.existsSync(LOG) ? fs.readFileSync(LOG, "utf8").trim().split("\n").filter(Boolean) : [];
      const rows = lines.reverse().map((l) => {
        const a = JSON.parse(l);
        return `${a.received}  ${a.summary}`;
      });
      res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
      res.end(`${rows.length} alerts received (newest first)\n\n${rows.join("\n")}\n`);
      return;
    }
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size <= MAX_BODY) chunks.push(c);
    });
    req.on("end", () => {
      let body = null;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        body = { unparsed: Buffer.concat(chunks).toString("utf8").slice(0, 2000) };
      }
      const entry = { received: new Date().toISOString(), summary: summarize(body), body };
      fs.appendFileSync(LOG, JSON.stringify(entry) + "\n");
      console.log(`alert: ${entry.summary}`);
      res.writeHead(204);
      res.end();
    });
  })
  .listen(9000, () => console.log("alert sink listening on :9000"));
