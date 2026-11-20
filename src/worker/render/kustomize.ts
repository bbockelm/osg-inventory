import YAML from "yaml";
import type { K8sObject } from "@/lib/types";
import { run, toolEnv } from "../exec";

export function parseManifests(text: string): K8sObject[] {
  return YAML.parseAllDocuments(text)
    .map((d) => {
      if (d.errors.length > 0) throw new Error(`YAML parse error: ${d.errors[0].message}`);
      return d.toJS({ maxAliasCount: -1 }) as unknown;
    })
    .filter(
      (o): o is K8sObject =>
        typeof o === "object" && o !== null && !Array.isArray(o) && typeof (o as K8sObject).kind === "string",
    );
}

export async function kustomizeBuild(repoPath: string, relPath: string): Promise<K8sObject[]> {
  const bin = process.env.KUSTOMIZE_BIN ?? "kustomize";
  const { stdout } = await run(bin, ["build", "--load-restrictor", "LoadRestrictionsNone", "--", relPath], {
    cwd: repoPath,
    env: toolEnv(),
  });
  return parseManifests(stdout);
}
