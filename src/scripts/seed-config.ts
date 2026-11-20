import { DEFAULT_CLUSTERS, renderSeedConfig } from "@/worker/render/seed";

const args = process.argv.slice(2);
const repoPath = args.find((a) => !a.startsWith("--"));
const urlIdx = args.indexOf("--repo-url");
const repoUrl = urlIdx >= 0 ? args[urlIdx + 1] : "ssh://git@github.com/opensciencegrid/tiger-osg-config.git";

if (!repoPath) {
  console.error("usage: seed-config <path-to-gitops-repo> [--repo-url URL]");
  process.exit(2);
}
process.stdout.write(renderSeedConfig(repoPath, repoUrl, DEFAULT_CLUSTERS));
