import type { EndpointView, RepoState } from "./types";

/**
 * Where an endpoint's source path lives: its own repository at its commit in a multi-repository
 * inventory, otherwise the single repository at the synced commit.
 */
export function sourceRepo(
  ep: Pick<EndpointView, "repo">,
  repoUrl: string | undefined,
  commitSha: string | undefined,
  repos: RepoState[] | undefined,
): { repoUrl?: string; commitSha?: string } {
  if (ep.repo || (repos && repos.length > 0)) {
    const r = repos?.find((x) => x.name === ep.repo);
    return { repoUrl: r?.url, commitSha: r?.commit };
  }
  return { repoUrl, commitSha };
}
