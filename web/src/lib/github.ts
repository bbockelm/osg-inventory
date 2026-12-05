function githubBase(repoUrl: string): string | null {
  const m =
    /^(?:ssh:\/\/)?git@github\.com[:/]([^/]+)\/([^/]+?)(?:\.git)?\/?$/i.exec(repoUrl.trim()) ??
    /^https?:\/\/github\.com\/([^/]+)\/([^/]+?)(?:\.git)?\/?$/i.exec(repoUrl.trim());
  return m ? `https://github.com/${m[1]}/${m[2]}` : null;
}

export function githubTreeUrl(repoUrl: string, sha: string, path: string): string | null {
  const base = githubBase(repoUrl);
  if (!base || path.startsWith("helmrelease:")) return null;
  const p = path.replace(/^\/+/, "").replace(/\/+$/, "");
  return `${base}/tree/${sha}/${p}`;
}

export function githubCommitUrl(repoUrl: string, sha: string): string | null {
  const base = githubBase(repoUrl);
  return base ? `${base}/commit/${sha}` : null;
}
