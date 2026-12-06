/** Human names and one-line explanations of the codes the API returns. Unknown codes show as is. */

export const CHANGE_KINDS: Record<string, string> = {
  added: "Added",
  removed: "Removed",
  revived: "Back again",
  changed: "Changed",
  first_scan: "First scan",
  component_added: "Software found",
  component_removed: "Software gone",
  version_changed: "Version changed",
  check_changed: "Live check changed",
  eol_changed: "End of life changed",
  topology_updated: "Topology updated",
};

export function changeKindLabel(kind: string): string {
  return CHANGE_KINDS[kind] ?? kind.replace(/_/g, " ");
}

/** Every finding the server derives, most urgent first, with what it means. */
export const FINDINGS: { code: string; label: string; explain: (days: number) => string }[] = [
  { code: "cert_expired", label: "Certificate expired", explain: () => "The certificate is past its expiry date." },
  { code: "cert_expiring", label: "Certificate expiring", explain: (d) => `The certificate expires within ${d} days.` },
  { code: "redirect_to_http", label: "HTTPS redirects to HTTP", explain: () => "HTTPS answers with a redirect to plain HTTP." },
  { code: "plain_http", label: "Plain HTTP", explain: () => "Plain HTTP that answers without redirecting to HTTPS." },
  { code: "cert_untrusted", label: "Untrusted certificate", explain: () => "The chain does not verify against the system roots." },
  { code: "cert_name_mismatch", label: "Wrong certificate name", explain: () => "The certificate does not cover the host name." },
  { code: "legacy_tls", label: "Accepts TLS 1.0/1.1", explain: () => "A TLS 1.0 or TLS 1.1 handshake succeeds." },
  { code: "old_tls", label: "Old TLS negotiated", explain: () => "The negotiated protocol is older than TLS 1.2." },
  { code: "version_header", label: "Version in headers", explain: () => "A response header names a software version." },
  { code: "no_hsts", label: "No HSTS", explain: () => "HTTPS without a Strict-Transport-Security header." },
  { code: "tls_error", label: "TLS failed", explain: () => "The TLS handshake failed." },
  { code: "http_error", label: "HTTP failed", explain: () => "GET / did not get an answer." },
  { code: "unreachable", label: "Unreachable", explain: () => "No TCP connection to the port." },
  { code: "dns_error", label: "DNS error", explain: () => "The host name does not resolve." },
  { code: "not_public", label: "Not public", explain: () => "Resolves only to private addresses, so it was not contacted." },
];

export function findingLabel(code: string): string {
  return FINDINGS.find((f) => f.code === code)?.label ?? code.replace(/_/g, " ");
}

export const CHECK_STATUSES: Record<string, string> = {
  ok: "ok",
  dns_error: "DNS error",
  not_public: "not public",
  unreachable: "unreachable",
  tls_error: "TLS error",
  http_error: "HTTP error",
};

export const EOL_STATUSES: { code: string; label: string; explain: string }[] = [
  { code: "eol", label: "End of life", explain: "Past its end-of-life date." },
  { code: "approaching", label: "Approaching", explain: "Reaches end of life within 180 days." },
  { code: "unknown", label: "Unknown", explain: "No product, version or lifecycle to judge by." },
  { code: "distro-supported", label: "Supported by the distribution", explain: "Upstream may have ended, but the distribution release still supports its package." },
  { code: "supported", label: "Supported", explain: "Within its release cycle's support." },
];

export function eolStatusLabel(code: string): string {
  return EOL_STATUSES.find((s) => s.code === code)?.label ?? code;
}

export const EOL_BASES: { code: string; label: string; explain: string }[] = [
  {
    code: "distro",
    label: "distribution",
    explain:
      "A package built by the image's distribution (RHEL, AlmaLinux, Rocky, Debian, Ubuntu, Alpine, …), and each image's operating system: the distribution release's lifecycle decides.",
  },
  {
    code: "distro-module",
    label: "distribution module",
    explain:
      "A RHEL AppStream module package. Module streams have shorter lifecycles endoflife.date does not list, so it stays unknown unless the distribution release has ended.",
  },
  {
    code: "third-party",
    label: "third-party package",
    explain: "A package the distribution did not build (EPEL, the OSG repository, vendor repositories): upstream's lifecycle decides.",
  },
  {
    code: "upstream",
    label: "upstream",
    explain: "Not a distribution package, or a different version than the distribution's: the upstream product's release cycle decides.",
  },
  { code: "none", label: "no product", explain: "endoflife.date lists no product for it, so the status is unknown." },
];

export function eolBasisLabel(code: string): string {
  return EOL_BASES.find((b) => b.code === code)?.label ?? code;
}

export const OBSERVE_SOURCES: Record<string, string> = {
  ce: "HTCondor-CE collector",
  ospool: "OSPool central manager",
  pelican: "Pelican director",
};

export function observeSourceLabel(source: string): string {
  return OBSERVE_SOURCES[source] ?? source;
}
