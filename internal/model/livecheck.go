package model

// Live check probes: what is tried against an address.
const (
	// ProbeDNS only resolves the host (it has no TCP port to try).
	ProbeDNS = "dns"
	// ProbeTCP connects and closes.
	ProbeTCP = "tcp"
	// ProbeTLS connects and does a TLS handshake.
	ProbeTLS = "tls"
	// ProbeHTTP sends GET / in plain HTTP.
	ProbeHTTP = "http"
	// ProbeHTTPS does a TLS handshake, then sends GET / over HTTPS.
	ProbeHTTPS = "https"
)

// Live check statuses: the first stage that failed, or ok.
const (
	CheckOK          = "ok"
	CheckDNSError    = "dns_error"
	CheckNotPublic   = "not_public"
	CheckUnreachable = "unreachable"
	CheckTLSError    = "tls_error"
	CheckHTTPError   = "http_error"
)

// Live check findings, derived from a result when it is read.
const (
	FindingDNSError      = "dns_error"
	FindingUnreachable   = "unreachable"
	FindingTLSError      = "tls_error"
	FindingHTTPError     = "http_error"
	FindingCertExpired   = "cert_expired"
	FindingCertExpiring  = "cert_expiring"
	FindingCertUntrusted = "cert_untrusted"
	FindingCertNameWrong = "cert_name_mismatch"
	FindingLegacyTLS     = "legacy_tls"
	FindingOldTLS        = "old_tls"
	FindingVersionHeader = "version_header"
	FindingNoHSTS        = "no_hsts"
	// FindingPlainHTTP is plain HTTP that answers without redirecting to HTTPS.
	FindingPlainHTTP = "plain_http"
	FindingNotPublic = "not_public"
	// FindingRedirectToHTTP is HTTPS that redirects to plain HTTP.
	FindingRedirectToHTTP = "redirect_to_http"
)

// LiveDNS is what the host resolved to. A and AAAA are always present.
type LiveDNS struct {
	// CNAME is the canonical name when it differs from the host.
	CNAME string   `json:"cname,omitzero"`
	A     []string `json:"a"`
	AAAA  []string `json:"aaaa"`
	Error string   `json:"error,omitzero"`
}

// LiveTLS is the outcome of the TLS handshake and the certificate the server presented.
type LiveTLS struct {
	// Version is the negotiated protocol ("TLS 1.3"); empty when the handshake failed.
	Version     string `json:"version,omitzero"`
	CipherSuite string `json:"cipherSuite,omitzero"`
	Error       string `json:"error,omitzero"`
	// Subject, SANs (DNS names and IP addresses), Issuer, NotBefore and NotAfter describe the
	// leaf certificate.
	Subject   string   `json:"subject,omitzero"`
	SANs      []string `json:"sans"`
	Issuer    string   `json:"issuer,omitzero"`
	NotBefore string   `json:"notBefore,omitzero"`
	NotAfter  string   `json:"notAfter,omitzero"`
	// ChainValid is true when the chain verifies against the system roots, ignoring the host
	// name and judged within the leaf's validity period (NotAfter shows expiry); ChainError says
	// why not.
	ChainValid bool   `json:"chainValid"`
	ChainError string `json:"chainError,omitzero"`
	// HostnameMatch is true when the certificate covers the host that was checked.
	HostnameMatch bool `json:"hostnameMatch"`
	// TLS10 and TLS11 say whether a handshake limited to that version succeeded; nil when it
	// could not be tried.
	TLS10 *bool `json:"tls10"`
	TLS11 *bool `json:"tls11"`
}

// LiveHTTP is the answer to GET /. Redirects are followed only within the same scheme, host
// and port, at most a few hops; Location records the first redirect target, wherever it points.
type LiveHTTP struct {
	URL    string `json:"url"`
	Status int    `json:"status,omitzero"`
	Error  string `json:"error,omitzero"`
	// Location is the first redirect's target, resolved against URL.
	Location string `json:"location,omitzero"`
	// OffHost is true when Location points to another host. Redirects to another host, port or
	// scheme are not followed.
	OffHost bool `json:"offHost,omitzero"`
	// FinalStatus is the status after following same-origin redirects.
	FinalStatus int `json:"finalStatus,omitzero"`
	// Headers are the first response's software-identifying headers (Server, X-Powered-By, ...).
	Headers map[string]string `json:"headers"`
	// HSTS is the first response's Strict-Transport-Security header (HTTPS only).
	HSTS string `json:"hsts,omitzero"`
}

// LiveCheckResult is one live check of host:port.
type LiveCheckResult struct {
	Host  string `json:"host"`
	Port  int    `json:"port"`
	Probe string `json:"probe"`
	// Status is one of the Check* constants.
	Status string `json:"status"`
	// IP is the address that was connected to.
	IP    string    `json:"ip,omitzero"`
	Error string    `json:"error,omitzero"`
	DNS   LiveDNS   `json:"dns"`
	TLS   *LiveTLS  `json:"tls,omitempty"`
	HTTP  *LiveHTTP `json:"http,omitempty"`
}

// LiveCheck is a stored live check as the API and MCP tool show it.
type LiveCheck struct {
	// Source is "endpoint" for inventory endpoints; Subject is then the endpoint key.
	Source    string          `json:"source"`
	Subject   string          `json:"subject"`
	Address   string          `json:"address,omitzero"`
	Cluster   string          `json:"cluster,omitzero"`
	Namespace string          `json:"namespace,omitzero"`
	Type      EndpointType    `json:"type,omitzero"`
	CheckedAt string          `json:"checkedAt"`
	ChangedAt string          `json:"changedAt"`
	Findings  []string        `json:"findings"`
	Result    LiveCheckResult `json:"result"`
}

// LiveCheckRun summarizes the last finished live check run.
type LiveCheckRun struct {
	StartedAt  string `json:"startedAt"`
	FinishedAt string `json:"finishedAt"`
	// Endpoints is how many listed endpoints were considered; Targets how many distinct
	// host:port probes ran; NoAddress how many endpoints had nothing to probe; Excluded how
	// many external endpoints were left out by the scope.
	Endpoints int `json:"endpoints"`
	Targets   int `json:"targets"`
	NoAddress int `json:"noAddress"`
	Excluded  int `json:"excluded"`
	Changed   int `json:"changed"`
}

// LiveCheckReport is the answer of /api/checks and exposure_checks.
type LiveCheckReport struct {
	// LastRun is nil when no run has finished (or live checks are off).
	LastRun *LiveCheckRun `json:"lastRun"`
	// ExpiringDays is the window of the cert_expiring finding.
	ExpiringDays int `json:"expiringDays"`
	// Counts is the number of checks with each finding, over all stored checks.
	Counts map[string]int `json:"counts"`
	// Total is the number of stored checks; Matched how many the filter kept.
	Total   int         `json:"total"`
	Matched int         `json:"matched"`
	Checks  []LiveCheck `json:"checks"`
}
