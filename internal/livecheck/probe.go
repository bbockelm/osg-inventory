package livecheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// UserAgent identifies the live checks' HTTP requests.
const UserAgent = "osg-inventory-livecheck (+https://github.com/bbockelm/osg-inventory#live-checks)"

// DefaultTimeout bounds each connection attempt, handshake and HTTP exchange.
const DefaultTimeout = 5 * time.Second

// maxRedirects is how many same-origin redirects an HTTP check follows.
const maxRedirects = 3

// Resolver is the DNS lookups a Prober needs; *net.Resolver fits.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// Prober runs live checks. The zero value probes with the system resolver, system roots and
// DefaultTimeout, and only connects to publicly routable addresses.
type Prober struct {
	Resolver Resolver
	// Roots verifies certificate chains; nil means the system roots.
	Roots   *x509.CertPool
	Timeout time.Duration
	// AllowPrivate lets the prober connect to non-public addresses (tests only).
	AllowPrivate bool
	Now          func() time.Time
}

func (p *Prober) resolver() Resolver {
	if p.Resolver == nil {
		return net.DefaultResolver
	}
	return p.Resolver
}

func (p *Prober) timeout() time.Duration {
	if p.Timeout <= 0 {
		return DefaultTimeout
	}
	return p.Timeout
}

func (p *Prober) now() time.Time {
	if p.Now == nil {
		return time.Now()
	}
	return p.Now()
}

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"),
}

// IsPublic reports whether ip is a publicly routable unicast address: not loopback, private,
// link-local, CGNAT, multicast, documentation, benchmarking, reserved, or a v6 transition
// prefix that embeds another address.
func IsPublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// errText describes a network error without the local address or ephemeral port, so that the
// same failure reads the same on every run.
func errText(err error) string {
	var ne net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset"
	case errors.Is(err, syscall.EHOSTUNREACH):
		return "host unreachable"
	case errors.Is(err, syscall.ENETUNREACH):
		return "network unreachable"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return "no such host"
		}
		return dnsErr.Err
	}
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return "tls alert: " + alert.Error()
	}
	var recHdr tls.RecordHeaderError
	if errors.As(err, &recHdr) {
		return "not TLS: " + recHdr.Msg
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Err != nil {
		return errText(opErr.Err)
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return errText(urlErr.Err)
	}
	if errors.Is(err, net.ErrClosed) || err.Error() == "EOF" || strings.HasSuffix(err.Error(), ": EOF") {
		return "connection closed"
	}
	return err.Error()
}

// resolve fills r.DNS and returns the address to connect to: the first public IPv4 address,
// else the first public IPv6 one. ok is false when r.Status was set to a failure.
func (p *Prober) resolve(ctx context.Context, r *model.LiveCheckResult) (netip.Addr, bool) {
	r.DNS = model.LiveDNS{A: []string{}, AAAA: []string{}}
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(r.Host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		lctx, cancel := context.WithTimeout(ctx, p.timeout())
		defer cancel()
		ips, err := p.resolver().LookupIPAddr(lctx, r.Host)
		if err != nil {
			r.Status, r.DNS.Error = model.CheckDNSError, errText(err)
			return netip.Addr{}, false
		}
		for _, ip := range ips {
			if a, ok := netip.AddrFromSlice(ip.IP); ok {
				addrs = append(addrs, a.Unmap())
			}
		}
		if cname, err := p.resolver().LookupCNAME(lctx, r.Host); err == nil {
			cname = strings.TrimSuffix(strings.ToLower(cname), ".")
			if cname != "" && cname != r.Host {
				r.DNS.CNAME = cname
			}
		}
	}
	slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })
	addrs = slices.Compact(addrs)
	var v4, v6 netip.Addr
	for _, a := range addrs {
		if a.Is4() {
			r.DNS.A = append(r.DNS.A, a.String())
		} else {
			r.DNS.AAAA = append(r.DNS.AAAA, a.String())
		}
		if !p.AllowPrivate && !IsPublic(a) {
			continue
		}
		if a.Is4() && !v4.IsValid() {
			v4 = a
		}
		if a.Is6() && !v6.IsValid() {
			v6 = a
		}
	}
	if len(addrs) == 0 {
		r.Status, r.DNS.Error = model.CheckDNSError, "no addresses"
		return netip.Addr{}, false
	}
	switch {
	case v4.IsValid():
		return v4, true
	case v6.IsValid():
		return v6, true
	}
	r.Status = model.CheckNotPublic
	return netip.Addr{}, false
}

// Check probes one target. It never returns an error: failures are recorded in the result.
func (p *Prober) Check(ctx context.Context, t Target) model.LiveCheckResult {
	r := model.LiveCheckResult{Host: t.Host, Port: t.Port, Probe: t.Probe, Status: model.CheckOK}
	ip, ok := p.resolve(ctx, &r)
	if !ok || t.Probe == model.ProbeDNS {
		return r
	}
	r.IP = ip.String()
	addr := net.JoinHostPort(r.IP, strconv.Itoa(t.Port))

	conn, err := p.dial(ctx, addr)
	if err != nil {
		r.Status, r.Error = model.CheckUnreachable, errText(err)
		return r
	}
	switch t.Probe {
	case model.ProbeTCP, model.ProbeHTTP:
		_ = conn.Close()
	case model.ProbeTLS, model.ProbeHTTPS:
		r.TLS = p.handshake(ctx, conn, t.Host)
		if r.TLS.Version == "" {
			r.Status = model.CheckTLSError
			return r
		}
		r.TLS.TLS10 = p.acceptsVersion(ctx, addr, t.Host, tls.VersionTLS10)
		r.TLS.TLS11 = p.acceptsVersion(ctx, addr, t.Host, tls.VersionTLS11)
	}
	if t.Probe == model.ProbeHTTP || t.Probe == model.ProbeHTTPS {
		r.HTTP = p.get(ctx, addr, t)
		if r.HTTP.Error != "" {
			r.Status = model.CheckHTTPError
		}
	}
	return r
}

func (p *Prober) dial(ctx context.Context, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: p.timeout()}
	return d.DialContext(ctx, "tcp", addr)
}

// serverName is the SNI to send: the host, unless it is an IP address.
func serverName(host string) string {
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	return host
}

// handshake does a TLS handshake on conn (closing it) and describes the outcome. The
// certificate is checked separately from the handshake, so that an invalid one is still
// described.
func (p *Prober) handshake(ctx context.Context, conn net.Conn, host string) *model.LiveTLS {
	out := &model.LiveTLS{SANs: []string{}}
	//nolint:gosec // G402: the certificate is verified below, separately, to report what is wrong with it
	tc := tls.Client(conn, &tls.Config{ServerName: serverName(host), InsecureSkipVerify: true})
	defer func() { _ = tc.Close() }()
	hctx, cancel := context.WithTimeout(ctx, p.timeout())
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		out.Error = errText(err)
		return out
	}
	st := tc.ConnectionState()
	out.Version = tls.VersionName(st.Version)
	out.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
	if len(st.PeerCertificates) == 0 {
		out.ChainError = "no certificate"
		return out
	}
	leaf := st.PeerCertificates[0]
	out.Subject = leaf.Subject.String()
	out.Issuer = leaf.Issuer.String()
	out.NotBefore = model.FormatTime(leaf.NotBefore)
	out.NotAfter = model.FormatTime(leaf.NotAfter)
	out.SANs = append(out.SANs, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		out.SANs = append(out.SANs, ip.String())
	}
	inter := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	// Trust is judged within the leaf's validity period: expiry is reported by NotAfter.
	at := p.now()
	if at.After(leaf.NotAfter) {
		at = leaf.NotAfter
	}
	if at.Before(leaf.NotBefore) {
		at = leaf.NotBefore
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: p.Roots, Intermediates: inter, CurrentTime: at})
	out.ChainValid = err == nil
	if err != nil {
		out.ChainError = err.Error()
	}
	out.HostnameMatch = leaf.VerifyHostname(host) == nil
	return out
}

// legacySuites is every cipher suite Go implements, insecure ones included: a server that
// accepts TLS 1.0 may only offer CBC, RSA key exchange or 3DES suites.
func legacySuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

// acceptsVersion reports whether a handshake limited to version succeeds; nil when the
// connection itself failed.
func (p *Prober) acceptsVersion(ctx context.Context, addr, host string, version uint16) *bool {
	conn, err := p.dial(ctx, addr)
	if err != nil {
		return nil
	}
	//nolint:gosec // G402: this probe only tests whether the server accepts an old protocol version
	tc := tls.Client(conn, &tls.Config{
		ServerName: serverName(host), InsecureSkipVerify: true,
		MinVersion: version, MaxVersion: version, CipherSuites: legacySuites(),
	})
	defer func() { _ = tc.Close() }()
	hctx, cancel := context.WithTimeout(ctx, p.timeout())
	defer cancel()
	ok := tc.HandshakeContext(hctx) == nil
	return &ok
}

// identifyingHeaders are response headers that name server software.
var identifyingHeaders = []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"}

// get sends GET / to the target over a connection to addr, following redirects only while they
// stay on the same scheme, host and port.
func (p *Prober) get(ctx context.Context, addr string, t Target) *model.LiveHTTP {
	scheme := "http"
	if t.Probe == model.ProbeHTTPS {
		scheme = "https"
	}
	hostport := t.Host
	if ip, err := netip.ParseAddr(t.Host); err == nil && ip.Is6() {
		hostport = "[" + t.Host + "]"
	}
	if (scheme != "https" || t.Port != 443) && (scheme != "http" || t.Port != 80) {
		hostport = net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	}
	start := &url.URL{Scheme: scheme, Host: hostport, Path: "/"}
	out := &model.LiveHTTP{URL: start.String(), Headers: map[string]string{}}

	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return p.dial(ctx, addr) },
		//nolint:gosec // G402: the certificate is verified and reported by the TLS check
		TLSClientConfig:        &tls.Config{ServerName: serverName(t.Host), InsecureSkipVerify: true},
		DisableKeepAlives:      true,
		TLSHandshakeTimeout:    p.timeout(),
		ResponseHeaderTimeout:  p.timeout(),
		MaxResponseHeaderBytes: 64 << 10,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		Timeout:       2 * p.timeout(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	cur := start
	for hop := 0; hop <= maxRedirects; hop++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cur.String(), nil)
		if err != nil {
			out.Error = err.Error()
			return out
		}
		req.Header.Set("User-Agent", UserAgent)
		req.Header.Set("Accept", "*/*")
		res, err := client.Do(req)
		if err != nil {
			out.Error = errText(err)
			return out
		}
		_ = res.Body.Close() // the body is never read
		if hop == 0 {
			out.Status = res.StatusCode
			for _, h := range identifyingHeaders {
				if v := strings.TrimSpace(res.Header.Get(h)); v != "" {
					out.Headers[h] = truncate(v, 200)
				}
			}
			if scheme == "https" {
				out.HSTS = truncate(strings.TrimSpace(res.Header.Get("Strict-Transport-Security")), 200)
			}
		}
		out.FinalStatus = res.StatusCode
		loc := res.Header.Get("Location")
		if res.StatusCode < 300 || res.StatusCode > 399 || loc == "" {
			return out
		}
		next, err := cur.Parse(loc)
		if err != nil {
			if hop == 0 {
				out.Location = truncate(loc, 300)
			}
			return out
		}
		if hop == 0 {
			out.Location = truncate(next.String(), 300)
		}
		if !strings.EqualFold(next.Hostname(), t.Host) {
			if hop == 0 {
				out.OffHost = true
			}
			return out
		}
		if !strings.EqualFold(next.Scheme, start.Scheme) || !strings.EqualFold(next.Host, start.Host) {
			return out // same host, another port or scheme: not followed
		}
		cur = next
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// String renders a target as host:port/probe, for logs.
func (t Target) String() string {
	return fmt.Sprintf("%s:%d/%s", t.Host, t.Port, t.Probe)
}
