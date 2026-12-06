package auth

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Per-source limits on the endpoints an unauthenticated caller can reach. Registration writes a client
// row and is something an application does once per installation; the token endpoint accepts client
// secrets, so its rate also bounds guessing; each authorization request writes a login row.
const (
	registrationsPerHour       = 30
	registrationBurst          = 10
	tokenRequestsPerMinute     = 60
	tokenRequestBurst          = 60
	authorizeRequestsPerMinute = 30
	authorizeRequestBurst      = 30

	// limiterIdle is how long an unused source's limiter is kept.
	limiterIdle = time.Hour
)

type limiter struct {
	limit rate.Limit
	burst int

	mu        sync.Mutex
	sources   map[string]*limiterEntry
	lastSweep time.Time
}

type limiterEntry struct {
	lim  *rate.Limiter
	seen time.Time
}

func newLimiter(perSecond float64, burst int) *limiter {
	return &limiter{limit: rate.Limit(perSecond), burst: burst, sources: map[string]*limiterEntry{}}
}

func (l *limiter) allow(source string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastSweep) > limiterIdle {
		for k, e := range l.sources {
			if now.Sub(e.seen) > limiterIdle {
				delete(l.sources, k)
			}
		}
		l.lastSweep = now
	}
	e, ok := l.sources[source]
	if !ok {
		e = &limiterEntry{lim: rate.NewLimiter(l.limit, l.burst)}
		l.sources[source] = e
	}
	e.seen = now
	return e.lim.AllowN(now, 1)
}

// clientAddr is the key a request is charged to: the peer address, or, when the peer is a trusted proxy,
// the right-most X-Forwarded-For entry that is not itself a trusted proxy, so a chain of proxies (Traefik,
// then oauth2-proxy) is walked back to the client. An IPv6 address is charged as its /64, the smallest
// block one subscriber is usually given.
func (p *Provider) clientAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap()
	if !p.trusted(addr) {
		if len(p.cfg.TrustedProxies) == 0 && r.Header.Get("X-Forwarded-For") != "" && !isPublic(addr) {
			p.warnUntrustedProxy.Do(func() {
				p.log.Warn("auth_untrusted_proxy",
					"peer", addr.String(),
					"message", "requests arrive from a private address with X-Forwarded-For but AUTH_TRUSTED_PROXIES=none; "+
						"every client behind that proxy shares one rate-limit bucket. Set AUTH_TRUSTED_PROXIES to the proxy networks.")
			})
		}
		return limitKey(addr)
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		a = a.Unmap()
		addr = a
		if !p.trusted(a) {
			break
		}
	}
	return limitKey(addr)
}

func limitKey(a netip.Addr) string {
	if a.Is6() {
		return netip.PrefixFrom(a, 64).Masked().String()
	}
	return a.String()
}

func isPublic(a netip.Addr) bool {
	return !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsUnspecified() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

func (p *Provider) trusted(a netip.Addr) bool {
	for _, pfx := range p.cfg.TrustedProxies {
		if pfx.Contains(a) {
			return true
		}
	}
	return false
}
