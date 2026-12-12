package auth

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PelicanPlatform/classad/collections/crypt"
	"github.com/hashicorp/go-retryablehttp"
)

// Defaults for the optional settings.
const (
	DefaultOIDCIssuer    = "https://cilogon.org"
	DefaultOIDCScopes    = "openid email org.cilogon.userinfo"
	DefaultGroupsClaim   = "groups"
	DefaultUsernameClaim = "eppn"
	DefaultDBPath        = "data/auth.db"

	DefaultAccessTokenLifetime = time.Hour
	// DefaultRefreshTokenLifetime matches oauth2-proxy's default cookie lifetime: a user removed from a
	// group upstream keeps MCP access at most this long after their last sign-in.
	DefaultRefreshTokenLifetime = 7 * 24 * time.Hour
	DefaultAuthCodeLifetime     = 10 * time.Minute
	// DefaultSessionLifetime is how long a web sign-in lasts.
	DefaultSessionLifetime = 24 * time.Hour
)

// Config is the authorization server's configuration. Build it with LoadConfig.
type Config struct {
	// PublicURL is the externally visible origin of the inventory, without a trailing slash and without a
	// path. It is the OAuth issuer, and PublicURL+"/mcp" is the protected resource.
	PublicURL string

	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string
	OIDCScopes       []string

	// AllowedGroups lists the upstream groups whose members may authorize a client. Never empty.
	AllowedGroups []string
	// GroupsClaim names the ID token / userinfo claim carrying the user's groups.
	GroupsClaim string
	// UsernameClaim names the claim used as Identity.Username, falling back to email, then sub.
	UsernameClaim string
	// AllowedIDPs, when not empty, lists the identity providers (CILogon's idp claim) a user may sign in
	// through. Empty allows any.
	AllowedIDPs []string

	DBPath string
	// KEKs are the key-encryption keys from AUTH_KEK_FILE. Any one of them opens the database's master
	// key.
	KEKs []crypt.KEK

	AccessTokenLifetime  time.Duration
	RefreshTokenLifetime time.Duration
	AuthCodeLifetime     time.Duration

	// CallbackPath is the path of the redirect URI registered at the upstream provider
	// (OIDC_CALLBACK_PATH, default /mcp/oauth2/callback). Empty means the default.
	CallbackPath string

	// WebLogin turns on browser sign-in for the web UI and API (WEB_LOGIN, default true).
	WebLogin bool
	// SessionLifetime is how long a web session lasts from sign-in, however much it is used.
	SessionLifetime time.Duration

	// TrustedProxies are the networks whose X-Forwarded-For header is believed when rate limiting by
	// client address. Empty means clients connect directly (AUTH_TRUSTED_PROXIES=none).
	TrustedProxies []netip.Prefix

	// cimdHTTPClient replaces the SSRF-guarded client used for client metadata documents. Tests only.
	cimdHTTPClient *retryablehttp.Client
	// upstreamHTTPClient is used for every request to the upstream OpenID provider. Nil means
	// http.DefaultClient with a timeout.
	upstreamHTTPClient *http.Client
	// consentDelay is how long the consent page must have been shown before an approval is accepted.
	// Zero means the default; negative disables the check. Tests only.
	consentDelay time.Duration
	// now is the store's clock; nil means time.Now. Tests only.
	now func() time.Time
}

// privateNetworks is what AUTH_TRUSTED_PROXIES=private expands to: every address a reverse proxy inside
// a cluster or on the same host can have.
var privateNetworks = []string{
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
	"::1/128", "fc00::/7",
}

// LoadConfig reads the configuration from getenv (normally os.Getenv). It reads the files named by
// AUTH_KEK_FILE and OIDC_CLIENT_SECRET_FILE.
func LoadConfig(getenv func(string) string) (Config, error) {
	get := func(name, def string) string {
		if v := strings.TrimSpace(getenv(name)); v != "" {
			return v
		}
		return def
	}
	list := func(name string) []string {
		var out []string
		for _, v := range strings.Split(getenv(name), ",") {
			if v = strings.TrimSpace(v); v != "" && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
		return out
	}
	var errs []error
	cfg := Config{
		OIDCIssuer:    strings.TrimRight(get("OIDC_ISSUER", DefaultOIDCIssuer), "/"),
		OIDCClientID:  get("OIDC_CLIENT_ID", ""),
		OIDCScopes:    strings.Fields(get("OIDC_SCOPES", DefaultOIDCScopes)),
		GroupsClaim:   get("OIDC_GROUPS_CLAIM", DefaultGroupsClaim),
		UsernameClaim: get("OIDC_USERNAME_CLAIM", DefaultUsernameClaim),
		AllowedGroups: list("OIDC_ALLOWED_GROUPS"),
		AllowedIDPs:   list("OIDC_ALLOWED_IDPS"),
		DBPath:        get("AUTH_DB_PATH", DefaultDBPath),
	}

	publicURL, err := normalizePublicURL(get("PUBLIC_URL", ""))
	if err != nil {
		errs = append(errs, err)
	}
	cfg.PublicURL = publicURL

	if cfg.OIDCClientID == "" {
		errs = append(errs, errors.New("OIDC_CLIENT_ID is required"))
	}
	secret, err := secretValue(getenv, "OIDC_CLIENT_SECRET")
	switch {
	case err != nil:
		errs = append(errs, err)
	case secret == "":
		errs = append(errs, errors.New("OIDC_CLIENT_SECRET or OIDC_CLIENT_SECRET_FILE is required"))
	}
	cfg.OIDCClientSecret = secret
	if !slices.Contains(cfg.OIDCScopes, "openid") {
		errs = append(errs, errors.New("OIDC_SCOPES must include openid"))
	}
	if len(cfg.AllowedGroups) == 0 {
		errs = append(errs, errors.New("OIDC_ALLOWED_GROUPS is required: a comma-separated list of groups whose members may sign in to the web UI and the MCP endpoint"))
	}
	webLogin, err := parseWebLogin(getenv)
	if err != nil {
		errs = append(errs, err)
	}
	cfg.WebLogin = webLogin
	cfg.CallbackPath = get("OIDC_CALLBACK_PATH", callbackPath)
	if err := checkCallbackPath(cfg.CallbackPath); err != nil {
		errs = append(errs, err)
	}

	if paths := list("AUTH_KEK_FILE"); len(paths) == 0 {
		errs = append(errs, errors.New("AUTH_KEK_FILE is required: one or more comma-separated files each holding a 32-byte key (raw or hex), e.g. made with `openssl rand -hex 32`"))
	} else if keks, err := loadKEKFiles(paths); err != nil {
		errs = append(errs, err)
	} else {
		cfg.KEKs = keks
	}

	for _, d := range []struct {
		env string
		def time.Duration
		dst *time.Duration
	}{
		{"AUTH_ACCESS_TOKEN_TTL", DefaultAccessTokenLifetime, &cfg.AccessTokenLifetime},
		{"AUTH_REFRESH_TOKEN_TTL", DefaultRefreshTokenLifetime, &cfg.RefreshTokenLifetime},
		{"AUTH_CODE_TTL", DefaultAuthCodeLifetime, &cfg.AuthCodeLifetime},
		{"AUTH_SESSION_TTL", DefaultSessionLifetime, &cfg.SessionLifetime},
	} {
		*d.dst = d.def
		if v := get(d.env, ""); v != "" {
			dur, err := parseDuration(v)
			if err != nil || dur <= 0 {
				errs = append(errs, fmt.Errorf("%s: %q is not a positive duration such as 90m, 12h or 7d", d.env, v))
				continue
			}
			*d.dst = dur
		}
	}
	if cfg.AuthCodeLifetime > 10*time.Minute {
		errs = append(errs, errors.New("AUTH_CODE_TTL may not exceed 10m (OAuth 2.1)"))
	}
	if cfg.RefreshTokenLifetime < cfg.AccessTokenLifetime {
		errs = append(errs, errors.New("AUTH_REFRESH_TOKEN_TTL must not be shorter than AUTH_ACCESS_TOKEN_TTL"))
	}

	proxies, err := parseTrustedProxies(getenv("AUTH_TRUSTED_PROXIES"))
	if err != nil {
		errs = append(errs, err)
	}
	cfg.TrustedProxies = proxies

	if err := errors.Join(errs...); err != nil {
		return Config{}, fmt.Errorf("auth configuration: %w", err)
	}
	return cfg, nil
}

// parseWebLogin reads WEB_LOGIN: true when unset.
func parseWebLogin(getenv func(string) string) (bool, error) {
	v := strings.TrimSpace(getenv("WEB_LOGIN"))
	if v == "" {
		return true, nil
	}
	on, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("WEB_LOGIN: %q is not true or false", v)
	}
	return on, nil
}

// WebLoginRequested reports whether WEB_LOGIN is set to true. serve calls it when PUBLIC_URL is unset,
// to refuse to start rather than serve the web UI without the sign-in it was asked for.
func WebLoginRequested(getenv func(string) string) (bool, error) {
	if strings.TrimSpace(getenv("WEB_LOGIN")) == "" {
		return false, nil
	}
	return parseWebLogin(getenv)
}

// parseTrustedProxies reads AUTH_TRUSTED_PROXIES. It is required: behind a reverse proxy every request
// arrives from the proxy, and without knowing that, every user would share one rate-limit bucket. "none"
// says clients connect directly; "private" stands for the private, shared and loopback ranges.
func parseTrustedProxies(raw string) ([]netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("AUTH_TRUSTED_PROXIES is required: the addresses or CIDRs of every reverse proxy in front " +
			"of the inventory (e.g. the Traefik and oauth2-proxy pod networks), \"private\" for all private ranges, " +
			"or \"none\" when clients connect directly")
	}
	if raw == "none" {
		return nil, nil
	}
	var out []netip.Prefix
	for _, s := range strings.Split(raw, ",") {
		s = strings.TrimSpace(s)
		switch s {
		case "":
			continue
		case "private":
			for _, n := range privateNetworks {
				out = append(out, netip.MustParsePrefix(n))
			}
			continue
		case "none":
			return nil, errors.New("AUTH_TRUSTED_PROXIES: none cannot be combined with other values")
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("AUTH_TRUSTED_PROXIES: %q is not an address, CIDR, private or none", s)
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// normalizePublicURL checks PUBLIC_URL: an https origin with no path, query or fragment.
func normalizePublicURL(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("PUBLIC_URL is required")
	}
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil {
		return "", fmt.Errorf("PUBLIC_URL: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("PUBLIC_URL must be an https URL, got %q", raw)
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("PUBLIC_URL must be an origin without path, query or credentials (the authorization server metadata lives at /.well-known on that origin), got %q", raw)
	}
	return u.Scheme + "://" + u.Host, nil
}

// secretValue returns NAME, or the trimmed contents of the file named by NAME_FILE.
func secretValue(getenv func(string) string, name string) (string, error) {
	if v := strings.TrimSpace(getenv(name)); v != "" {
		return v, nil
	}
	path := strings.TrimSpace(getenv(name + "_FILE"))
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the path is the operator's configuration.
	if err != nil {
		return "", fmt.Errorf("reading %s_FILE: %w", name, err)
	}
	return strings.TrimSpace(string(b)), nil
}

// parseDuration accepts Go durations plus a "d" (day) suffix.
func parseDuration(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseFloat(days, 64)
		if err != nil {
			return 0, err
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	return time.ParseDuration(s)
}

func (c Config) resource() string { return c.PublicURL + mcpPath }

// callback is the path of the upstream redirect URI.
func (c Config) callback() string {
	if c.CallbackPath == "" {
		return callbackPath
	}
	return c.CallbackPath
}

// reservedPrefixes are the server's own paths, which the upstream callback may not take over.
var reservedPrefixes = []string{"/api", "/auth", "/export", "/healthz", "/_next", "/.well-known", mcpPath}

// checkCallbackPath checks OIDC_CALLBACK_PATH: a clean absolute path of letters, digits and -._/
// that is not one of the server's own paths. The default, /mcp/oauth2/callback, is the one exception
// under /mcp.
func checkCallbackPath(p string) error {
	if p == callbackPath {
		return nil
	}
	bad := func(why string) error {
		return fmt.Errorf("OIDC_CALLBACK_PATH: %q %s", p, why)
	}
	if !strings.HasPrefix(p, "/") || len(p) < 2 || len(p) > 256 || path.Clean(p) != p {
		return bad("must be a clean absolute path such as /oauth2/callback")
	}
	for _, r := range p {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("-._/", r) {
			return bad("may contain only letters, digits and -._/")
		}
	}
	for _, r := range reservedPrefixes {
		if p == r || strings.HasPrefix(p, r+"/") {
			return bad("is one of the server's own paths (" + r + ")")
		}
	}
	return nil
}
