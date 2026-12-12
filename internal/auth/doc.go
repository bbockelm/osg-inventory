// Package auth lets remote MCP clients authenticate to the inventory's /mcp endpoint, following the MCP
// authorization specification: the inventory is an OAuth 2.1 authorization server (RFC 8414 metadata,
// PKCE with S256 required, RFC 8707 resource indicators, client ID metadata documents, RFC 7591 dynamic
// client registration, RFC 7009 revocation) and the /mcp endpoint is a protected resource (RFC 9728
// metadata, RFC 6750 bearer tokens). Users sign in at an upstream OpenID provider, CILogon by default, and
// must belong to one of the configured groups: signing in is not enough on its own.
//
// With web login on (WEB_LOGIN, the default), the package also signs browser users in to the web UI and
// API, through the same upstream client and callback.
//
// # Endpoints
//
// Register serves, on the inventory's origin:
//
//	GET  /.well-known/oauth-protected-resource       protected resource metadata for /mcp
//	GET  /.well-known/oauth-protected-resource/mcp   the same, at the RFC 9728 path-specific location
//	GET  /.well-known/oauth-authorization-server     authorization server metadata (issuer = PUBLIC_URL)
//	GET  /mcp/oauth2/authorize                       authorization endpoint (also POST)
//	POST /mcp/oauth2/token                           token endpoint: authorization_code, refresh_token
//	POST /mcp/oauth2/register                        dynamic client registration
//	POST /mcp/oauth2/revoke                          token revocation
//	GET  /mcp/oauth2/callback                        redirect URI registered at the upstream provider
//	                                                 (OIDC_CALLBACK_PATH moves it, e.g. to /oauth2/callback)
//	GET  /mcp/oauth2/consent                         consent page (POST records the decision)
//	GET  /auth/login?next=/path                      web login: signs the browser in, then returns to next
//	POST /auth/logout                                web logout
//
// Protect wraps the /mcp handler. A request needs an access token issued for PUBLIC_URL+"/mcp" with the
// inventory:read scope, for a user whose groups are still allowed; otherwise it gets 401 (403 for a
// missing scope) with a WWW-Authenticate challenge whose resource_metadata names the metadata above.
//
// Dynamic registration is open but bounded: per-address rate limits, a global cap on registered clients
// that never obtained a token, and a JSON body of known fields only. Unlike RFC 7591, whose default is
// client_secret_basic, a registration that names no token_endpoint_auth_method gets a public client.
//
// # Web login
//
// /auth/login starts an upstream login of the web kind; /mcp/oauth2/authorize starts one of the MCP kind.
// Both go through the one callback, PUBLIC_URL+OIDC_CALLBACK_PATH, with the same state, PKCE, nonce and
// browser binding. The kind is stored with the pending login and decides what the callback does: an MCP
// login continues to the consent page, a web login starts a session. The same access policy applies to
// both; a user it refuses gets a 403 page and no session.
//
// A session has a new random 256-bit ID, sent in the __Host-osginv-session cookie (Secure, HttpOnly,
// SameSite=Lax, Path=/) and stored only as its SHA-256 hash, with the user's identity and groups. It
// ends AUTH_SESSION_TTL after sign-in, at sign-out, or when the access policy, checked on every request,
// no longer admits the user. next must be a path on this site, else the login returns to /. Sign-out
// accepts only a POST whose Origin is PUBLIC_URL (or, with no Origin, Sec-Fetch-Site: same-origin).
//
// Sessions and access tokens are separate: WebUser reads only the session cookie, Protect only the
// Authorization header. The HTTP server (internal/server) requires a session for every request except
// /healthz, /mcp and PublicPaths.
//
// # Scopes
//
// There is one scope, inventory:read, plus offline_access, which is accepted and advertised but not
// required for a refresh token. A client's allowed scopes are not stored: they are recomputed from
// requestableScopes on every authorization and refresh. Renaming or removing a scope therefore requires
// keeping the old name in deprecatedScopes until AUTH_REFRESH_TOKEN_TTL has passed, or every live grant
// carrying it fails to refresh.
//
// # Keys
//
// Signing secrets live in the auth database, encrypted. A random master key is wrapped once under each
// key-encryption key named by AUTH_KEK_FILE (any one of them opens it); purpose keys are derived from the
// master, and the OAuth token-signing secret is a random value sealed under one of them. To replace a KEK,
// add the new file to AUTH_KEK_FILE, start once (the master is wrapped under it), then remove the old one.
// A database whose master no configured KEK opens refuses to start; a new master is never generated over
// an existing one. RotateSecret replaces the token-signing secret; tokens signed with the previous secret
// stay valid until they expire, and the server must be restarted to sign with the new one.
//
// # Access policy
//
// A user may sign in to the web UI or authorize a client when one of their groups (OIDC_GROUPS_CLAIM) is in OIDC_ALLOWED_GROUPS and,
// when OIDC_ALLOWED_IDPS is set, they signed in through one of those identity providers. The policy is
// checked again on every refresh and every request, so narrowing it ends existing grants and sessions. Use fully
// qualified group names (COmanage's, e.g. "CO:COU:OSG-Staff:members:active"): CILogon passes through
// isMemberOf values asserted by any identity provider, so a short name could be claimed by an institution
// that happens to use it. OIDC_ALLOWED_IDPS closes that gap entirely.
//
// # Configuration
//
// LoadConfig reads these environment variables:
//
//	PUBLIC_URL               required. https origin of the inventory, no path (e.g. https://inventory.example.org).
//	                         It is the OAuth issuer; the protected resource is PUBLIC_URL/mcp.
//	OIDC_ISSUER              upstream OpenID provider. Default https://cilogon.org.
//	OIDC_CLIENT_ID           required. The inventory's client at the upstream provider, whose redirect URIs
//	                         must include PUBLIC_URL+OIDC_CALLBACK_PATH.
//	OIDC_CALLBACK_PATH       path of that redirect URI. Default /mcp/oauth2/callback; /oauth2/callback
//	                         when no login proxy is in front. Not under the server's own paths.
//	OIDC_CLIENT_SECRET       required, or OIDC_CLIENT_SECRET_FILE naming a file that holds it.
//	OIDC_SCOPES              scopes requested upstream. Default "openid email org.cilogon.userinfo".
//	                         Every scope must be approved for the client at the provider.
//	OIDC_ALLOWED_GROUPS      required. Comma-separated groups; a user must be in at least one to use the
//	                         MCP endpoint, and with web login on, the web UI and API.
//	OIDC_GROUPS_CLAIM        claim holding the user's groups, read from the ID token and, when the ID
//	                         token lacks it, from userinfo. Default "groups" (COmanage); CILogon's own
//	                         "isMemberOf" works the same way.
//	OIDC_USERNAME_CLAIM      claim used as the user's name in Identity and logs. Default "eppn"; falls back
//	                         to email, then sub.
//	OIDC_ALLOWED_IDPS        optional. Comma-separated identity provider identifiers, matched exactly
//	                         against CILogon's "idp" claim. Unset allows any provider.
//	AUTH_DB_PATH             SQLite file for clients, tokens, login state, web sessions and sealed secrets. Default
//	                         data/auth.db. It must not be the inventory database.
//	AUTH_KEK_FILE            required. Comma-separated paths of key files, each holding exactly 32 bytes,
//	                         raw or hex (openssl rand -hex 32). A missing file is an error and is never
//	                         created; a file readable by other users is refused (0600, 0400 and 0440 are
//	                         fine, the last for Kubernetes secret volumes with fsGroup).
//	AUTH_TRUSTED_PROXIES     required. Comma-separated addresses or CIDRs of every reverse proxy in front of
//	                         the server (e.g. the Traefik and oauth2-proxy pod networks); "private" for all
//	                         private, shared and loopback ranges; "none" when clients connect directly.
//	                         Rate limits key on the right-most X-Forwarded-For entry that is not a trusted
//	                         proxy, and on the peer otherwise; IPv6 addresses are keyed by /64.
//	AUTH_ACCESS_TOKEN_TTL    access token lifetime. Default 1h.
//	AUTH_REFRESH_TOKEN_TTL   refresh token lifetime, and the longest a grant lives before the user must
//	                         sign in again, however often it is refreshed: a user removed from a group
//	                         upstream keeps access at most this long. Default 7d.
//	AUTH_CODE_TTL            authorization code lifetime, at most 10m. Default 10m.
//	WEB_LOGIN                true or false. Default true: the web UI and API require a web session.
//	                         false leaves them to a proxy in front of the server.
//	AUTH_SESSION_TTL         web session lifetime from sign-in. Default 24h.
//
// Durations take Go syntax (90m, 12h) or a number of days (30d).
package auth
