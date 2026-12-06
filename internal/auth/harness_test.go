package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/hashicorp/go-retryablehttp"
)

// fakeUser is who the fake upstream provider signs in.
type fakeUser struct {
	Sub    string
	Email  string
	Groups []string
	// GroupsInUserinfo puts the groups claim in userinfo only, not in the ID token.
	GroupsInUserinfo bool
	// GroupsClaim names the groups claim; empty means "groups".
	GroupsClaim string
	EPPN        string
	IDP         string
	// IDPInUserinfo puts the idp claim in userinfo only.
	IDPInUserinfo bool
}

func (u fakeUser) groupsClaim() string {
	if u.GroupsClaim == "" {
		return "groups"
	}
	return u.GroupsClaim
}

// fakeIDP is a minimal OpenID provider: discovery, an authorization endpoint that signs in whoever the
// test chose, a token endpoint that checks PKCE and client credentials, JWKS and userinfo.
type fakeIDP struct {
	t        *testing.T
	srv      *httptest.Server
	key      *rsa.PrivateKey
	clientID string
	secret   string

	mu      sync.Mutex
	user    fakeUser
	codes   map[string]idpCode
	access  map[string]fakeUser
	tamper  func(claims map[string]any)
	refused string // when set, the authorization endpoint answers with this error
}

type idpCode struct {
	user        fakeUser
	nonce       string
	challenge   string
	redirectURI string
}

func newFakeIDP(t *testing.T) *fakeIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIDP{t: t, key: key, clientID: "inventory-client", secret: "inventory-secret",
		codes: map[string]idpCode{}, access: map[string]fakeUser{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                f.srv.URL,
			"authorization_endpoint":                f.srv.URL + "/authorize",
			"token_endpoint":                        f.srv.URL + "/token",
			"jwks_uri":                              f.srv.URL + "/jwks",
			"userinfo_endpoint":                     f.srv.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != f.clientID {
			http.Error(w, "unknown client", http.StatusBadRequest)
			return
		}
		redirect, _ := url.Parse(q.Get("redirect_uri"))
		back := redirect.Query()
		back.Set("state", q.Get("state"))
		f.mu.Lock()
		if f.refused != "" {
			back.Set("error", f.refused)
		} else {
			if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
				f.mu.Unlock()
				http.Error(w, "upstream PKCE missing", http.StatusBadRequest)
				return
			}
			code := randomToken(16)
			f.codes[code] = idpCode{user: f.user, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirectURI: q.Get("redirect_uri")}
			back.Set("code", code)
		}
		f.mu.Unlock()
		redirect.RawQuery = back.Encode()
		http.Redirect(w, r, redirect.String(), http.StatusFound) //nolint:gosec // G710: the fake provider redirects wherever the test asks.
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if !ok {
			id, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
		}
		if id != f.clientID || secret != f.secret {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		c, ok := f.codes[r.PostFormValue("code")]
		delete(f.codes, r.PostFormValue("code"))
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge || r.PostFormValue("redirect_uri") != c.redirectURI {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		claims := map[string]any{
			"iss": f.srv.URL, "sub": c.user.Sub, "aud": f.clientID, "nonce": c.nonce,
			"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
			"email": c.user.Email, "name": "Test " + c.user.Sub,
		}
		if !c.user.GroupsInUserinfo {
			claims[c.user.groupsClaim()] = c.user.Groups
		}
		if c.user.EPPN != "" {
			claims["eppn"] = c.user.EPPN
		}
		if c.user.IDP != "" && !c.user.IDPInUserinfo {
			claims["idp"] = c.user.IDP
		}
		f.mu.Lock()
		if f.tamper != nil {
			f.tamper(claims)
		}
		at := randomToken(16)
		f.access[at] = c.user
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": at, "token_type": "Bearer", "expires_in": 300, "id_token": f.sign(claims),
		})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		u, ok := f.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		f.mu.Unlock()
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		info := map[string]any{"sub": u.Sub, "email": u.Email, u.groupsClaim(): u.Groups}
		if u.IDP != "" {
			info["idp"] = u.IDP
		}
		_ = json.NewEncoder(w).Encode(info)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIDP) sign(claims map[string]any) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		f.t.Fatal(err)
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}

func (f *fakeIDP) setUser(u fakeUser) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.user = u
}

// harness runs a Provider behind an https test server, with an MCP-like protected handler at /mcp that
// echoes the caller's identity.
type harness struct {
	t       *testing.T
	idp     *fakeIDP
	docs    *httptest.Server
	srv     *httptest.Server
	mux     *http.ServeMux
	handler atomicHandler
	p       *Provider
	cfg     Config
	// api is a client with no cookies, for token and resource requests.
	api *http.Client
	// mcp, when set, is served at /mcp (behind Protect) instead of the identity echo.
	mcp http.Handler

	docsMu  sync.Mutex
	docMap  map[string]any
	docHits map[string]int
}

type atomicHandler struct {
	mu sync.RWMutex
	h  http.Handler
}

func (a *atomicHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	h := a.h
	a.mu.RUnlock()
	h.ServeHTTP(w, r)
}

func (a *atomicHandler) set(h http.Handler) {
	a.mu.Lock()
	a.h = h
	a.mu.Unlock()
}

type harnessOption func(*Config)

func newHarness(t *testing.T, opts ...harnessOption) *harness {
	t.Helper()
	h := &harness{t: t, idp: newFakeIDP(t), docMap: map[string]any{}, docHits: map[string]int{}}
	h.idp.setUser(fakeUser{Sub: "alice-sub", Email: "alice@example.org", Groups: []string{"other", "osg-staff"}})
	h.docs = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.docsMu.Lock()
		doc, ok := h.docMap[r.URL.Path]
		h.docHits[r.URL.Path]++
		h.docsMu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(h.docs.Close)

	h.handler.set(http.NotFoundHandler())
	h.srv = httptest.NewUnstartedServer(&h.handler)
	h.srv.StartTLS()
	t.Cleanup(h.srv.Close)
	api := *h.srv.Client()
	h.api = &api
	h.api.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	dir := t.TempDir()
	// AUTH_KEK_FILE is a comma-separated list, and t.TempDir is named after the test, which may contain
	// a comma.
	kekDir, err := os.MkdirTemp("", "osginv-kek-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(kekDir) })
	kekFile := writeKEK(t, kekDir, "kek")
	env := map[string]string{
		"PUBLIC_URL":           h.srv.URL,
		"OIDC_ISSUER":          h.idp.srv.URL,
		"OIDC_CLIENT_ID":       h.idp.clientID,
		"OIDC_CLIENT_SECRET":   h.idp.secret,
		"OIDC_ALLOWED_GROUPS":  "osg-staff, osg-admins",
		"AUTH_DB_PATH":         filepath.Join(dir, "auth.db"),
		"AUTH_KEK_FILE":        kekFile,
		"AUTH_TRUSTED_PROXIES": "127.0.0.1",
	}
	cfg, err := LoadConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	guarded := oauth2.NewSpecialUseAddressGuardedHTTPClient(oauth2.WithSpecialUseAddressGuardAllowLoopback(netip.MustParseAddr("127.0.0.1")))
	guarded.HTTPClient.Transport.(*http.Transport).TLSClientConfig = h.docs.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cfg.cimdHTTPClient = guarded
	cfg.consentDelay = -1
	for _, o := range opts {
		o(&cfg)
	}
	h.cfg = cfg
	h.start()
	return h
}

// start (re)creates the Provider on the harness's configuration.
func (h *harness) start() {
	h.t.Helper()
	p, err := New(h.t.Context(), h.cfg, testLogger())
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = p.Close() })
	h.p = p
	h.mux = http.NewServeMux()
	p.Register(h.mux)
	if h.mcp != nil {
		h.mux.Handle("/mcp", p.Protect(h.mcp))
		h.handler.set(h.mux)
		return
	}
	h.mux.Handle("/mcp", p.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := IdentityFrom(r.Context())
		if !ok {
			http.Error(w, "no identity", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sub": id.Subject, "email": id.Email, "username": id.Username, "groups": id.Groups, "client_id": id.ClientID, "scopes": id.Scopes})
	})))
	h.handler.set(h.mux)
}

func (h *harness) setDoc(path string, doc map[string]any) string {
	h.docsMu.Lock()
	defer h.docsMu.Unlock()
	id := h.docs.URL + path
	doc["client_id"] = id
	h.docMap[path] = doc
	return id
}

func (h *harness) hits(path string) int {
	h.docsMu.Lock()
	defer h.docsMu.Unlock()
	return h.docHits[path]
}

// browser returns a client with its own cookie jar that does not follow redirects.
func (h *harness) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	c := *h.srv.Client()
	c.Jar = jar
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

func pkcePair() (verifier, challenge string) {
	verifier = randomToken(48)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// authorizeParams builds a typical MCP client authorization request.
func (h *harness) authorizeParams(clientID, redirectURI, challenge string) url.Values {
	return url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"inventory:read offline_access"},
		"state":                 {randomToken(16)},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {h.srv.URL + "/mcp"},
	}
}

// page is a response whose body has been read and closed.
type page struct {
	StatusCode int
	Header     http.Header
	Body       string
}

// send performs req and reads the whole response.
func (h *harness) send(c *http.Client, req *http.Request) page {
	h.t.Helper()
	resp, err := c.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return page{StatusCode: resp.StatusCode, Header: resp.Header, Body: string(b)}
}

func (h *harness) get(c *http.Client, u string) page {
	h.t.Helper()
	req, err := http.NewRequestWithContext(h.t.Context(), http.MethodGet, u, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	return h.send(c, req)
}

func (h *harness) post(c *http.Client, u, contentType, body string) page {
	h.t.Helper()
	req, err := http.NewRequestWithContext(h.t.Context(), http.MethodPost, u, strings.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	return h.send(c, req)
}

func (h *harness) postForm(c *http.Client, u string, form url.Values) page {
	h.t.Helper()
	return h.post(c, u, "application/x-www-form-urlencoded", form.Encode())
}

func readBody(_ *testing.T, p page) string { return p.Body }

func location(t *testing.T, p page) *url.URL {
	t.Helper()
	if p.StatusCode != http.StatusFound && p.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected a redirect, got %d: %s", p.StatusCode, p.Body)
	}
	u, err := url.Parse(p.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

var hiddenInput = regexp.MustCompile(`<input type="hidden" name="(\w+)" value="([^"]*)">`)

// toConsent drives a browser from the authorization URL through the upstream login to the consent page and
// returns the consent form fields. It fails the test if any step does not succeed.
func (h *harness) toConsent(b *http.Client, authorizeURL string) url.Values {
	h.t.Helper()
	resp := h.get(b, authorizeURL)
	if resp.StatusCode != http.StatusFound {
		h.t.Fatalf("authorize: status %d: %s", resp.StatusCode, readBody(h.t, resp))
	}
	up := location(h.t, resp)
	if !strings.HasPrefix(up.String(), h.idp.srv.URL+"/authorize") {
		h.t.Fatalf("authorize redirected to %s, not the upstream provider", up)
	}
	cb := location(h.t, h.get(b, up.String()))
	resp = h.get(b, cb.String())
	if resp.StatusCode != http.StatusFound {
		h.t.Fatalf("callback: status %d: %s", resp.StatusCode, readBody(h.t, resp))
	}
	consent := location(h.t, resp)
	resp = h.get(b, h.srv.URL+consent.RequestURI())
	body := readBody(h.t, resp)
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("consent page: status %d: %s", resp.StatusCode, body)
	}
	form := url.Values{}
	for _, m := range hiddenInput.FindAllStringSubmatch(body, -1) {
		form.Set(m[1], html.UnescapeString(m[2]))
	}
	if form.Get("csrf") == "" || form.Get("consent") == "" {
		h.t.Fatalf("consent page has no form: %s", body)
	}
	return form
}

// approve posts the consent form and returns the redirect to the client.
func (h *harness) approve(b *http.Client, form url.Values) *url.URL {
	h.t.Helper()
	form.Set("action", "approve")
	resp := h.postForm(b, h.srv.URL+consentPath, form)
	if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
		h.t.Fatalf("consent approve: status %d: %s", resp.StatusCode, readBody(h.t, resp))
	}
	return location(h.t, resp)
}

// authorize runs a whole browser authorization and returns the authorization code.
func (h *harness) authorize(clientID, redirectURI, challenge string) string {
	h.t.Helper()
	params := h.authorizeParams(clientID, redirectURI, challenge)
	b := h.browser()
	back := h.approve(b, h.toConsent(b, h.srv.URL+authorizePath+"?"+params.Encode()))
	q := back.Query()
	if q.Get("error") != "" {
		h.t.Fatalf("authorization failed: %s: %s", q.Get("error"), q.Get("error_description"))
	}
	if q.Get("state") != params.Get("state") {
		h.t.Fatalf("state %q, want %q", q.Get("state"), params.Get("state"))
	}
	if q.Get("iss") != h.srv.URL {
		h.t.Fatalf("iss %q, want %q", q.Get("iss"), h.srv.URL)
	}
	if want, _ := url.Parse(redirectURI); back.Scheme != want.Scheme || back.Host != want.Host || back.Path != want.Path {
		h.t.Fatalf("redirected to %s, want %s", back, redirectURI)
	}
	return q.Get("code")
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
	Error        string `json:"error"`
	Description  string `json:"error_description"`
}

func (h *harness) token(form url.Values, basicID, basicSecret string) (int, tokenResponse) {
	h.t.Helper()
	req, err := http.NewRequestWithContext(h.t.Context(), http.MethodPost, h.srv.URL+tokenPath, strings.NewReader(form.Encode()))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicID != "" {
		req.SetBasicAuth(url.QueryEscape(basicID), url.QueryEscape(basicSecret))
	}
	resp := h.send(h.api, req)
	var tr tokenResponse
	body := readBody(h.t, resp)
	if err := json.Unmarshal([]byte(body), &tr); err != nil {
		h.t.Fatalf("token response %d is not JSON: %s", resp.StatusCode, body)
	}
	return resp.StatusCode, tr
}

func (h *harness) exchange(clientID, code, verifier, redirectURI string) tokenResponse {
	h.t.Helper()
	status, tr := h.token(url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier},
		"client_id": {clientID}, "redirect_uri": {redirectURI}, "resource": {h.srv.URL + "/mcp"},
	}, "", "")
	if status != http.StatusOK || tr.AccessToken == "" {
		h.t.Fatalf("token exchange: %d %s: %s", status, tr.Error, tr.Description)
	}
	return tr
}

// callMCP calls the protected handler with a bearer token.
func (h *harness) callMCP(token string) (page, map[string]any) {
	h.t.Helper()
	req, err := http.NewRequestWithContext(h.t.Context(), http.MethodPost, h.srv.URL+"/mcp", strings.NewReader("{}"))
	if err != nil {
		h.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp := h.send(h.api, req)
	body := resp.Body
	out := map[string]any{}
	_ = json.Unmarshal([]byte(body), &out)
	return resp, out
}

// publicCIMDClient publishes a metadata document for a public native client and returns its client_id.
func (h *harness) publicCIMDClient(path string, redirectURIs ...string) string {
	return h.setDoc(path, map[string]any{
		"client_name":                "Test MCP Client",
		"redirect_uris":              redirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
}

func (h *harness) register(md map[string]any) (int, map[string]any) {
	h.t.Helper()
	b, _ := json.Marshal(md)
	resp := h.post(h.api, h.srv.URL+registerPath, "application/json", string(b))
	out := map[string]any{}
	_ = json.Unmarshal([]byte(readBody(h.t, resp)), &out)
	return resp.StatusCode, out
}

// withCIMDClient replaces the client used to fetch metadata documents.
func withCIMDClient(c *retryablehttp.Client) harnessOption {
	return func(cfg *Config) { cfg.cimdHTTPClient = c }
}

func testLogger() *slog.Logger {
	if os.Getenv("AUTH_TEST_LOG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// writeKEK writes a new random hex KEK file and returns its path.
func writeKEK(t *testing.T, dir, name string) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(hex.EncodeToString(b)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
