package auth

import (
	"context"
	"net/http"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

type whoamiOut struct {
	Subject string   `json:"subject"`
	Groups  []string `json:"groups"`
}

// TestMCPSDKClient drives the MCP Go SDK's own OAuth client against a Protect()ed SDK streamable HTTP
// server: discovery from the 401 challenge, metadata, registration (dynamic or metadata document),
// authorization with PKCE and resource indicator, token exchange, and the retried MCP call.
func TestMCPSDKClient(t *testing.T) {
	for _, mode := range []string{"dynamic registration", "client metadata document"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			server := mcp.NewServer(&mcp.Implementation{Name: "inventory-test", Version: "0"}, nil)
			mcp.AddTool(server, &mcp.Tool{Name: "whoami", Description: "Who is calling"},
				func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, whoamiOut, error) {
					id, ok := IdentityFrom(ctx)
					if !ok {
						return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "no identity"}}}, whoamiOut{}, nil
					}
					return nil, whoamiOut{Subject: id.Subject, Groups: id.Groups}, nil
				})
			h.mcp = mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
			h.start()

			redirect := "http://127.0.0.1:61111/callback"
			fetched := 0
			cfg := &auth.AuthorizationCodeHandlerConfig{
				RedirectURL:         redirect,
				RequestRefreshToken: true,
				Client:              h.srv.Client(),
				AuthorizationCodeFetcher: func(_ context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
					fetched++
					b := h.browser()
					q := h.approve(b, h.toConsent(b, args.URL)).Query()
					return &auth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
				},
			}
			if mode == "dynamic registration" {
				cfg.DynamicClientRegistrationConfig = &auth.DynamicClientRegistrationConfig{Metadata: &oauthex.ClientRegistrationMetadata{
					RedirectURIs:            []string{redirect},
					ClientName:              "go-sdk test client",
					TokenEndpointAuthMethod: "none",
					GrantTypes:              []string{"authorization_code", "refresh_token"},
					ResponseTypes:           []string{"code"},
				}}
			} else {
				cfg.ClientIDMetadataDocumentConfig = &auth.ClientIDMetadataDocumentConfig{
					URL: h.publicCIMDClient("/sdk-client.json", "http://127.0.0.1/callback"),
				}
			}
			oauth, err := auth.NewAuthorizationCodeHandler(cfg)
			if err != nil {
				t.Fatal(err)
			}
			client := mcp.NewClient(&mcp.Implementation{Name: "sdk-test", Version: "0"}, nil)
			cs, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
				Endpoint: h.srv.URL + "/mcp", HTTPClient: h.srv.Client(), OAuthHandler: oauth,
			}, nil)
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer func() { _ = cs.Close() }()
			res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "whoami"})
			if err != nil {
				t.Fatalf("call: %v", err)
			}
			if res.IsError {
				t.Fatalf("tool error: %+v", res.Content)
			}
			out, _ := res.StructuredContent.(map[string]any)
			if out["subject"] != "alice-sub" {
				t.Fatalf("structured content %v", res.StructuredContent)
			}
			if fetched != 1 {
				t.Errorf("authorized %d times, want 1", fetched)
			}
			ts, err := oauth.TokenSource(t.Context())
			if err != nil || ts == nil {
				t.Fatalf("token source: %v", err)
			}
			tok, err := ts.Token()
			if err != nil || tok.RefreshToken == "" {
				t.Errorf("token %v, %v: want a refresh token", tok, err)
			}
		})
	}
}
