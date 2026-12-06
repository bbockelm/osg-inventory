package auth

import (
	"net/http"
	"strings"
	"testing"
)

func TestClaims(t *testing.T) {
	t.Run("isMemberOf groups and eppn username", func(t *testing.T) {
		h := newHarness(t, func(c *Config) { c.GroupsClaim = "isMemberOf" })
		h.idp.setUser(fakeUser{Sub: "s1", Email: "e@example.org", EPPN: "user@example.edu", GroupsClaim: "isMemberOf",
			Groups: []string{"CO:members:all", "osg-staff"}})
		clientID, redirect := h.registerPublic()
		verifier, challenge := pkcePair()
		tr := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
		resp, body := h.callMCP(tr.AccessToken)
		if resp.StatusCode != http.StatusOK || body["username"] != "user@example.edu" {
			t.Fatalf("%d %v", resp.StatusCode, body)
		}
	})
	t.Run("username falls back to email then sub", func(t *testing.T) {
		h := newHarness(t)
		h.idp.setUser(fakeUser{Sub: "s2", Email: "e2@example.org", Groups: []string{"osg-staff"}})
		clientID, redirect := h.registerPublic()
		verifier, challenge := pkcePair()
		tr := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
		if _, body := h.callMCP(tr.AccessToken); body["username"] != "e2@example.org" {
			t.Fatalf("username %v", body["username"])
		}
		h.idp.setUser(fakeUser{Sub: "s3", Groups: []string{"osg-staff"}})
		verifier, challenge = pkcePair()
		tr = h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
		if _, body := h.callMCP(tr.AccessToken); body["username"] != "s3" {
			t.Fatalf("username %v", body["username"])
		}
	})
	t.Run("allowed identity providers", func(t *testing.T) {
		allowed := "https://login.wisc.edu/idp/shibboleth"
		h := newHarness(t, func(c *Config) { c.AllowedIDPs = []string{allowed} })
		clientID, redirect := h.registerPublic()

		// The right group asserted through another institution's provider is refused.
		h.idp.setUser(fakeUser{Sub: "m", Email: "m@evil.example", IDP: "https://idp.evil.example", Groups: []string{"osg-staff"}})
		resp := h.startLogin(h.browser(), clientID, redirect)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(resp.Body, "identity provider") {
			t.Fatalf("other IdP: %d %s", resp.StatusCode, resp.Body)
		}
		// No idp claim at all is refused too.
		h.idp.setUser(fakeUser{Sub: "n", Groups: []string{"osg-staff"}})
		if resp := h.startLogin(h.browser(), clientID, redirect); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("no idp claim: %d", resp.StatusCode)
		}
		// The allowed provider, even when its claim is only in userinfo.
		h.idp.setUser(fakeUser{Sub: "w", Email: "w@wisc.edu", IDP: allowed, IDPInUserinfo: true, Groups: []string{"osg-staff"}})
		verifier, challenge := pkcePair()
		tr := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
		if resp, _ := h.callMCP(tr.AccessToken); resp.StatusCode != http.StatusOK {
			t.Fatalf("allowed IdP: %d", resp.StatusCode)
		}
		// Narrowing the allowed providers ends existing grants.
		h.cfg.AllowedIDPs = []string{"https://other.example/idp"}
		if err := h.restart(); err != nil {
			t.Fatal(err)
		}
		wantUnauthorized(t, h, tr.AccessToken, "token after its IdP was disallowed")
	})
}
