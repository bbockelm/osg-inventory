package auth

import (
	"bytes"
	"context"
	"html/template"
	"net/http"

	"authelia.com/provider/oauth2"
)

var pages = template.Must(template.New("pages").Parse(`
{{define "head"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} · OSG Inventory</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#f5f6f8;color:#1d2330;margin:0;padding:16px}
main{max-width:34rem;margin:8vh auto;background:#fff;border:1px solid #d9dde4;border-radius:8px;padding:24px 28px}
h1{font-size:1.3rem;margin:0 0 12px}
p{line-height:1.5}
dl{display:grid;grid-template-columns:max-content 1fr;gap:6px 12px;margin:16px 0;overflow-wrap:anywhere}
dt{color:#5a6372}
dd{margin:0}
ul{padding-left:1.2rem}
.muted{color:#5a6372;font-size:.9rem}
.actions{display:flex;gap:12px;margin-top:20px}
button{font:inherit;padding:8px 18px;border-radius:6px;border:1px solid #9aa3b2;background:#fff;cursor:pointer}
button.primary{background:#1f5fbf;border-color:#1f5fbf;color:#fff}
code{overflow-wrap:anywhere}
.primary{font-size:1.05rem}
.warn{background:#fff4e5;border:1px solid #f0c27a;border-radius:6px;padding:8px 12px}
@keyframes arm{from{pointer-events:none;opacity:.45}to{pointer-events:auto;opacity:1}}
button.delayed{animation:arm 0s linear 1s both}
</style></head><body><main>{{end}}
{{define "foot"}}</main></body></html>{{end}}

{{define "message"}}{{template "head" .}}
<h1>{{.Title}}</h1>
<p>{{.Message}}</p>
{{if .Detail}}<p class="muted">{{.Detail}}</p>{{end}}
{{if .Link}}<p><a href="{{.Link}}">{{.LinkText}}</a></p>{{end}}
{{template "foot" .}}{{end}}

{{define "consent"}}{{template "head" .}}
<h1>Allow an application to read the OSG Inventory as you?</h1>
{{if .Note}}<p class="warn">{{.Note}}</p>{{end}}
<p class="primary">If you allow it, your browser is sent to <strong><code>{{.ReturnHost}}</code></strong>{{if .Loopback}}, an application on this computer{{end}}.</p>
{{if .HostWarning}}<p class="warn">{{.HostWarning}}</p>{{end}}
<p>You are signed in as <strong>{{.User}}</strong>. The application will be able to read the inventory of OSG
services and their software versions as you, until you revoke it or the grant expires.</p>
<dl>
<dt>Returns to</dt><dd><code>{{.RedirectURI}}</code></dd>
<dt>Application</dt><dd>{{.ClientName}} <span class="muted">(unverified name)</span></dd>
<dt>Client ID</dt><dd><code>{{.ClientID}}</code></dd>
</dl>
<p class="warn">{{.ClientWarning}}</p>
<p>It is asking to:</p>
<ul>{{range .Scopes}}<li>{{.}}</li>{{end}}</ul>
<form method="post" action="{{.Action}}">
<input type="hidden" name="consent" value="{{.ConsentID}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div class="actions">
<button class="primary delayed" type="submit" name="action" value="approve">Allow</button>
<button type="submit" name="action" value="deny">Deny</button>
</div>
</form>
{{template "foot" .}}{{end}}
`))

type messagePage struct {
	Title, Message, Detail string
	Link, LinkText         string
}

type consentPage struct {
	Title         string
	Note          string
	ReturnHost    string
	Loopback      bool
	HostWarning   string
	RedirectURI   string
	ClientName    string
	ClientID      string
	ClientWarning string
	User          string
	Scopes        []string
	Action        string
	ConsentID     string
	CSRF          string
}

// pageHeaders are sent with every HTML page and authorization endpoint response: no framing, no referrer
// (so codes and states do not leak), no caching.
func pageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
}

func (p *Provider) render(w http.ResponseWriter, status int, name string, data any) {
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name, data); err != nil {
		p.log.Error("auth_render_failed", "template", name, "error", err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	pageHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (p *Provider) renderMessage(w http.ResponseWriter, status int, m messagePage) {
	p.render(w, status, "message", m)
}

// htmlAuthorizeErrors shows authorization errors to the user, since none is redirected to the client.
type htmlAuthorizeErrors struct{ p *Provider }

func (h *htmlAuthorizeErrors) WriteErrorFieldResponse(_ context.Context, w http.ResponseWriter, _ oauth2.AuthorizeRequester, rfc *oauth2.RFC6749Error) {
	status := rfc.CodeField
	if status < 400 {
		status = http.StatusBadRequest
	}
	page := messagePage{
		Title:   "Authorization failed",
		Message: "The application's authorization request was refused: " + rfc.ErrorField + ".",
		Detail:  rfc.GetDescription(),
	}
	switch rfc.ErrorField {
	case oauth2.ErrInvalidClient.ErrorField, oauth2.ErrTemporarilyUnavailable.ErrorField:
		// Resolving a client can mean fetching its metadata document from wherever its client_id points.
		// What went wrong with that fetch stays in the log: the same answer for every failure tells an
		// unauthenticated caller nothing about the network this server can reach.
		h.p.log.Info("auth_client_unresolved", "error", rfc.ErrorField, "debug", rfc.DebugField)
		status = http.StatusBadRequest
		page.Message = "The application's authorization request was refused: invalid_client."
		page.Detail = "The application could not be identified: its client ID is unknown, or its client metadata could not be used."
	}
	h.p.renderMessage(w, status, page)
}
