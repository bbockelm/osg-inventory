package auth

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/cimd"
	"golang.org/x/net/idna"
)

// renderConsent shows the consent page for an authorization request.
//
// Everything a client says about itself is chosen by whoever registered it, so the page leads with the one
// thing that decides where the authorization goes: the host the browser is sent back to, in its ASCII
// (punycode) form so look-alike characters cannot pass for another name. The name the client gave is shown
// as a claim, stripped of control and direction-changing characters, and its self-declared home page is
// not shown at all.
func (p *Provider) renderConsent(w http.ResponseWriter, ar oauth2.AuthorizeRequester, c consentRequest, consentID, binding, note string) {
	redirect := *ar.GetRedirectURI()
	host, suspicious := displayHost(redirect.Hostname())
	if port := redirect.Port(); port != "" {
		redirect.Host = net.JoinHostPort(host, port)
	} else {
		redirect.Host = host
	}
	redirect.User = nil

	page := consentPage{
		Title:       "Authorize application",
		Note:        note,
		ReturnHost:  host,
		Loopback:    isLoopbackHost(host),
		RedirectURI: redirect.String(),
		ClientID:    ar.GetClient().GetID(),
		User:        c.Identity.Username,
		Action:      consentPath,
		ConsentID:   consentID,
		CSRF:        p.csrfToken(consentID, binding),
	}
	if suspicious {
		page.HostWarning = "The return address uses characters from more than one script or non-ASCII characters; it is shown in its encoded form. Do not allow this unless you recognize it."
	}
	name, metadataDocument := clientName(ar.GetClient())
	page.ClientName = sanitizeDisplay(name, maxClientName)
	if page.ClientName == "" {
		page.ClientName = "(no name given)"
	}
	if metadataDocument {
		if u, err := url.Parse(page.ClientID); err == nil {
			docHost, _ := displayHost(u.Hostname())
			page.ClientWarning = "This application is identified by a document published at " + docHost +
				". Its name comes from that document."
		}
	} else {
		page.ClientWarning = "This application registered itself with this server and nothing about it has been " +
			"checked: anyone can register any name. Allow it only if you started connecting an MCP client just now " +
			"and the return address above belongs to that client."
	}
	for _, s := range ar.GetRequestedScopes() {
		if d, ok := scopeDescriptions[s]; ok {
			page.Scopes = append(page.Scopes, d)
		}
	}
	p.render(w, http.StatusOK, "consent", page)
}

// clientName returns the self-asserted name of a registered or metadata document client, and whether the
// client came from a metadata document.
func clientName(c oauth2.Client) (name string, metadataDocument bool) {
	switch t := c.(type) {
	case *oauth2.DefaultRegisteredClient:
		return t.ClientName, false
	case *cimd.Client:
		if t.DefaultRegisteredClient != nil {
			return t.ClientName, true
		}
		return "", true
	}
	return "", false
}

// displayHost returns host in ASCII form (IDNA to punycode) and whether it was anything but plain ASCII.
func displayHost(host string) (string, bool) {
	if host == "" {
		return host, false
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		ascii, err = idna.Punycode.ToASCII(host)
		if err != nil {
			return "(invalid host)", true
		}
	}
	return ascii, !isASCII(host) || strings.Contains(strings.ToLower(ascii), "xn--")
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func isLoopbackHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return strings.EqualFold(host, "localhost")
}

// sanitizeDisplay removes control, format (which includes the bidirectional overrides), private-use and
// line/paragraph separator characters, collapses whitespace, and truncates to max runes.
func sanitizeDisplay(s string, maxRunes int) string {
	var b strings.Builder
	n := 0
	space := false
	for _, r := range s {
		switch {
		case unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || r == unicode.ReplacementChar:
			continue
		case unicode.IsSpace(r):
			space = true
			continue
		}
		if n >= maxRunes {
			break
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
		n++
	}
	return b.String()
}
