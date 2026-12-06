package livecheck

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/netip"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

func TestIsPublic(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"128.104.103.155", true},
		{"8.8.8.8", true},
		{"2607:f388:2200:c3::24", true},
		{"::ffff:128.105.83.136", true},
		{"10.1.2.3", false},
		{"172.16.0.1", false},
		{"192.168.1.1", false},
		{"127.0.0.1", false},
		{"169.254.169.254", false},
		{"100.64.0.1", false},
		{"0.0.0.0", false},
		{"192.0.2.10", false},
		{"198.18.0.1", false},
		{"240.0.0.1", false},
		{"255.255.255.255", false},
		{"224.0.0.1", false},
		{"::1", false},
		{"fe80::1", false},
		{"fd00::1", false},
		{"2001:db8::1", false},
		{"64:ff9b::a00:1", false},
		{"2002:a00:1::", false},
		{"::ffff:10.0.0.1", false},
	} {
		if got := IsPublic(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("IsPublic(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

const host = "svc.example.test"

func prober(ca *testCA) *Prober {
	return &Prober{Resolver: fakeResolver{host: {"127.0.0.1"}, "other.example.test": {"127.0.0.1"}}, Roots: ca.pool,
		Timeout: 2 * time.Second, AllowPrivate: true}
}

func TestCheckHTTPSWithSameHostRedirect(t *testing.T) {
	ca := newCA(t)
	cert := ca.leaf(t, []string{host}, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	port := tlsServer(t, cert, tls.VersionTLS12, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != UserAgent {
			t.Errorf("User-Agent %q", r.Header.Get("User-Agent"))
		}
		if r.URL.Path == "/" {
			w.Header().Set("Server", "nginx/1.25.3")
			w.Header().Set("X-Powered-By", "PHP/8.1.2")
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	r := prober(ca).Check(context.Background(), Target{Host: host, Port: port, Probe: model.ProbeHTTPS})
	if r.Status != model.CheckOK || r.IP != "127.0.0.1" {
		t.Fatalf("result %+v", r)
	}
	tl := r.TLS
	if tl.Version != "TLS 1.3" || !tl.ChainValid || !tl.HostnameMatch || tl.Subject != "CN="+host ||
		!reflect.DeepEqual(tl.SANs, []string{host}) || tl.Issuer != "CN=Test CA" {
		t.Errorf("tls %+v", tl)
	}
	if tl.TLS10 == nil || *tl.TLS10 || tl.TLS11 == nil || *tl.TLS11 {
		t.Errorf("legacy versions accepted: %v %v", tl.TLS10, tl.TLS11)
	}
	h := r.HTTP
	want := &model.LiveHTTP{
		URL: "https://" + host + ":" + strconv.Itoa(port) + "/", Status: 302,
		Location: "https://" + host + ":" + strconv.Itoa(port) + "/login", FinalStatus: 200,
		Headers: map[string]string{"Server": "nginx/1.25.3", "X-Powered-By": "PHP/8.1.2"}, HSTS: "max-age=31536000",
	}
	if !reflect.DeepEqual(h, want) {
		t.Errorf("http\n got %+v\nwant %+v", h, want)
	}
	got := FindingsOf(&r, time.Now(), 30)
	if !reflect.DeepEqual(got, []string{model.FindingVersionHeader}) {
		t.Errorf("findings %v", got)
	}
}

func TestCheckLegacyTLSUntrustedExpiringMismatch(t *testing.T) {
	ca := newCA(t)
	cert := ca.leaf(t, []string{"wrong.example.test"}, time.Now().Add(-time.Hour), time.Now().Add(5*24*time.Hour))
	port := tlsServer(t, cert, tls.VersionTLS10, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.example.test/", http.StatusMovedPermanently)
	}))
	p := prober(ca)
	p.Roots = newCA(t).pool // another CA: the chain does not verify
	r := p.Check(context.Background(), Target{Host: host, Port: port, Probe: model.ProbeHTTPS})
	if r.Status != model.CheckOK {
		t.Fatalf("result %+v", r)
	}
	if r.TLS.ChainValid || r.TLS.ChainError == "" || r.TLS.HostnameMatch {
		t.Errorf("tls %+v", r.TLS)
	}
	if r.TLS.TLS10 == nil || !*r.TLS.TLS10 || r.TLS.TLS11 == nil || !*r.TLS.TLS11 {
		t.Errorf("legacy versions not accepted: %v %v", r.TLS.TLS10, r.TLS.TLS11)
	}
	if !r.HTTP.OffHost || r.HTTP.Location != "https://other.example.test/" || r.HTTP.Status != 301 || r.HTTP.FinalStatus != 301 {
		t.Errorf("http %+v", r.HTTP)
	}
	got := FindingsOf(&r, time.Now(), 30)
	want := []string{model.FindingCertExpiring, model.FindingCertUntrusted, model.FindingCertNameWrong, model.FindingLegacyTLS, model.FindingNoHSTS}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("findings %v, want %v", got, want)
	}
	// Ten days later the certificate has expired.
	got = FindingsOf(&r, time.Now().Add(10*24*time.Hour), 30)
	if got[0] != model.FindingCertExpired {
		t.Errorf("findings later %v", got)
	}
}

func TestCheckExpiredCertStillTrusted(t *testing.T) {
	ca := newCA(t)
	cert := ca.leaf(t, []string{host}, time.Now().Add(-30*24*time.Hour), time.Now().Add(-24*time.Hour))
	port := tlsServer(t, cert, tls.VersionTLS12, http.NotFoundHandler())
	r := prober(ca).Check(context.Background(), Target{Host: host, Port: port, Probe: model.ProbeTLS})
	if r.Status != model.CheckOK || r.HTTP != nil || !r.TLS.ChainValid {
		t.Fatalf("result %+v tls %+v", r, r.TLS)
	}
	if got := FindingsOf(&r, time.Now(), 30); !reflect.DeepEqual(got, []string{model.FindingCertExpired}) {
		t.Errorf("findings %v", got)
	}
}

func TestCheckPlainHTTP(t *testing.T) {
	redirect := plainServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+host+"/", http.StatusMovedPermanently)
	}))
	serve := plainServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Apache")
		_, _ = w.Write([]byte("hello"))
	}))
	p := prober(newCA(t))
	r := p.Check(context.Background(), Target{Host: host, Port: redirect, Probe: model.ProbeHTTP})
	if r.Status != model.CheckOK || r.HTTP.Location != "https://"+host+"/" || r.HTTP.OffHost {
		t.Fatalf("redirect %+v %+v", r, r.HTTP)
	}
	if got := FindingsOf(&r, time.Now(), 30); len(got) != 0 {
		t.Errorf("redirect findings %v", got)
	}
	r = p.Check(context.Background(), Target{Host: host, Port: serve, Probe: model.ProbeHTTP})
	if r.Status != model.CheckOK || r.HTTP.Status != 200 || r.HTTP.Headers["Server"] != "Apache" {
		t.Fatalf("serve %+v %+v", r, r.HTTP)
	}
	if got := FindingsOf(&r, time.Now(), 30); !reflect.DeepEqual(got, []string{model.FindingPlainHTTP}) {
		t.Errorf("serve findings %v", got)
	}
}

func TestCheckFailures(t *testing.T) {
	ca := newCA(t)
	plain := plainServer(t, http.NotFoundHandler())
	closed := closedPort(t)
	for _, tc := range []struct {
		name    string
		p       *Prober
		target  Target
		status  string
		finding string
	}{
		{"no such host", prober(ca), Target{Host: "missing.example.test", Port: 443, Probe: model.ProbeHTTPS}, model.CheckDNSError, model.FindingDNSError},
		{"private address", &Prober{Resolver: fakeResolver{host: {"10.0.0.1", "127.0.0.1"}}}, Target{Host: host, Port: 443, Probe: model.ProbeTCP},
			model.CheckNotPublic, model.FindingNotPublic},
		{"private IP literal", &Prober{}, Target{Host: "192.168.0.1", Port: 443, Probe: model.ProbeTCP}, model.CheckNotPublic, model.FindingNotPublic},
		{"refused", prober(ca), Target{Host: host, Port: closed, Probe: model.ProbeTCP}, model.CheckUnreachable, model.FindingUnreachable},
		{"not TLS", prober(ca), Target{Host: host, Port: plain, Probe: model.ProbeHTTPS}, model.CheckTLSError, model.FindingTLSError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.p.Check(context.Background(), tc.target)
			if r.Status != tc.status {
				t.Fatalf("status %s, want %s: %+v", r.Status, tc.status, r)
			}
			if got := FindingsOf(&r, time.Now(), 30); !reflect.DeepEqual(got, []string{tc.finding}) {
				t.Errorf("findings %v", got)
			}
		})
	}
}

func TestCheckRefusedMessageIsStable(t *testing.T) {
	p := prober(newCA(t))
	r := p.Check(context.Background(), Target{Host: host, Port: closedPort(t), Probe: model.ProbeTCP})
	if r.Error != "connection refused" {
		t.Errorf("error %q", r.Error)
	}
}

func TestCheckDNSOnly(t *testing.T) {
	p := &Prober{Resolver: fakeResolver{host: {"128.104.103.155", "2607:f388:2200:c3::24"}}}
	r := p.Check(context.Background(), Target{Host: host, Probe: model.ProbeDNS})
	want := model.LiveCheckResult{Host: host, Probe: model.ProbeDNS, Status: model.CheckOK,
		DNS: model.LiveDNS{A: []string{"128.104.103.155"}, AAAA: []string{"2607:f388:2200:c3::24"}}}
	if !reflect.DeepEqual(r, want) {
		t.Errorf("got %+v", r)
	}
}

func TestFindingsOfRedirectToHTTP(t *testing.T) {
	r := model.LiveCheckResult{Probe: model.ProbeHTTPS, Status: model.CheckOK,
		TLS:  &model.LiveTLS{Version: "TLS 1.3", ChainValid: true, HostnameMatch: true, NotAfter: "2100-01-01T00:00:00.000Z"},
		HTTP: &model.LiveHTTP{Status: 302, Location: "http://x.example.org/ui", HSTS: "max-age=1", Headers: map[string]string{"Server": "Apache"}}}
	if got := FindingsOf(&r, time.Now(), 30); !reflect.DeepEqual(got, []string{model.FindingRedirectToHTTP}) {
		t.Errorf("findings %v", got)
	}
}
