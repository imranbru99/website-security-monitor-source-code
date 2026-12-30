package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/imranbru99/website-security-monitor-source-code/internal/safenet"
)

type zone map[string][]string

func (z zone) Lookup(_ context.Context, name string, typ uint16) ([]string, error) {
	v, ok := z[fmt.Sprintf("%s %d", name, typ)]
	if !ok {
		return nil, ErrNoName
	}
	if len(v) == 1 && v[0] == "fail" {
		return nil, errors.New("no answer")
	}
	return v, nil
}

func prober(z zone) *Prober {
	return &Prober{Dial: safenet.Dialer(true), DNS: z, Agent: "test"}
}

func has(s *Scan, code string) *Finding {
	for i, f := range s.Findings {
		if f.Code == code {
			return &s.Findings[i]
		}
	}
	return nil
}

func scan() *Scan { return &Scan{Done: map[string]bool{}, DNS: map[string][]string{}} }

func TestHomeAndWorks(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<title>Shop</title>open today") })
	mux.HandleFunc("/bad", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) })
	mux.HandleFunc("/circle", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/circle", 302) })
	mux.HandleFunc("/move", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok", 302) })
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, maxBody+5000)) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := prober(zone{})
	for path, want := range map[string]string{"/ok": "", "/move": "", "/bad": "503", "/none": "404", "/circle": "circle"} {
		ok, why := p.Home(t.Context(), srv.URL+path).Works("")
		if ok != (want == "") || !strings.Contains(why, want) {
			t.Errorf("%s: %v %q", path, ok, why)
		}
	}
	if ok, _ := p.Home(t.Context(), srv.URL+"/ok").Works("closed"); ok {
		t.Error("missing text was not noticed")
	}
	if n := len(p.Home(t.Context(), srv.URL+"/big").Body); n > maxBody {
		t.Error("the size limit was ignored", n)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	gone := "http://" + l.Addr().String()
	l.Close()
	if ok, why := p.Home(t.Context(), gone).Works(""); ok || !strings.Contains(why, "refused") {
		t.Error(why)
	}
}

func TestPrivateAddressesAreRefused(t *testing.T) {
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { t.Error("the request reached the private server") }))
	defer inside.Close()
	p := &Prober{Dial: safenet.Dialer(false), DNS: zone{}}
	if pg := p.Home(t.Context(), inside.URL); !errors.Is(pg.Err, safenet.ErrPrivate) {
		t.Error("a private address was contacted", pg.Err)
	}
	// a redirect from outside to the inside: only the first hop may use an open dialer
	first := true
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, inside.URL, 302) }))
	defer outside.Close()
	p.Dial = func(ctx context.Context, n, a string) (net.Conn, error) {
		if first {
			first = false
			return safenet.Dialer(true)(ctx, n, a)
		}
		return safenet.Dialer(false)(ctx, n, a)
	}
	if pg := p.Home(t.Context(), outside.URL); !errors.Is(pg.Err, safenet.ErrPrivate) {
		t.Error("the redirect was followed", pg.Err)
	}
}

func tlsServer(t *testing.T, names []string, end time.Time, min uint16, h http.Handler) (string, *x509.CertPool) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{"Test Authority"}}, DNSNames: names, IPAddresses: nil, NotBefore: end.AddDate(0, -3, 0), NotAfter: end, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}, MinVersion: min}
	s.StartTLS()
	t.Cleanup(s.Close)
	return strings.Replace(s.URL, "127.0.0.1", "localhost", 1), pool
}

func TestCertificate(t *testing.T) {
	now := time.Now()
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for name, c := range map[string]struct {
		names []string
		end   time.Time
		min   uint16
		trust bool
		want  string
	}{
		"good":     {[]string{"localhost"}, now.AddDate(0, 2, 0), tls.VersionTLS12, true, ""},
		"expired":  {[]string{"localhost"}, now.AddDate(0, 0, -2), tls.VersionTLS12, true, "cert_expired"},
		"soon":     {[]string{"localhost"}, now.AddDate(0, 0, 5), tls.VersionTLS12, true, "cert_expiring"},
		"name":     {[]string{"other.test"}, now.AddDate(0, 2, 0), tls.VersionTLS12, true, "cert_host"},
		"stranger": {[]string{"localhost"}, now.AddDate(0, 2, 0), tls.VersionTLS12, false, "cert_untrusted"},
		"old":      {[]string{"localhost"}, now.AddDate(0, 2, 0), tls.VersionTLS10, true, "tls_old"},
	} {
		addr, pool := tlsServer(t, c.names, c.end, c.min, h)
		p, s := prober(zone{}), scan()
		if p.Roots = x509.NewCertPool(); c.trust {
			p.Roots = pool
		}
		u := mustURL(t, addr)
		p.certificate(t.Context(), s, u)
		got := []string{}
		for _, f := range s.Findings {
			got = append(got, f.Code)
		}
		if strings.Join(got, " ") != c.want || !s.Done["cert_expired"] || !s.Done["tls_old"] {
			t.Errorf("%s: got %v, want %q, done %v", name, got, c.want, s.Done)
		}
		if name == "soon" && s.Findings[0].Severity != "high" {
			t.Error("five days left must be high")
		}
	}
	// a server that cannot be reached must not close findings
	s := scan()
	prober(zone{}).certificate(t.Context(), s, mustURL(t, "https://127.0.0.1:1"))
	if len(s.Done) != 0 || len(s.Notes) != 1 {
		t.Error("an unreachable server counted as checked", s)
	}
}

func TestRedirect(t *testing.T) {
	for name, c := range map[string]struct {
		to   string
		want bool
	}{"none": {"", true}, "https": {"https://shop.test/", false}, "http only": {"/again", true}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c.to != "" && r.URL.Path == "/" {
				http.Redirect(w, r, c.to, 301)
			}
		}))
		p, s := prober(zone{}), scan()
		dial := p.Dial
		p.Dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
			return dial(ctx, n, srv.Listener.Addr().String())
		}
		p.redirect(t.Context(), s, mustURL(t, "https://shop.test/"))
		if !s.Done["no_redirect"] || (has(s, "no_redirect") != nil) != c.want {
			t.Error(name, s.Findings)
		}
		srv.Close()
	}
}

func page(final, body string, h http.Header) Page {
	if h == nil {
		h = http.Header{}
	}
	rs := http.Response{Header: h}
	return Page{Final: final, Status: 200, Header: h, Body: body, Cookies: rs.Cookies()}
}

func TestHeadersAndCookies(t *testing.T) {
	s := scan()
	headers(s, page("https://a.test/", "", nil))
	if len(s.Findings) != 5 {
		t.Error("five headers are missing", s.Findings)
	}
	s = scan()
	headers(s, page("https://a.test/", "", http.Header{"Strict-Transport-Security": {"max-age=31536000"}, "Content-Security-Policy": {"frame-ancestors 'none'"}, "X-Content-Type-Options": {"nosniff"}, "Referrer-Policy": {"no-referrer"}}))
	if len(s.Findings) != 0 {
		t.Error(s.Findings)
	}
	s = scan()
	headers(s, page("https://a.test/", "", http.Header{"Strict-Transport-Security": {"max-age=300"}}))
	if f := has(s, "hdr_hsts"); f == nil || !strings.Contains(f.Evidence, "short") {
		t.Error("a short HSTS time was accepted")
	}
	s = scan()
	cookies(s, page("https://a.test/", "", http.Header{"Set-Cookie": {"PHPSESSID=secretvalue; Path=/", "lang=en; Secure; SameSite=Lax", "auth=x; Secure; HttpOnly; SameSite=Lax"}}))
	if len(s.Findings) != 1 || s.Findings[0].Subject != "PHPSESSID" || s.Findings[0].Severity != "medium" || strings.Contains(s.Findings[0].Evidence, "secretvalue") {
		t.Error(s.Findings)
	}
}

func TestMixedAndOutside(t *testing.T) {
	pg := page("https://www.a.test/", `<script src="http://x.test/a.js"></script><img src='http://a.test/i.png'><a href="http://b.test">link</a><link rel="canonical" href="http://a.test/"><!-- <script src="http://no.test/x.js"></script> --><script src="//cdn.test/z.js"></script><iframe src="https://maps.test/e"></iframe><script src="https://static.a.test/own.js"></script><script src="/own.js"></script>`, nil)
	s := scan()
	mixed(s, pg)
	if f := has(s, "mixed_active"); f == nil || !strings.Contains(f.Evidence, "http://x.test/a.js") || strings.Contains(f.Evidence, "no.test") {
		t.Error(s.Findings)
	}
	if f := has(s, "mixed_media"); f == nil || strings.Contains(f.Evidence, "canonical") {
		t.Error(s.Findings)
	}
	if got := Outside(pg); !slices.Equal(got, []string{"cdn.test", "maps.test", "x.test"}) {
		t.Error(got)
	}
}

func TestSoftware(t *testing.T) {
	s := scan()
	software(s, page("https://a.test/", `<meta name="generator" content="WordPress 5.9"><script src="/jquery-3.7.1.min.js"></script>`, http.Header{"X-Powered-By": {"PHP/8.3.1"}, "Server": {"nginx"}}), time.Now())
	if len(s.Findings) != 2 || has(s, "software_old").Subject != "WordPress" {
		t.Error(s.Findings)
	}
	for _, c := range []struct {
		v    string
		min  []int
		want bool
	}{{"6", []int{6, 8}, false}, {"6.7.2", []int{6, 8}, true}, {"6.10", []int{6, 8}, false}, {"7.0", []int{6, 8}, false}, {"8.1.99", []int{8, 2}, true}} {
		if older(c.v, c.min) != c.want {
			t.Error(c.v)
		}
	}
}

func TestExposedFiles(t *testing.T) {
	asked := []string{}
	files := map[string]string{"/.env": "APP_KEY=topsecret\n", "/backup.sql": "<html>We could not find INSERT INTO this page</html>"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		if b, ok := files[r.URL.Path]; ok {
			fmt.Fprint(w, b)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	s := scan()
	prober(zone{}).files(t.Context(), s, mustURL(t, srv.URL))
	if len(s.Findings) != 1 || s.Findings[0].Subject != "/.env" || strings.Contains(s.Findings[0].Evidence, "topsecret") || !s.Done["exposed_file"] {
		t.Error(s.Findings)
	}
	if len(asked) != len(secrets) || len(secrets) > 4 {
		t.Error("more requests than announced", asked)
	}
}

func TestRecords(t *testing.T) {
	z := zone{"a.test 15": {"10 mx.a.test"}, "a.test 16": {"v=spf1 +all", "other"}, "_dmarc.a.test 16": {"v=DMARC1; p=none"}, "a.test 257": {"issue x"}, "a.test 1": {"192.0.2.1"}, "a.test 2": {"ns"}}
	s := scan()
	s.Domain = "a.test"
	prober(z).records(t.Context(), s, "a.test")
	if has(s, "spf_weak").Severity != "high" || has(s, "dmarc_none") == nil || has(s, "caa_missing") != nil || len(s.DNS["MX"]) != 1 || s.DNS["TXT"] != nil {
		t.Error(s.Findings, s.DNS)
	}
	z["a.test 16"], z["_dmarc.a.test 16"] = []string{"fail"}, []string{"fail"}
	s = scan()
	s.Domain = "a.test"
	prober(z).records(t.Context(), s, "a.test")
	if s.Done["spf_missing"] || s.Done["dmarc_missing"] || has(s, "spf_missing") != nil || len(s.Notes) != 2 {
		t.Error("a silent DNS server was taken for a missing record", s)
	}
	p := prober(zone{"a.test.bl 1": {"127.0.1.2"}, "a.test.busy 1": {"127.255.255.254"}})
	p.Zones = []string{"bl", "busy"}
	s = scan()
	s.Domain = "a.test"
	p.listed(t.Context(), s)
	if len(s.Findings) != 1 || s.Findings[0].Subject != "bl" || s.Done["blocklisted"] {
		t.Error(s.Findings, s.Done)
	}
}

func TestRegistry(t *testing.T) {
	end := time.Now().Add(10 * 24 * time.Hour)
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/domain/shop.co.test" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"events":[{"eventAction":"expiration","eventDate":%q}]}`, end.UTC().Format(time.RFC3339))
	}))
	defer srv.Close()
	p := prober(zone{})
	p.RDAP = srv.URL
	s := scan()
	p.registry(t.Context(), s, "www.booking.shop.co.test", "")
	if s.Domain != "shop.co.test" || s.DomainEnds.Unix() != end.Unix() || has(s, "domain_expiring").Severity != "high" {
		t.Errorf("%+v", s)
	}
	status = 500
	s = scan()
	p.registry(t.Context(), s, "shop.co.test", "")
	if s.DomainNote == "" || s.Done["domain_expiring"] || len(s.Findings) != 0 {
		t.Error("a broken registry must leave the finding alone", s)
	}
	s = scan()
	p.registry(t.Context(), s, "unknown.test", "")
	if !strings.Contains(s.DomainNote, "by hand") || s.Domain != "unknown.test" {
		t.Error(s.DomainNote)
	}
}

func TestProof(t *testing.T) {
	body, file := "", ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == ProofPath("tok") && file == "redirect":
			http.Redirect(w, r, "http://elsewhere.test/", 302)
		case r.URL.Path == ProofPath("tok") && file != "":
			fmt.Fprint(w, file)
		case r.URL.Path == "/":
			fmt.Fprint(w, body)
		default:
			fmt.Fprint(w, "tok is mentioned here but this is no proof")
		}
	}))
	defer srv.Close()
	z := zone{}
	p := prober(z)
	try := func(want string) {
		t.Helper()
		if how, _ := p.Prove(t.Context(), srv.URL+"/", "tok"); how != want {
			t.Errorf("got %q, want %q", how, want)
		}
	}
	try("")
	file = "redirect"
	try("")
	file, body = "", `<meta name="description" content="tok">`
	try("")
	body = `<meta name="nightlatch-site" content="tok">`
	try("meta")
	file = "tok\n"
	try("file")
	z["_nightlatch.127.0.0.1 16"] = []string{"nightlatch=tok"}
	try("dns")
}

func TestTextAndDiff(t *testing.T) {
	a := Lines(`<html><head><title>x</title></head><body><nav><a>Home</a><a>Prices</a></nav><p>We are <b>open</b> today</p><script>var a=1</script><p>Visitors: 1024</p></body>`)
	if strings.Join(a, "|") != "Home|Prices|We are open today|Visitors: 1024" {
		t.Error(a)
	}
	b := slices.Clone(a)
	b[3] = "Visitors: 1031"
	if Fingerprint("x", a) != Fingerprint("X", b) {
		t.Error("a counter changed the fingerprint")
	}
	if _, r := Diff(a, b); r != 0 {
		t.Error("a counter counts as a change", r)
	}
	b[2] = "We are closed"
	e, r := Diff(a, b)
	if r <= 0 || r > .5 || len(e) != 5 || e[2] != (Edit{"-", "We are open today"}) || e[3] != (Edit{"+", "We are closed"}) {
		t.Error(e, r)
	}
	if _, r := Diff(a, []string{"other"}); r != 1 {
		t.Error(r)
	}
	if Defaced("Hacked by nobody", nil) == "" || Defaced("Shop", []string{"We hacked together a table"}) != "" {
		t.Error("wording check is wrong")
	}
}

func TestDNSWire(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		b := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			q := slices.Clone(b[:n])
			typ := binary.BigEndian.Uint16(q[n-4:])
			m := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, q[12:]...)
			add := func(t uint16, data ...byte) {
				m[7]++
				m = append(m, 0xc0, 12)
				m = binary.BigEndian.AppendUint16(m, t)
				m = append(m, 0, 1, 0, 0, 0, 60)
				m = binary.BigEndian.AppendUint16(m, uint16(len(data)))
				m = append(m, data...)
			}
			switch typ {
			case TypeA:
				add(5, 1, 'x', 0xc0, 12) // an alias first
				add(TypeA, 192, 0, 2, 7)
			case TypeMX:
				add(TypeMX, 0, 10, 2, 'm', 'x', 0xc0, 12)
			case TypeTXT:
				add(TypeTXT, 3, 'a', 'b', 'c', 1, 'd')
			case TypeCAA:
				add(TypeCAA, append([]byte{0, 5}, "issueca.test"...)...)
			case TypeNS:
				m[3] |= 3
			case TypeAAAA:
				add(TypeAAAA, 1, 2)
			}
			_, _ = pc.WriteTo(m, from)
		}
	}()
	d := DNS{pc.LocalAddr().String()}
	for typ, want := range map[uint16]string{TypeA: "192.0.2.7", TypeMX: "10 mx.shop.test", TypeTXT: "abcd", TypeCAA: "issue ca.test"} {
		if got, err := d.Lookup(t.Context(), "shop.test", typ); err != nil || strings.Join(got, ",") != want {
			t.Error(typ, got, err)
		}
	}
	if _, err := d.Lookup(t.Context(), "shop.test", TypeNS); !errors.Is(err, ErrNoName) {
		t.Error(err)
	}
	if _, err := d.Lookup(t.Context(), "shop.test", TypeAAAA); err == nil {
		t.Error("a broken answer was accepted")
	}
	if _, _, err := label([]byte{0xc0, 0}, 0); err == nil {
		t.Error("a name that points to itself was accepted")
	}
}
