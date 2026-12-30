// Package demoweb is a small fictional internet inside the process. It gives
// the demo mode websites, certificates, DNS records and a domain registry for
// names that end in .test, so that every check really runs without contacting anybody.
package demoweb

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/imranbru99/website-security-monitor-source-code/internal/probe"
)

// Site is one fictional website.
type Site struct {
	Host, Title string
	Body        []string // paragraphs
	Later       []string // replaces Body after the change
	LaterTitle  string
	LaterScript string        // script added after the change
	Head        string        // extra markup in the head
	Header      http.Header   // extra answer headers
	Cookies     []string      // Set-Cookie lines
	Safe        bool          // sends all recommended headers
	Plain       bool          // shows the page without encryption as well
	OldTLS      bool          // still accepts TLS 1.0
	CertDays    int           // remaining days of the certificate
	DomainDays  int           // remaining days of the registration
	Files       []string      // files that should not be public
	Base        time.Duration // typical answer time
	Outage      time.Duration // out of order for this long after the start
	Listed      bool
	Zone        map[string][]string // name + " " + type -> values
	LaterZone   map[string][]string
}

// World answers for all sites.
type World struct {
	mu      sync.Mutex
	sites   map[string]*Site
	proofs  map[string]string
	certs   map[string]*tls.Certificate
	roots   *x509.CertPool
	ca      *x509.Certificate
	caKey   *ecdsa.PrivateKey
	started time.Time
	later   bool
	fast    bool
	plain   chan net.Conn
	secure  chan net.Conn
}

// New starts the fictional internet.
func New(sites []Site) (*World, error) {
	w := &World{sites: map[string]*Site{}, proofs: map[string]string{}, certs: map[string]*tls.Certificate{}, started: time.Now(), plain: make(chan net.Conn), secure: make(chan net.Conn)}
	for _, s := range sites {
		w.sites[s.Host] = &s
	}
	var err error
	if w.caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return nil, err
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{"Demo Trust Services"}, CommonName: "Demo Root"}, NotBefore: time.Now().AddDate(-1, 0, 0), NotAfter: time.Now().AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &w.caKey.PublicKey, w.caKey)
	if err != nil {
		return nil, err
	}
	if w.ca, err = x509.ParseCertificate(der); err != nil {
		return nil, err
	}
	w.roots = x509.NewCertPool()
	w.roots.AddCert(w.ca)
	quiet := log.New(io.Discard, "", 0)
	h := http.HandlerFunc(w.serve)
	go func() {
		_ = (&http.Server{Handler: h, ErrorLog: quiet, ReadTimeout: time.Minute}).Serve(pipes{w.plain})
	}()
	secure := tls.NewListener(pipes{w.secure}, &tls.Config{GetConfigForClient: w.config})
	go func() { _ = (&http.Server{Handler: h, ErrorLog: quiet, ReadTimeout: time.Minute}).Serve(secure) }()
	return w, nil
}

// Roots trusts the authority that signs the certificates of this world.
func (w *World) Roots() *x509.CertPool { return w.roots }

// Change switches every site to its later state.
func (w *World) Change() { w.mu.Lock(); w.later = true; w.mu.Unlock() }

// Quick switches the waiting times off while sample data is made.
func (w *World) Quick(on bool) { w.mu.Lock(); w.fast = on; w.mu.Unlock() }

// Restart begins the outages again.
func (w *World) Restart() { w.mu.Lock(); w.started = time.Now(); w.mu.Unlock() }

// Publish puts a proof file on a site, as its owner would.
func (w *World) Publish(host, token string) { w.mu.Lock(); w.proofs[host] = token; w.mu.Unlock() }

// Has reports whether a host belongs to this world.
func (w *World) Has(host string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.sites[host] != nil
}

// Down reports whether a site is in its outage.
func (w *World) down(s *Site) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return s.Outage > 0 && w.later && time.Since(w.started) < s.Outage
}

type pipes struct{ ch chan net.Conn }

func (p pipes) Accept() (net.Conn, error) { return <-p.ch, nil }
func (p pipes) Close() error              { return nil }
func (p pipes) Addr() net.Addr            { return &net.IPAddr{} }

// ErrOutside is returned for real websites.
var ErrOutside = errors.New("demo mode only reaches its own .test websites")

// Dial connects to a site of this world and to nothing else.
func (w *World) Dial(ctx context.Context, _, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(host, ".test") {
		return nil, ErrOutside
	}
	if host != "rdap.test" && host != "hooks.oakandwire.test" && !w.Has(strings.TrimPrefix(host, "www.")) {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	ch := w.secure
	if port == "80" {
		ch = w.plain
	}
	a, b := net.Pipe()
	select {
	case ch <- b:
		return a, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (w *World) config(h *tls.ClientHelloInfo) (*tls.Config, error) {
	c, err := w.cert(h.ServerName)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{*c}, MinVersion: tls.VersionTLS12}
	if s := w.sites[strings.TrimPrefix(h.ServerName, "www.")]; s != nil && s.OldTLS {
		cfg.MinVersion = tls.VersionTLS10
	}
	return cfg, nil
}

func (w *World) cert(host string) (*tls.Certificate, error) {
	host = strings.TrimPrefix(host, "www.")
	w.mu.Lock()
	defer w.mu.Unlock()
	if c := w.certs[host]; c != nil {
		return c, nil
	}
	left := 71
	if s := w.sites[host]; s != nil && s.CertDays != 0 {
		left = s.CertDays
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	end := time.Now().AddDate(0, 0, left).Truncate(24 * time.Hour).Add(9*time.Hour + 14*time.Minute)
	t := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host, "www." + host}, NotBefore: end.AddDate(0, 0, -90), NotAfter: end, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, w.ca, &k.PublicKey, w.caKey)
	if err != nil {
		return nil, err
	}
	w.certs[host] = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	return w.certs[host], nil
}

func (w *World) serve(rw http.ResponseWriter, r *http.Request) {
	host := strings.TrimPrefix(strings.Split(r.Host, ":")[0], "www.")
	if host == "rdap.test" {
		w.registry(rw, r)
		return
	}
	if host == "hooks.oakandwire.test" {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
		rw.WriteHeader(204)
		return
	}
	s := w.sites[host]
	if s == nil {
		http.NotFound(rw, r)
		return
	}
	w.mu.Lock()
	later, fast, proof := w.later, w.fast, w.proofs[host]
	w.mu.Unlock()
	if !fast {
		// an answer time that wanders a little during the day
		wave := 1 + .25*math.Sin(float64(time.Now().Unix()%7200)/7200*2*math.Pi)
		time.Sleep(time.Duration(float64(s.Base) * wave * (.85 + .3*mrand.Float64())))
	}
	h := rw.Header()
	h.Set("Server", "nginx")
	for k, v := range s.Header {
		h[k] = v
	}
	if w.down(s) {
		http.Error(rw, "Error establishing a database connection", 503)
		return
	}
	if r.TLS == nil && !s.Plain {
		http.Redirect(rw, r, "https://"+r.Host+r.URL.Path, http.StatusMovedPermanently)
		return
	}
	if proof != "" && r.URL.Path == probe.ProofPath(proof) {
		fmt.Fprint(rw, proof)
		return
	}
	if slices.Contains(s.Files, r.URL.Path) {
		switch r.URL.Path {
		case "/.env":
			fmt.Fprint(rw, "APP_NAME=demo\nDB_PASSWORD=not-a-real-password\n")
		case "/.git/HEAD":
			fmt.Fprint(rw, "ref: refs/heads/main\n")
		}
		return
	}
	if s.Safe {
		for k, v := range map[string]string{"Strict-Transport-Security": "max-age=31536000", "Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "strict-origin-when-cross-origin", "X-Frame-Options": "SAMEORIGIN"} {
			h.Set(k, v)
		}
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	if r.URL.Path != "/" {
		rw.WriteHeader(404)
		fmt.Fprint(rw, "<html><body><h1>Page not found</h1></body></html>")
		return
	}
	for _, c := range s.Cookies {
		h.Add("Set-Cookie", c)
	}
	title, body, script := s.Title, s.Body, ""
	if later {
		if s.Later != nil {
			body = s.Later
		}
		if s.LaterTitle != "" {
			title = s.LaterTitle
		}
		if s.LaterScript != "" {
			script = `<script src="` + s.LaterScript + `"></script>`
		}
	}
	fmt.Fprintf(rw, "<!doctype html><html><head><title>%s</title>%s%s</head><body><h1>%s</h1><p>%s</p><footer>© %d</footer></body></html>", title, s.Head, script, title, strings.Join(body, "</p><p>"), time.Now().Year())
}

func (w *World) registry(rw http.ResponseWriter, r *http.Request) {
	d := strings.TrimPrefix(r.URL.Path, "/domain/")
	s := w.sites[d]
	if s == nil {
		http.NotFound(rw, r)
		return
	}
	left := s.DomainDays
	if left == 0 {
		left = 240
	}
	rw.Header().Set("Content-Type", "application/rdap+json")
	fmt.Fprintf(rw, `{"ldhName":%q,"events":[{"eventAction":"registration","eventDate":"2019-04-02T10:00:00Z"},{"eventAction":"expiration","eventDate":%q}]}`, d, time.Now().UTC().AddDate(0, 0, left).Truncate(24*time.Hour).Format(time.RFC3339))
}

var typeNames = map[uint16]string{probe.TypeA: "A", probe.TypeNS: "NS", probe.TypeMX: "MX", probe.TypeTXT: "TXT", probe.TypeAAAA: "AAAA", probe.TypeCAA: "CAA"}

// Lookup answers DNS questions for this world.
func (w *World) Lookup(_ context.Context, name string, typ uint16) ([]string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	key := name + " " + typeNames[typ]
	if d, ok := strings.CutSuffix(name, ".blocklist.test"); ok {
		if s := w.sites[d]; s != nil && s.Listed && w.later {
			return []string{"127.0.1.2"}, nil
		}
		return nil, probe.ErrNoName
	}
	for host, s := range w.sites {
		if name != host && !strings.HasSuffix(name, "."+host) {
			continue
		}
		if v, ok := s.LaterZone[key]; ok && w.later {
			return slices.Clone(v), nil
		}
		if v, ok := s.Zone[key]; ok {
			return slices.Clone(v), nil
		}
		if name == host {
			switch typ {
			case probe.TypeA:
				return []string{"192.0.2." + fmt.Sprint(10+len(host))}, nil
			case probe.TypeNS:
				return []string{"ns1.demo-dns.test", "ns2.demo-dns.test"}, nil
			}
			return []string{}, nil
		}
	}
	return nil, probe.ErrNoName
}
