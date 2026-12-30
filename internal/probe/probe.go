// Package probe looks at a website the way a visitor does and reports what it
// finds. Every check is passive: ordinary requests for the home page, a very
// short list of files that must never be public, DNS and the domain registry.
package probe

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/imranbru99/website-security-monitor-source-code/internal/safenet"
)

const maxBody = 1500 << 10

// Prober holds the connections used by the checks.
type Prober struct {
	Dial  safenet.DialFunc
	Roots *x509.CertPool // nil uses the system roots
	DNS   Resolver
	RDAP  string   // address of the registry data service
	Zones []string // domain blocklists; empty switches the check off
	Agent string
	Now   func() time.Time
}

// Finding is one problem. Code names an entry of the catalogue, Subject tells
// several findings of one kind apart. Severity is set only where it depends on the case.
type Finding struct{ Code, Subject, Evidence, Severity string }

// Page is the answer to one request.
type Page struct {
	URL, Final string
	Status     int
	Header     http.Header
	Cookies    []*http.Cookie
	Body       string
	Took       time.Duration
	Err        error
}

func (p *Prober) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

var errStop = errors.New("stop")

// get requests a page. Broken certificates are accepted here because they are
// judged by their own check, and a page behind one should still be examined.
func (p *Prober) get(ctx context.Context, address string, follow bool, limit int64) Page {
	pg := Page{URL: address}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	rq, err := http.NewRequestWithContext(ctx, "GET", address, nil)
	if err != nil {
		pg.Err = err
		return pg
	}
	rq.Header.Set("User-Agent", p.Agent)
	rq.Header.Set("Accept", "text/html,*/*;q=0.8")
	rq.Header.Set("Accept-Encoding", "gzip")
	tr := &http.Transport{DialContext: p.Dial, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 64 << 10, TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if !follow {
			return errStop
		}
		if len(via) >= 6 {
			return errors.New("the page redirects in a circle")
		}
		return nil
	}}
	at := time.Now()
	rs, err := cl.Do(rq)
	if err != nil && !(errors.Is(err, errStop) && rs != nil) {
		pg.Err, pg.Took = err, time.Since(at)
		return pg
	}
	defer rs.Body.Close()
	pg.Status, pg.Header, pg.Final, pg.Cookies = rs.StatusCode, rs.Header, rs.Request.URL.String(), rs.Cookies()
	if !errors.Is(err, errStop) {
		var body io.Reader = io.LimitReader(rs.Body, limit)
		b, err := io.ReadAll(body)
		if err != nil {
			pg.Err = err
		}
		if rs.Header.Get("Content-Encoding") == "gzip" {
			if z, e := gzip.NewReader(bytes.NewReader(b)); e == nil {
				b, _ = io.ReadAll(io.LimitReader(z, limit)) // a page cut at the limit still gives its beginning
			}
		}
		pg.Body = strings.ToValidUTF8(string(b), " ")
	}
	pg.Took = time.Since(at)
	return pg
}

// Home requests the home page and follows redirects.
func (p *Prober) Home(ctx context.Context, address string) Page {
	return p.get(ctx, address, true, maxBody)
}

// Works reports whether visitors get a page, and otherwise says why not.
func (pg Page) Works(mustContain string) (bool, string) {
	switch {
	case pg.Err != nil:
		return false, Plain(pg.Err)
	case pg.Status >= 500:
		return false, fmt.Sprintf("The server answered with error %d (%s).", pg.Status, http.StatusText(pg.Status))
	case pg.Status >= 400:
		return false, fmt.Sprintf("The address answered with %d (%s).", pg.Status, http.StatusText(pg.Status))
	case mustContain != "" && !strings.Contains(pg.Body, mustContain):
		return false, "The page loads, but the text “" + mustContain + "” is missing."
	}
	return true, ""
}

// Plain puts a connection error into words.
func Plain(err error) string {
	var dns *net.DNSError
	var ne net.Error
	s := err.Error()
	switch {
	case err == nil:
		return ""
	case errors.Is(err, safenet.ErrPrivate), errors.Is(err, safenet.ErrPort):
		return "Not checked: " + rootText(err) + "."
	case errors.As(err, &dns), errors.Is(err, ErrNoName):
		return "The domain name could not be found in DNS."
	case errors.As(err, &ne) && ne.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return "The server did not answer in time."
	case strings.Contains(s, "connection refused"):
		return "The server refused the connection."
	case strings.Contains(s, "redirects in a circle"):
		return "The page redirects in a circle."
	case strings.Contains(s, "tls:"), strings.Contains(s, "handshake"):
		return "No encrypted connection could be made."
	case strings.Contains(s, "EOF"), strings.Contains(s, "reset by peer"):
		return "The server closed the connection without an answer."
	}
	return "The page could not be loaded: " + rootText(err) + "."
}

func rootText(err error) string {
	for errors.Unwrap(err) != nil {
		err = errors.Unwrap(err)
	}
	return strings.TrimSuffix(err.Error(), ".")
}

// Scan is the result of a full inspection. Done lists the finding codes that
// were really evaluated: only those may be closed when nothing was found.
type Scan struct {
	Findings     []Finding
	Done         map[string]bool
	Cert         *Cert
	Domain       string
	DomainEnds   time.Time
	DomainNote   string
	DNS          map[string][]string
	Notes        []string // checks that could not be completed, in plain words
	FilesChecked int
}

func (s *Scan) done(codes ...string) {
	for _, c := range codes {
		s.Done[c] = true
	}
}

func (s *Scan) add(code, subject, evidence, severity string) {
	s.Findings = append(s.Findings, Finding{code, subject, evidence, severity})
}

// Inspect runs every check that looks at more than the text of the home page.
// domain may be empty; it is then found through the registry.
func (p *Prober) Inspect(ctx context.Context, address, domain string, home Page) *Scan {
	s := &Scan{Done: map[string]bool{}, DNS: map[string][]string{}}
	u, err := url.Parse(address)
	if err != nil {
		return s
	}
	p.certificate(ctx, s, u)
	p.redirect(ctx, s, u)
	if home.Err == nil && home.Status < 400 {
		headers(s, home)
		cookies(s, home)
		mixed(s, home)
		software(s, home, p.now())
	} else {
		s.Notes = append(s.Notes, "Page checks were skipped because the home page did not load.")
	}
	p.files(ctx, s, u)
	p.registry(ctx, s, u.Hostname(), domain)
	p.records(ctx, s, u.Hostname())
	p.listed(ctx, s)
	return s
}

var (
	titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	tokenRe = regexp.MustCompile(`(?i)<meta[^>]+name=["']?nightlatch-site["']?[^>]*>`)
)

// Prove looks for the token in DNS, in a file and in a meta tag of the home page.
// Redirects to other hosts are not followed: the proof has to be on the host itself.
func (p *Prober) Prove(ctx context.Context, address, token string) (string, bool) {
	u, err := url.Parse(address)
	if err != nil || token == "" {
		return "", false
	}
	txt, _ := p.DNS.Lookup(ctx, "_nightlatch."+u.Hostname(), TypeTXT)
	for _, t := range txt {
		if strings.TrimSpace(t) == "nightlatch="+token {
			return "dns", true
		}
	}
	base := u.Scheme + "://" + u.Host
	if pg := p.get(ctx, base+ProofPath(token), false, 1024); pg.Err == nil && pg.Status == 200 && strings.TrimSpace(pg.Body) == token {
		return "file", true
	}
	pg := p.get(ctx, address, false, maxBody)
	if pg.Err == nil && pg.Status == 200 {
		for _, m := range tokenRe.FindAllString(pg.Body, 5) {
			if strings.Contains(m, `"`+token+`"`) || strings.Contains(m, `'`+token+`'`) {
				return "meta", true
			}
		}
	}
	return "", false
}

// ProofPath is the address of the proof file on a site.
func ProofPath(token string) string { return "/.well-known/nightlatch-" + token + ".txt" }
