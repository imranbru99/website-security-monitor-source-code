package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// Cert describes the certificate a site presents.
type Cert struct {
	Issuer, Name, Protocol string
	Names                  []string
	From, Until            time.Time
}

func (p *Prober) shake(ctx context.Context, host string, cfg *tls.Config) (*tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	c, err := p.Dial(ctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	t := tls.Client(c, cfg)
	if err := t.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := t.ConnectionState()
	return &st, nil
}

func days(d time.Duration) string {
	n := int(d.Hours() / 24)
	switch n {
	case 0:
		return "less than a day"
	case 1:
		return "1 day"
	}
	return fmt.Sprintf("%d days", n)
}

func (p *Prober) certificate(ctx context.Context, s *Scan, u *url.URL) {
	host, port := u.Hostname(), u.Port()
	if u.Scheme != "https" || port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(host, port)
	st, err := p.shake(ctx, addr, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
	if err != nil {
		if u.Scheme == "http" {
			s.done("no_https")
			s.add("no_https", "", "No encrypted connection could be made to "+host+" on port 443.", "")
			return
		}
		s.Notes = append(s.Notes, "The certificate could not be read: "+Plain(err))
		return
	}
	leaf, now := st.PeerCertificates[0], p.now()
	s.Cert = &Cert{Issuer: issuer(leaf), Name: leaf.Subject.CommonName, Protocol: tls.VersionName(st.Version), Names: leaf.DNSNames, From: leaf.NotBefore, Until: leaf.NotAfter}
	s.done("no_https", "cert_expired", "cert_expiring", "cert_host", "cert_untrusted")
	left := leaf.NotAfter.Sub(now)
	on := leaf.NotAfter.UTC().Format("2 January 2006, 15:04 UTC")
	switch {
	case left <= 0:
		s.add("cert_expired", "", "The certificate of "+host+" ended on "+on+".", "")
	case now.Before(leaf.NotBefore):
		s.add("cert_untrusted", "", "The certificate is not valid before "+leaf.NotBefore.UTC().Format("2 January 2006")+".", "")
	case left < 7*24*time.Hour:
		s.add("cert_expiring", "", "The certificate ends on "+on+", in "+days(left)+".", "high")
	case left < 21*24*time.Hour:
		s.add("cert_expiring", "", "The certificate ends on "+on+", in "+days(left)+". Automatic renewal usually happens earlier than this.", "medium")
	}
	if leaf.VerifyHostname(host) != nil {
		s.add("cert_host", "", "The certificate is made out to "+names(leaf.DNSNames)+", not to "+host+".", "")
	}
	mid := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		mid.AddCert(c)
	}
	at := now
	if at.After(leaf.NotAfter) { // expiry is a finding of its own
		at = leaf.NotAfter.Add(-time.Second)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: p.Roots, Intermediates: mid, CurrentTime: at}); err != nil && !now.Before(leaf.NotBefore) {
		s.add("cert_untrusted", "", "The certificate was issued by “"+issuer(leaf)+"”, and no complete chain to a trusted authority was sent.", "")
	}
	// one handshake that offers only the outdated versions
	if old, err := p.shake(ctx, addr, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}); err == nil {
		s.done("tls_old")
		s.add("tls_old", "", "The server agreed to "+tls.VersionName(old.Version)+".", "")
	} else if strings.Contains(err.Error(), "protocol version") || strings.Contains(err.Error(), "handshake failure") {
		s.done("tls_old")
	}
}

func issuer(c *x509.Certificate) string {
	if len(c.Issuer.Organization) > 0 {
		return c.Issuer.Organization[0]
	}
	return c.Issuer.CommonName
}

func names(n []string) string {
	if len(n) == 0 {
		return "no host name"
	}
	if len(n) > 4 {
		return strings.Join(n[:4], ", ") + " and others"
	}
	return strings.Join(n, ", ")
}

// redirect follows the unencrypted address by hand and expects to arrive at https.
func (p *Prober) redirect(ctx context.Context, s *Scan, u *url.URL) {
	if u.Scheme != "https" || u.Port() != "" && u.Port() != "443" {
		return
	}
	at := "http://" + u.Host + "/"
	for range 5 {
		pg := p.get(ctx, at, false, 4096)
		if pg.Err != nil {
			if strings.Contains(pg.Err.Error(), "refused") {
				s.done("no_redirect") // nothing listens without encryption, which is fine
			}
			return
		}
		loc := pg.Header.Get("Location")
		if pg.Status < 300 || pg.Status > 399 || loc == "" {
			s.done("no_redirect")
			if pg.Status < 300 {
				s.add("no_redirect", "", at+" shows the page without encryption (status "+fmt.Sprint(pg.Status)+") and does not send visitors to https.", "")
			}
			return
		}
		next, err := url.Parse(at)
		if err == nil {
			next, err = next.Parse(loc)
		}
		if err != nil {
			return
		}
		if next.Scheme == "https" {
			s.done("no_redirect")
			return
		}
		at = next.String()
	}
}
