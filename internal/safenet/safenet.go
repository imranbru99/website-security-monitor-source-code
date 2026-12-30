// Package safenet makes outgoing connections that cannot be pointed at the
// inside of a network. Every connection is checked after the name was resolved,
// so redirects and changing DNS answers are covered as well.
package safenet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"syscall"
	"time"
)

// ErrPrivate is returned for addresses that are not on the public internet.
var ErrPrivate = errors.New("the address belongs to a private or reserved network")

// ErrPort is returned for ports other than 80 and 443.
var ErrPort = errors.New("only the ports 80 and 443 are used")

// DialFunc opens a connection.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Dialer returns a dial function that refuses private addresses and unusual ports unless allowed.
func Dialer(allowPrivate bool) DialFunc {
	d := &net.Dialer{Timeout: 10 * time.Second}
	if !allowPrivate {
		d.Control = func(_, addr string, _ syscall.RawConn) error {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return err
			}
			if !publicIP(net.ParseIP(host)) {
				return ErrPrivate
			}
			if port != "80" && port != "443" {
				return ErrPort
			}
			return nil
		}
	}
	return d.DialContext
}

// Client returns an HTTP client on top of a dial function. Redirects open new
// connections through the same function. Proxies from the environment are not
// used, because a proxy would resolve names out of our sight.
func Client(dial DialFunc, roots *x509.CertPool, timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if r.URL.Scheme != "https" && via[len(via)-1].URL.Scheme == "https" {
			return errors.New("a redirect left the encrypted connection")
		}
		return nil
	}, Transport: &http.Transport{
		DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10,
	}}
}

func publicIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, n := range reserved {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// reserved lists ranges that are not part of the public internet, and IPv6 ranges that can wrap a private IPv4 address.
var reserved = func() (ns []*net.IPNet) {
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "::/96", "64:ff9b::/32", "2001::/32", "2001:db8::/32", "2002::/16", "fec0::/10"} {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			panic(err)
		}
		ns = append(ns, n)
	}
	return ns
}()
