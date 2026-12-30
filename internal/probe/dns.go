package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

// Record types used by the checks.
const (
	TypeA    = 1
	TypeNS   = 2
	TypeMX   = 15
	TypeTXT  = 16
	TypeAAAA = 28
	TypeCAA  = 257
)

// ErrNoName means that the domain name does not exist.
var ErrNoName = errors.New("the name does not exist in DNS")

// Resolver answers DNS questions. An existing name without such a record gives an empty list and no error.
type Resolver interface {
	Lookup(ctx context.Context, name string, typ uint16) ([]string, error)
}

// DNS asks one server directly. The standard library has no CAA lookup, and it
// does not tell "no such record" from "the server did not answer".
type DNS struct{ Server string }

// SystemDNS uses the given server or the first one in /etc/resolv.conf.
func SystemDNS(server string) DNS {
	if server == "" {
		if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				if f := strings.Fields(l); len(f) > 1 && f[0] == "nameserver" {
					server = net.JoinHostPort(f[1], "53")
					break
				}
			}
		}
	}
	if server == "" {
		server = "127.0.0.1:53"
	}
	return DNS{server}
}

// Lookup sends the question over UDP and falls back to TCP for long answers.
func (d DNS) Lookup(ctx context.Context, name string, typ uint16) ([]string, error) {
	id := uint16(rand.Uint32())
	q, err := question(id, name, typ)
	if err != nil {
		return nil, err
	}
	var last error
	for range 2 {
		msg, err := d.ask(ctx, "udp", q)
		if err == nil && len(msg) > 2 && msg[2]&2 != 0 {
			msg, err = d.ask(ctx, "tcp", q)
		}
		if err == nil {
			return answers(msg, id, typ)
		}
		if last = err; ctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("the DNS server did not answer: %w", last)
}

func (d DNS) ask(ctx context.Context, network string, q []byte) ([]byte, error) {
	c, err := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, network, d.Server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	if network == "tcp" {
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			return nil, err
		}
		var n [2]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return nil, err
		}
		b := make([]byte, binary.BigEndian.Uint16(n[:]))
		_, err := io.ReadFull(c, b)
		return b, err
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	b := make([]byte, 4096)
	for {
		n, err := c.Read(b)
		if err != nil {
			return nil, err
		}
		if n >= 12 && b[0] == q[0] && b[1] == q[1] { // ignore stray packets
			return b[:n], nil
		}
	}
}

func question(id uint16, name string, typ uint16) ([]byte, error) {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = append(b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0) // recursion wanted, one question
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if l == "" || len(l) > 63 {
			return nil, errors.New("not a valid domain name")
		}
		b = append(append(b, byte(len(l))), l...)
	}
	if len(b) > 266 {
		return nil, errors.New("not a valid domain name")
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, typ)
	return append(b, 0, 1), nil
}

var errAnswer = errors.New("the DNS answer could not be read")

func answers(m []byte, id, typ uint16) ([]string, error) {
	if len(m) < 12 || binary.BigEndian.Uint16(m) != id || m[2]&0x80 == 0 {
		return nil, errAnswer
	}
	switch m[3] & 15 {
	case 0:
	case 3:
		return nil, ErrNoName
	default:
		return nil, fmt.Errorf("the DNS server reported error %d", m[3]&15)
	}
	at := 12
	for range binary.BigEndian.Uint16(m[4:]) {
		_, n, err := label(m, at)
		if err != nil {
			return nil, err
		}
		at = n + 4
	}
	out := []string{}
	for range binary.BigEndian.Uint16(m[6:]) {
		_, n, err := label(m, at)
		if err != nil || n+10 > len(m) {
			return nil, errAnswer
		}
		t, size := binary.BigEndian.Uint16(m[n:]), int(binary.BigEndian.Uint16(m[n+8:]))
		at = n + 10 + size
		if at > len(m) {
			return nil, errAnswer
		}
		if t != typ {
			continue // aliases come before the record itself
		}
		s, err := value(m, n+10, size, typ)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func value(m []byte, at, size int, typ uint16) (string, error) {
	d := m[at : at+size]
	switch typ {
	case TypeA, TypeAAAA:
		ip, ok := netip.AddrFromSlice(d)
		if !ok {
			return "", errAnswer
		}
		return ip.String(), nil
	case TypeNS:
		s, _, err := label(m, at)
		return s, err
	case TypeMX:
		if size < 3 {
			return "", errAnswer
		}
		s, _, err := label(m, at+2)
		return fmt.Sprintf("%d %s", binary.BigEndian.Uint16(d), s), err
	case TypeTXT:
		s := ""
		for len(d) > 0 {
			n := int(d[0])
			if n+1 > len(d) {
				return "", errAnswer
			}
			s, d = s+string(d[1:n+1]), d[n+1:]
		}
		return strings.ToValidUTF8(s, "?"), nil
	case TypeCAA:
		if size < 2 || int(d[1])+2 > size {
			return "", errAnswer
		}
		return strings.ToValidUTF8(string(d[2:2+d[1]])+" "+string(d[2+d[1]:]), "?"), nil
	}
	return "", errAnswer
}

// label reads a possibly compressed name and returns the position after it.
func label(m []byte, at int) (string, int, error) {
	parts, end := []string{}, -1
	for range 128 {
		if at >= len(m) {
			return "", 0, errAnswer
		}
		n := int(m[at])
		switch {
		case n == 0:
			if end < 0 {
				end = at + 1
			}
			return strings.ToLower(strings.ToValidUTF8(strings.Join(parts, "."), "?")), end, nil
		case n&0xc0 == 0xc0:
			if at+1 >= len(m) {
				return "", 0, errAnswer
			}
			if end < 0 {
				end = at + 2
			}
			at = (n&0x3f)<<8 | int(m[at+1])
		case n > 63 || at+1+n > len(m):
			return "", 0, errAnswer
		default:
			parts = append(parts, string(m[at+1:at+1+n]))
			at += 1 + n
		}
	}
	return "", 0, errAnswer
}
