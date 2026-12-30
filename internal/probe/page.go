package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/imranbru99/website-security-monitor-source-code/internal/safenet"
)

func headers(s *Scan, pg Page) {
	h := pg.Header
	https := strings.HasPrefix(pg.Final, "https:")
	csp := strings.ToLower(h.Get("Content-Security-Policy"))
	miss := func(code, name string, bad bool) {
		s.done(code)
		if bad {
			s.add(code, "", "The answer of "+pg.Final+" has no "+name+" header.", "")
		}
	}
	if https {
		s.done("hdr_hsts")
		v := strings.ToLower(h.Get("Strict-Transport-Security"))
		if v == "" {
			s.add("hdr_hsts", "", "The answer of "+pg.Final+" has no Strict-Transport-Security header.", "")
		} else if m := regexp.MustCompile(`max-age\s*=\s*"?(\d+)`).FindStringSubmatch(v); m == nil || len(m[1]) < 8 && atoi(m[1]) < 90*86400 {
			s.add("hdr_hsts", "", "The header is there but only valid for a short time: "+v, "")
		}
	}
	miss("hdr_csp", "Content-Security-Policy", csp == "")
	miss("hdr_frame", "X-Frame-Options", h.Get("X-Frame-Options") == "" && !strings.Contains(csp, "frame-ancestors"))
	miss("hdr_nosniff", "X-Content-Type-Options: nosniff", !strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff"))
	miss("hdr_referrer", "Referrer-Policy", h.Get("Referrer-Policy") == "")
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

var sessionRe = regexp.MustCompile(`(?i)sess|sid|auth|token|login|cart|user`)

// cookies reports missing protections. Values are never kept.
func cookies(s *Scan, pg Page) {
	s.done("cookie")
	for _, c := range pg.Cookies {
		miss := []string{}
		important := sessionRe.MatchString(c.Name)
		if !c.Secure && strings.HasPrefix(pg.Final, "https:") {
			miss = append(miss, "Secure")
		}
		if !c.HttpOnly && important {
			miss = append(miss, "HttpOnly")
		}
		if c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode {
			miss = append(miss, "SameSite")
		}
		if len(miss) == 0 || !important && len(miss) == 1 && miss[0] == "SameSite" {
			continue
		}
		sev := "low"
		if important && slices.Contains(miss, "Secure") {
			sev = "medium"
		}
		s.add("cookie", clip(c.Name, 60), "The cookie “"+clip(c.Name, 60)+"” is set without "+strings.Join(miss, ", ")+".", sev)
	}
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

var (
	assetRe   = regexp.MustCompile(`(?is)<(script|iframe|link|img|video|audio|source|form)\b([^>]*)>`)
	attrRe    = regexp.MustCompile(`(?is)\b(src|href|action|rel)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	commentRe = regexp.MustCompile(`(?s)<!--.*?-->`)
)

type asset struct{ tag, address, rel string }

func assets(body string) []asset {
	out := []asset{}
	for _, m := range assetRe.FindAllStringSubmatch(commentRe.ReplaceAllString(body, ""), 3000) {
		a := asset{tag: strings.ToLower(m[1])}
		for _, at := range attrRe.FindAllStringSubmatch(m[2], 20) {
			v := html.UnescapeString(strings.Trim(at[2], `"'`))
			if strings.EqualFold(at[1], "rel") {
				a.rel = strings.ToLower(v)
			} else {
				a.address = strings.TrimSpace(v)
			}
		}
		if a.address != "" {
			out = append(out, a)
		}
	}
	return out
}

func mixed(s *Scan, pg Page) {
	if !strings.HasPrefix(pg.Final, "https:") {
		return
	}
	s.done("mixed_active", "mixed_media")
	hard, soft := []string{}, []string{}
	for _, a := range assets(pg.Body) {
		if !strings.HasPrefix(strings.ToLower(a.address), "http://") || a.tag == "link" && !strings.Contains(a.rel, "stylesheet") {
			continue
		}
		if slices.Contains([]string{"script", "iframe", "link", "form"}, a.tag) {
			hard = append(hard, a.address)
		} else {
			soft = append(soft, a.address)
		}
	}
	list := func(v []string) string {
		slices.Sort(v)
		v = slices.Compact(v)
		out := strings.Join(v[:min(3, len(v))], ", ")
		if len(v) > 3 {
			out += fmt.Sprintf(" and %d more", len(v)-3)
		}
		return clip(out, 500)
	}
	if len(hard) > 0 {
		s.add("mixed_active", "", "Loaded without encryption: "+list(hard)+".", "")
	}
	if len(soft) > 0 {
		s.add("mixed_media", "", "Loaded without encryption: "+list(soft)+".", "")
	}
}

// Outside returns the other hosts that run scripts or frames in the page.
func Outside(pg Page) []string {
	base, err := url.Parse(pg.Final)
	if err != nil {
		return nil
	}
	out := []string{}
	for _, a := range assets(pg.Body) {
		if a.tag != "script" && a.tag != "iframe" {
			continue
		}
		u, err := base.Parse(a.address)
		if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" || bare(u.Hostname()) == bare(base.Hostname()) || strings.HasSuffix(u.Hostname(), "."+bare(base.Hostname())) {
			continue
		}
		out = append(out, clip(strings.ToLower(u.Hostname()), 200))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func bare(h string) string { return strings.TrimPrefix(strings.ToLower(h), "www.") }

// old holds the oldest version that still counts as maintained. Reviewed on 2026-12-30:
// these are hints from version numbers a site shows in public, not proof of a weakness.
var old = []struct {
	name string
	re   *regexp.Regexp
	min  []int
	why  string
}{
	{"WordPress", regexp.MustCompile(`(?i)\bWordPress (\d+(?:\.\d+)*)`), []int{6, 8}, "versions before 6.8 are well behind the current releases"},
	{"Joomla", regexp.MustCompile(`(?i)\bJoomla!? (\d+(?:\.\d+)*)`), []int{5}, "support for Joomla 4 ended in October 2025"},
	{"Drupal", regexp.MustCompile(`(?i)\bDrupal (\d+(?:\.\d+)*)`), []int{10}, "Drupal 9 and older no longer get security updates"},
	{"PHP", regexp.MustCompile(`(?i)\bPHP/(\d+(?:\.\d+)*)`), []int{8, 2}, "PHP 8.1 and older no longer get security updates"},
	{"Apache", regexp.MustCompile(`(?i)\bApache/(\d+(?:\.\d+)*)`), []int{2, 4}, "Apache 2.2 stopped getting updates in 2017"},
	{"nginx", regexp.MustCompile(`(?i)\bnginx/(\d+(?:\.\d+)*)`), []int{1, 26}, "releases before 1.26 no longer get fixes from the project"},
	{"OpenSSL", regexp.MustCompile(`(?i)\bOpenSSL/(\d+(?:\.\d+)*)`), []int{3}, "OpenSSL 1.x is out of public support"},
	{"jQuery", regexp.MustCompile(`(?i)jquery[-./@](\d+\.\d+\.\d+)`), []int{3, 5}, "versions before 3.5 have known cross-site scripting problems"},
}

func software(s *Scan, pg Page, _ time.Time) {
	s.done("software_old", "software_shown")
	gen := []string{}
	for _, m := range regexp.MustCompile(`(?is)<meta[^>]+name=["']?generator["']?[^>]*>`).FindAllString(pg.Body, 5) {
		if c := regexp.MustCompile(`(?is)content=["']([^"']*)`).FindStringSubmatch(m); c != nil {
			gen = append(gen, html.UnescapeString(c[1]))
		}
	}
	srv := []string{}
	for _, h := range []string{"Server", "X-Powered-By", "X-Generator"} {
		if v := pg.Header.Get(h); v != "" {
			srv = append(srv, clip(v, 120))
		}
	}
	js := []string{}
	for _, a := range assets(pg.Body) {
		if a.tag == "script" {
			js = append(js, a.address)
		}
	}
	text := strings.Join(slices.Concat(gen, srv, js), "\n")
	shown := []string{}
	for _, o := range old {
		m := o.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		if o.name != "jQuery" {
			shown = append(shown, o.name+" "+m[1])
		}
		if older(m[1], o.min) {
			s.add("software_old", o.name, "The site says it runs "+o.name+" "+m[1]+"; "+o.why+". Hosting companies sometimes fix old versions without changing the number.", "")
		}
	}
	if len(shown) > 0 {
		s.add("software_shown", "", "Visible to everyone: "+strings.Join(shown, ", ")+".", "")
	}
}

// older compares only as many parts as are known: "6" is not older than 6.8.
func older(v string, min []int) bool {
	for i, p := range strings.Split(v, ".") {
		if i >= len(min) {
			return false
		}
		if n := atoi(p); n != min[i] {
			return n < min[i]
		}
	}
	return false
}

// secrets is the complete list of files that are asked for. Each has a pattern
// for its first bytes, so that a friendly "not found" page is not mistaken for one.
var secrets = []struct {
	path, what string
	is         *regexp.Regexp
}{
	{"/.env", "a settings file with passwords", regexp.MustCompile(`(?m)^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=`)},
	{"/.git/HEAD", "the source code history", regexp.MustCompile(`^(ref: refs/|[0-9a-f]{40}\s*$)`)},
	{"/wp-config.php.bak", "a copy of the WordPress settings", regexp.MustCompile(`DB_PASSWORD|DB_NAME|<\?php`)},
	{"/backup.sql", "a copy of the database", regexp.MustCompile(`(?i)CREATE TABLE|INSERT INTO|-- (MySQL|MariaDB|PostgreSQL) (dump|database)`)},
}

// files asks for four well-known paths. Only the answer yes or no leaves this
// function: the content is compared in memory and dropped.
func (p *Prober) files(ctx context.Context, s *Scan, u *url.URL) {
	ok := true
	for _, f := range secrets {
		pg := p.get(ctx, u.Scheme+"://"+u.Host+f.path, false, 2048)
		if pg.Err != nil || pg.Status >= 500 || pg.Status == 429 {
			ok = false
			continue
		}
		s.FilesChecked++
		if pg.Status == 200 && !strings.Contains(strings.ToLower(pg.Body), "<html") && f.is.MatchString(pg.Body) {
			s.add("exposed_file", f.path, u.Scheme+"://"+u.Host+f.path+" can be opened by anyone and looks like "+f.what+". The content was not stored.", "")
		}
	}
	if ok {
		s.done("exposed_file")
	} else {
		s.Notes = append(s.Notes, "Some files could not be checked because the server did not answer.")
	}
}

// registry asks RDAP for the registration. The registered domain is found by
// removing labels from the left until a registry knows the name.
func (p *Prober) registry(ctx context.Context, s *Scan, host, domain string) {
	try := []string{domain}
	if domain == "" {
		try = try[:0]
		l := strings.Split(bare(host), ".")
		for i := range l[:len(l)-1] {
			try = append(try, strings.Join(l[i:], "."))
		}
		try = try[:min(4, len(try))]
	}
	s.Domain = domain
	if s.Domain == "" {
		s.Domain = bare(host)
	}
	if p.RDAP == "" {
		return
	}
	cl := safenet.Client(p.Dial, p.Roots, 12*time.Second)
	for _, d := range try {
		end, err := p.rdap(ctx, cl, d)
		if errors.Is(err, errUnknown) {
			continue
		}
		if err != nil {
			s.DomainNote = "The registry could not be asked: " + Plain(err)
			return
		}
		s.Domain = d
		if end.IsZero() {
			s.DomainNote = "The registry does not publish an end date for " + d + "."
			return
		}
		s.DomainEnds = end
		s.done("domain_expiring")
		if f := DomainFinding(d, end, p.now()); f != nil {
			s.Findings = append(s.Findings, *f)
		}
		return
	}
	s.DomainNote = "No registry record was found. You can enter the end date by hand."
}

// DomainFinding judges the end of a registration, also for dates entered by hand.
func DomainFinding(domain string, end, now time.Time) *Finding {
	left, sev := end.Sub(now), ""
	switch {
	case left <= 0:
		return &Finding{"domain_expiring", "", "The registration of " + domain + " ended on " + end.UTC().Format("2 January 2006") + ".", "critical"}
	case left < 14*24*time.Hour:
		sev = "high"
	case left < 45*24*time.Hour:
		sev = "medium"
	default:
		return nil
	}
	return &Finding{"domain_expiring", "", "The registration of " + domain + " ends on " + end.UTC().Format("2 January 2006") + ", in " + days(left) + ".", sev}
}

var errUnknown = errors.New("unknown domain")

func (p *Prober) rdap(ctx context.Context, cl *http.Client, domain string) (time.Time, error) {
	rq, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(p.RDAP, "/")+"/domain/"+url.PathEscape(domain), nil)
	if err != nil {
		return time.Time{}, err
	}
	rq.Header.Set("User-Agent", p.Agent)
	rq.Header.Set("Accept", "application/rdap+json")
	rs, err := cl.Do(rq)
	if err != nil {
		return time.Time{}, err
	}
	defer rs.Body.Close()
	if rs.StatusCode == 404 || rs.StatusCode == 400 {
		return time.Time{}, errUnknown
	}
	if rs.StatusCode != 200 {
		return time.Time{}, fmt.Errorf("status %d", rs.StatusCode)
	}
	var d struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		}
	}
	if err := json.NewDecoder(io.LimitReader(rs.Body, 1<<20)).Decode(&d); err != nil {
		return time.Time{}, errors.New("the answer could not be read")
	}
	for _, e := range d.Events {
		if e.Action == "expiration" {
			for _, form := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
				if t, err := time.Parse(form, e.Date); err == nil {
					return t, nil
				}
			}
		}
	}
	return time.Time{}, nil
}

// records reads DNS and judges the mail protections of the domain.
func (p *Prober) records(ctx context.Context, s *Scan, host string) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	get := func(key, name string, typ uint16) ([]string, bool) {
		v, err := p.DNS.Lookup(ctx, name, typ)
		if err != nil && !errors.Is(err, ErrNoName) {
			s.Notes = append(s.Notes, "DNS records ("+key+") could not be read.")
			return nil, false
		}
		if v == nil {
			v = []string{}
		}
		if key != "" {
			s.DNS[key] = v
		}
		return v, true
	}
	get("A", host, TypeA)
	get("NS", s.Domain, TypeNS)
	mx, okMX := get("MX", s.Domain, TypeMX)
	if txt, ok := get("TXT", s.Domain, TypeTXT); ok {
		delete(s.DNS, "TXT") // other TXT entries are none of our business
		spf := []string{}
		for _, t := range txt {
			if l := strings.ToLower(t); l == "v=spf1" || strings.HasPrefix(l, "v=spf1 ") {
				spf = append(spf, t)
			}
		}
		s.DNS["SPF"] = spf
		s.done("spf_missing", "spf_weak")
		switch {
		case len(spf) == 0 && okMX && len(mx) > 0:
			s.add("spf_missing", "", s.Domain+" receives mail but has no SPF record.", "")
		case len(spf) == 0:
			s.add("spf_missing", "", s.Domain+" has no SPF record.", "low")
		case len(spf) > 1:
			s.add("spf_weak", "", fmt.Sprintf("%s has %d SPF records. Receivers then ignore all of them.", s.Domain, len(spf)), "")
		case regexp.MustCompile(`(?i)(^|\s)\+?all(\s|$)`).MatchString(spf[0]):
			s.add("spf_weak", "", "The record allows every server in the world to send: "+clip(spf[0], 200), "high")
		}
	}
	if txt, ok := get("DMARC", "_dmarc."+s.Domain, TypeTXT); ok {
		rec := ""
		for _, t := range txt {
			if strings.HasPrefix(strings.ToLower(t), "v=dmarc1") {
				rec = t
			}
		}
		s.DNS["DMARC"] = []string{}
		if rec != "" {
			s.DNS["DMARC"] = []string{rec}
		}
		s.done("dmarc_missing", "dmarc_none")
		if rec == "" {
			s.add("dmarc_missing", "", "_dmarc."+s.Domain+" has no DMARC record.", "")
		} else if regexp.MustCompile(`(?i);\s*p\s*=\s*none`).MatchString(rec) {
			s.add("dmarc_none", "", "The record only asks for reports: "+clip(rec, 200), "")
		}
	}
	if v, ok := get("CAA", s.Domain, TypeCAA); ok {
		s.done("caa_missing")
		if len(v) == 0 {
			s.add("caa_missing", "", s.Domain+" has no CAA record.", "")
		}
	}
}

// listed asks the configured blocklists about the domain.
func (p *Prober) listed(ctx context.Context, s *Scan) {
	if len(p.Zones) == 0 {
		return
	}
	ok := true
	for _, z := range p.Zones {
		v, err := p.DNS.Lookup(ctx, s.Domain+"."+z, TypeA)
		if errors.Is(err, ErrNoName) {
			continue
		}
		// 127.255.255.x is how lists say that they refuse to answer
		if err != nil || slices.ContainsFunc(v, func(a string) bool { return strings.HasPrefix(a, "127.255.") }) {
			ok = false
			s.Notes = append(s.Notes, "The blocklist "+z+" did not give an answer.")
			continue
		}
		if slices.ContainsFunc(v, func(a string) bool { return strings.HasPrefix(a, "127.") }) {
			s.add("blocklisted", z, s.Domain+" is on the list "+z+".", "")
		}
	}
	if ok {
		s.done("blocklisted")
	}
}
