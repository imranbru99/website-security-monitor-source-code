package app

import (
	"net/url"
	"strings"
)

// Entry explains one kind of finding: in plain words for the owner, and with
// the exact change for whoever looks after the server.
type Entry struct {
	Code, Area, Severity string
	Title                string // what is wrong, as a sentence
	Why                  string // why it matters
	Do                   string // what the owner does
	Fix                  string // what the technician does
	Nginx, Apache, Caddy string // copyable lines
	Record               string // copyable DNS record; DOMAIN is replaced
	Confirm              string // label of the button when the change was intended
}

const headerNote = "Add the line, reload the web server and check the site once more. If a page builder or plugin sets the header already, change it there instead."

var catalogue = map[string]Entry{}

func init() {
	for _, e := range []Entry{
		{Code: "exposed_file", Area: "Files", Severity: "critical", Title: "A private file can be downloaded by anyone",
			Why:   "The file can contain passwords for the database, email or payment service. Automated scripts look for exactly this file on every website, all day long.",
			Do:    "Treat this as urgent, today. Ask your developer to remove the file from the public folder and to change every password in it. Removing the file is not enough: assume that somebody has already read it.",
			Fix:   "Move the file outside of the web root or delete it, block hidden files and backups in the web server, then replace all passwords, keys and tokens it contained. Check the access log for earlier requests of this address.",
			Nginx: "location ~ /\\.(?!well-known) { deny all; }\nlocation ~* \\.(bak|sql|old|swp)$ { deny all; }", Apache: "RedirectMatch 404 \"/\\.(?!well-known)\"\n<FilesMatch \"\\.(bak|sql|old|swp)$\">\n  Require all denied\n</FilesMatch>", Caddy: "@private path_regexp (/\\.(env|git)|\\.(bak|sql|old|swp)$)\nrespond @private 404"},
		{Code: "cert_expired", Area: "Encryption", Severity: "critical", Title: "Visitors see a security warning instead of the site",
			Why: "The certificate has ended. Browsers show a full-page warning and most people leave. Online payments and forms stop working.",
			Do:  "Call your hosting company or developer now and ask them to renew the certificate for this address. It usually takes a few minutes.",
			Fix: "Renew the certificate, reload the web server, and find out why the automatic renewal did not run: a blocked port 80, a changed DNS record or a stopped timer are the usual causes."},
		{Code: "cert_expiring", Area: "Encryption", Severity: "medium", Title: "The security certificate ends soon",
			Why: "On that day browsers begin to warn visitors away from the site. Certificates normally renew by themselves some weeks earlier, so the renewal may be broken.",
			Do:  "Ask whoever hosts the site to renew the certificate and to check the automatic renewal.",
			Fix: "Run the renewal by hand and read its output. With certbot: certbot renew --dry-run. Reload the web server afterwards, because it keeps using the old file until then."},
		{Code: "cert_host", Area: "Encryption", Severity: "critical", Title: "The certificate belongs to a different address",
			Why: "Browsers warn visitors because the certificate does not name this website. It looks exactly like a fake site.",
			Do:  "Ask your hosting company to issue a certificate that includes this address, with and without www.",
			Fix: "Request a certificate that lists every host name in use and make sure that the right virtual host answers for this name."},
		{Code: "cert_untrusted", Area: "Encryption", Severity: "high", Title: "Browsers may not trust the certificate",
			Why: "Part of the proof is missing or was issued by an unknown party. Some phones and apps refuse the connection even if your own browser accepts it.",
			Do:  "Ask your hosting company to install the complete certificate chain.",
			Fix: "Serve the full chain (fullchain.pem and not cert.pem), or replace a self-signed certificate with one from a public authority."},
		{Code: "tls_old", Area: "Encryption", Severity: "medium", Title: "The server still accepts outdated encryption",
			Why: "TLS 1.0 and 1.1 were retired years ago. Payment rules forbid them, and a check by a bank or insurer will complain.",
			Do:  "Ask your hosting company to switch off TLS 1.0 and 1.1. Visitors with a browser from the last ten years will notice nothing.",
			Fix: "Allow TLS 1.2 and 1.3 only.", Nginx: "ssl_protocols TLSv1.2 TLSv1.3;", Apache: "SSLProtocol -all +TLSv1.2 +TLSv1.3", Caddy: "tls {\n  protocols tls1.2 tls1.3\n}"},
		{Code: "no_https", Area: "Encryption", Severity: "high", Title: "The site has no encrypted address",
			Why: "Browsers mark the site as not secure. Anything typed into a form can be read on the way.",
			Do:  "Ask your hosting company to switch on https. Nearly all of them offer it at no extra cost.",
			Fix: "Install a certificate from a free authority, serve the site on port 443 and redirect port 80 to it."},
		{Code: "no_redirect", Area: "Encryption", Severity: "medium", Title: "Visitors can land on the unencrypted version",
			Why: "Whoever types the address without https stays on a connection that others in the same network can read and change.",
			Do:  "Ask your developer to send every visitor to the https address automatically.",
			Fix: "Redirect all requests on port 80 permanently.", Nginx: "server {\n  listen 80;\n  server_name DOMAIN www.DOMAIN;\n  return 301 https://$host$request_uri;\n}", Apache: "<VirtualHost *:80>\n  ServerName DOMAIN\n  Redirect permanent / https://DOMAIN/\n</VirtualHost>", Caddy: "# Caddy redirects by itself when the site address has no http:// in front\nDOMAIN {\n}"},
		{Code: "hdr_hsts", Area: "Browser protection", Severity: "medium", Title: "Browsers are not told to always use encryption",
			Why: "On a first visit in a café or hotel network, somebody could hold a visitor on an unencrypted copy of the site.",
			Do:  "Pass this on to your developer. It is one line, but it should be added only when every page works with https.",
			Fix: "Send the header on all https answers. Start with a short time if you are unsure. " + headerNote, Nginx: "add_header Strict-Transport-Security \"max-age=31536000\" always;", Apache: "Header always set Strict-Transport-Security \"max-age=31536000\"", Caddy: "header Strict-Transport-Security \"max-age=31536000\""},
		{Code: "hdr_csp", Area: "Browser protection", Severity: "low", Title: "The site does not say which code may run on it",
			Why: "If somebody manages to place a foreign script in a page, the browser runs it without question. A list of allowed sources limits the damage.",
			Do:  "Not urgent. Put it on the list for the next maintenance, because it needs testing.",
			Fix: "Begin in report-only mode, collect what the site really loads for a week, then enforce it. The line below is a starting point and has to be adapted to the site.", Nginx: "add_header Content-Security-Policy-Report-Only \"default-src 'self'; img-src 'self' data:; frame-ancestors 'self'\" always;", Apache: "Header always set Content-Security-Policy-Report-Only \"default-src 'self'; img-src 'self' data:; frame-ancestors 'self'\"", Caddy: "header Content-Security-Policy-Report-Only \"default-src 'self'; img-src 'self' data:; frame-ancestors 'self'\""},
		{Code: "hdr_frame", Area: "Browser protection", Severity: "low", Title: "Other websites can show yours inside theirs",
			Why: "A fake page can lay your site invisibly over its own buttons, so that people click on something they did not intend.",
			Do:  "Pass this on to your developer. It is one line. Tell them if a partner site embeds yours on purpose.",
			Fix: headerNote, Nginx: "add_header X-Frame-Options \"SAMEORIGIN\" always;", Apache: "Header always set X-Frame-Options \"SAMEORIGIN\"", Caddy: "header X-Frame-Options \"SAMEORIGIN\""},
		{Code: "hdr_nosniff", Area: "Browser protection", Severity: "low", Title: "Browsers may guess the type of a file",
			Why: "An uploaded picture that is really a script could be run as one.",
			Do:  "Pass this on to your developer. It is one line and has no side effects on a normal site.",
			Fix: headerNote, Nginx: "add_header X-Content-Type-Options \"nosniff\" always;", Apache: "Header always set X-Content-Type-Options \"nosniff\"", Caddy: "header X-Content-Type-Options \"nosniff\""},
		{Code: "hdr_referrer", Area: "Browser protection", Severity: "low", Title: "Links tell other sites which page a visitor was on",
			Why: "Full page addresses can contain search words, order numbers or names. They are passed on when a visitor follows a link.",
			Do:  "Not urgent. Pass it on to your developer with the next change.",
			Fix: headerNote, Nginx: "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;", Apache: "Header always set Referrer-Policy \"strict-origin-when-cross-origin\"", Caddy: "header Referrer-Policy \"strict-origin-when-cross-origin\""},
		{Code: "cookie", Area: "Browser protection", Severity: "low", Title: "A cookie is sent without protection",
			Why: "Cookies keep people signed in or remember a basket. Without these marks a cookie can be read by a foreign script or sent over an unencrypted connection.",
			Do:  "Ask your developer or the maker of the shop software to set the missing marks.",
			Fix: "Set Secure, HttpOnly and SameSite=Lax where the cookie is created. For PHP sessions use the settings session.cookie_secure, session.cookie_httponly and session.cookie_samesite. At the proxy, nginx can add them.", Nginx: "proxy_cookie_flags ~ secure httponly samesite=lax;", Apache: "Header always edit Set-Cookie \"^((?!.*;\\s*Secure).*)$\" \"$1; Secure; HttpOnly; SameSite=Lax\"", Caddy: "header_down Set-Cookie \"^(.*)$\" \"$1; Secure; HttpOnly; SameSite=Lax\""},
		{Code: "mixed_active", Area: "Content", Severity: "high", Title: "Parts of the page are loaded without encryption",
			Why: "Scripts, styles or forms come over an open connection. Browsers block them, so something on the page is probably broken, and where they are not blocked they can be changed on the way.",
			Do:  "Ask your developer to change these addresses to https.",
			Fix: "Replace http:// with https:// in templates, database content and theme settings. For WordPress a search and replace over the database is the usual way."},
		{Code: "mixed_media", Area: "Content", Severity: "low", Title: "Some pictures are loaded without encryption",
			Why: "Browsers may leave the pictures out or no longer show the site as secure.",
			Do:  "Ask whoever edits the pages to insert the pictures again, or your developer to correct the addresses.",
			Fix: "Replace http:// with https:// in the listed addresses."},
		{Code: "software_old", Area: "Software", Severity: "medium", Title: "The site appears to run outdated software",
			Why: "Weaknesses of old versions are public. Most hacked small-business sites were broken into through software that had not been updated.",
			Do:  "Ask your developer for an update, with a backup first. If nobody looks after updates at the moment, that is the real thing to solve.",
			Fix: "Confirm the installed version on the server, since this one comes from what the site shows in public. Back up, update on a copy, then update the live site."},
		{Code: "software_shown", Area: "Software", Severity: "low", Title: "The site tells everyone which version it runs",
			Why: "This is not a hole in itself. It makes it easy to find your site when a weakness in that version becomes known.",
			Do:  "Not urgent. Have it switched off with the next maintenance.",
			Fix: "Remove the generator tag and hide the versions.", Nginx: "server_tokens off;\nproxy_hide_header X-Powered-By;", Apache: "ServerTokens Prod\nServerSignature Off\nHeader unset X-Powered-By", Caddy: "header -X-Powered-By\nheader -Server"},
		{Code: "spf_missing", Area: "Email and domain", Severity: "medium", Title: "Anyone can send email in your name",
			Why: "There is no list of servers that may send mail for your domain. Fake invoices in your name are easier, and your own mail lands in spam more often.",
			Do:  "Ask your email provider for the right SPF record and have it added where your domain is managed.",
			Fix: "Add one TXT record at the domain itself. Replace the example with the servers that really send: office mail, newsletter, shop.", Record: "DOMAIN.  TXT  \"v=spf1 include:your-mail-provider.example -all\""},
		{Code: "spf_weak", Area: "Email and domain", Severity: "medium", Title: "The list of allowed mail servers does not work",
			Why: "The record exists but does not protect anything in its present form.",
			Do:  "Pass this on to whoever manages your domain and email.",
			Fix: "Keep exactly one SPF record that lists your senders and ends in ~all or -all.", Record: "DOMAIN.  TXT  \"v=spf1 include:your-mail-provider.example -all\""},
		{Code: "dmarc_missing", Area: "Email and domain", Severity: "medium", Title: "Mail providers are not told what to do with fakes",
			Why: "DMARC tells the receiving side to reject mail that only pretends to come from you. Large providers expect it from everyone who sends newsletters.",
			Do:  "Have the record added by whoever manages your domain. Start with reports only and tighten it after a few weeks.",
			Fix: "Add this TXT record, read the reports, then change p=none to p=quarantine and later to p=reject.", Record: "_dmarc.DOMAIN.  TXT  \"v=DMARC1; p=none; rua=mailto:postmaster@DOMAIN\""},
		{Code: "dmarc_none", Area: "Email and domain", Severity: "low", Title: "Fake mail in your name is reported, but not stopped",
			Why: "The DMARC record is in the watching stage. That is right for the first weeks and should not stay so.",
			Do:  "Ask whoever set it up if the reports look clean and the rule can be tightened.",
			Fix: "When all real senders pass, move to quarantine and then to reject.", Record: "_dmarc.DOMAIN.  TXT  \"v=DMARC1; p=quarantine; rua=mailto:postmaster@DOMAIN\""},
		{Code: "caa_missing", Area: "Email and domain", Severity: "info", Title: "Any authority may issue a certificate for the domain",
			Why: "A CAA record names the only companies that may issue certificates for you. It is an extra lock that many small sites do without.",
			Do:  "Optional. Add it when the domain settings are open anyway.",
			Fix: "Name the authority that issues your certificate today. A wrong name blocks the next renewal.", Record: "DOMAIN.  CAA  0 issue \"letsencrypt.org\""},
		{Code: "domain_expiring", Area: "Email and domain", Severity: "high", Title: "The domain name itself runs out soon",
			Why: "If the registration ends, the website and all email stop at once. After a while anybody can buy the name.",
			Do:  "Sign in where the domain is registered, renew it and switch on automatic renewal. Check that the payment card and the contact email are up to date.",
			Fix: "Confirm who holds the registration. If the client holds it, remind them in writing."},
		{Code: "blocklisted", Area: "Reputation", Severity: "critical", Title: "The domain is on a warning list",
			Why: "Browsers, mail servers and virus scanners use such lists. Visitors may be warned and your mail may be refused. Often it is a sign that the site was changed by somebody else.",
			Do:  "Have the site checked for foreign content first. Removal from the list only lasts when the cause is gone.",
			Fix: "Clean the site, update everything, change passwords, then follow the removal steps of the list operator."},
		{Code: "page_changed", Area: "Content", Severity: "high", Title: "The home page looks very different",
			Why: "A large part of the text changed at once. That is either a new version of the page or somebody else has written on it.",
			Do:  "Open the site and look at it. If you or your designer changed it, confirm that. If not, call your developer straight away.",
			Fix: "Compare the text below. If the change is foreign: take the site offline, keep a copy for analysis, restore a clean backup, update everything and change passwords.", Confirm: "This change was ours"},
		{Code: "script_new", Area: "Content", Severity: "high", Title: "A new outside script runs on the site",
			Why: "Code from another company can read everything visitors type, including card numbers. Payment data is often stolen in exactly this way.",
			Do:  "Ask whoever works on the site if they added a chat, map, statistics or advertising service. Confirm it only if somebody can name it.",
			Fix: "Find where the tag is inserted: theme, plugin, tag manager or database. If nobody knows it, remove it and treat the site as broken into.", Confirm: "We know this script"},
		{Code: "dns_changed", Area: "Email and domain", Severity: "high", Title: "An important domain setting was changed",
			Why: "These settings decide where visitors and email go. Whoever changes them can read your mail or show another website under your name.",
			Do:  "Ask who changed it. If nobody did, sign in to your domain provider, change the password and set the old values again.",
			Fix: "Compare the old and the new value below. Check the access log of the domain provider and switch on two-factor sign-in.", Confirm: "This change was ours"},
		{Code: "proof_missing", Area: "Monitoring", Severity: "info", Title: "The proof of control is no longer there",
			Why: "The record, file or tag that shows that you may check this site was removed. After 14 days without it the checks stop.",
			Do:  "Put it back as described under Settings of the site.",
			Fix: "A new version of the site or a cleaned-up DNS zone often removes it by accident."},
	} {
		catalogue[e.Code] = e
	}
}

// For fills in the domain of the site.
func (e Entry) For(address, domain string) Entry {
	host := domain
	if u, err := url.Parse(address); err == nil && u.Hostname() != "" {
		host = strings.TrimPrefix(u.Hostname(), "www.")
	}
	if domain == "" {
		domain = host
	}
	e.Nginx, e.Apache, e.Caddy = strings.ReplaceAll(e.Nginx, "DOMAIN", host), strings.ReplaceAll(e.Apache, "DOMAIN", host), strings.ReplaceAll(e.Caddy, "DOMAIN", host)
	e.Record = strings.ReplaceAll(e.Record, "DOMAIN", domain)
	return e
}

// Points a finding takes off the score.
var points = map[string]int64{"critical": 30, "high": 15, "medium": 6, "low": 2, "info": 0}

var severities = []string{"critical", "high", "medium", "low", "info"}

// named adds the part of the site a finding is about, if there is one.
func named(title, subject string) string {
	if subject == "" {
		return title
	}
	return title + " (" + subject + ")"
}

// ScoreLine is one step of the calculation shown to people.
type ScoreLine struct {
	Title, Severity string
	Points          int64
	Accepted        bool
}

// Score starts at 100. Every open finding takes off points by severity, an
// accepted risk half of them. All low findings together take off 10 at most.
// While anything critical is open, the score cannot be better than 40.
func Score(findings []Row) (int64, []ScoreLine) {
	total, low, critical, lines := int64(100), int64(0), false, []ScoreLine{}
	for _, sev := range severities {
		for _, f := range findings {
			if f.S("severity") != sev || f.S("status") == "fixed" {
				continue
			}
			p, accepted := points[sev], f.S("status") == "accepted"
			if accepted {
				p /= 2
			} else if sev == "critical" {
				critical = true
			}
			if sev == "low" {
				p = min(p, 10-low)
				low += p
			}
			total -= p
			lines = append(lines, ScoreLine{named(catalogue[f.S("code")].Title, f.S("subject")), sev, p, accepted})
		}
	}
	if critical {
		total = min(total, 40)
	}
	return max(total, 0), lines
}

// Grade puts a score into a word.
func Grade(score int64) string {
	switch {
	case score >= 90:
		return "Good"
	case score >= 70:
		return "Fair"
	case score >= 45:
		return "Weak"
	}
	return "Act now"
}
