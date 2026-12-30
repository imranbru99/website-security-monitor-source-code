// Package app contains the product modules.
package app

import "github.com/imranbru99/website-security-monitor-source-code/internal/platform"

// Brand is the product description used on every page.
var Brand = platform.Brand{
	Name: "Nightlatch", Tagline: "Website checks in plain words",
	Description: "Nightlatch is a self-hosted website security monitor for small businesses and the agencies that look after their sites. Uptime, certificates, domains, headers, exposed files and page changes, explained in plain words with the exact fix.",
	Repo:        "https://github.com/imranbru99/website-security-monitor-source-code",
	Features: []platform.Feature{
		{Icon: "clock", Title: "Uptime and answer time", Text: "Checks from every minute on. An incident opens after several failures in a row, so one hiccup wakes nobody up, and it closes by itself when the site is back."},
		{Icon: "key", Title: "Certificates and domains", Text: "Expiry, host name, chain and old protocol versions, plus the end of the domain registration. You hear about it weeks ahead."},
		{Icon: "shield", Title: "Security findings with the fix", Text: "Headers, cookies, mixed content, outdated software and private files left in public. Each with evidence, a reason and lines to copy for nginx, Apache and Caddy."},
		{Icon: "search", Title: "Page changes and foreign scripts", Text: "A text comparison shows what is different on the home page. A script from an unknown company stands out until somebody can name it."},
		{Icon: "mail", Title: "Email and DNS", Text: "SPF, DMARC and CAA are checked, and a changed mail or name server is reported with the old and the new value."},
		{Icon: "bell", Title: "Alerts that stay useful", Text: "Email and signed webhooks with quiet hours. Whatever happens together arrives in one message."},
		{Icon: "file", Title: "Monthly reports for clients", Text: "Uptime, incidents, what was repaired and what you did, under your own name. Print it or send a private link."},
		{Icon: "globe", Title: "Public status pages", Text: "One page per site with 90 days of history and planned maintenance. Technical details stay with you."},
		{Icon: "users", Title: "Clients see their own sites", Text: "Invite the owner of a site. They read findings and reports of their business and never learn about your other clients."},
	},
	FAQ: []platform.QA{
		{Q: "Does Nightlatch attack my website?", A: "No. It opens the home page like a visitor, makes one or two encrypted handshakes, asks for four well-known files that must never be public, and reads DNS and the domain registry. There is no login guessing, no port scan and no search for hidden pages."},
		{Q: "Why do I have to prove that a site is mine?", A: "Because nobody should inspect other people’s sites. Until a DNS record, a file or a tag shows that you control it, Nightlatch requests the home page once and does nothing else."},
		{Q: "What happens with the content of an exposed file?", A: "The first two kilobytes are compared with a pattern in memory and then dropped. Only the address and the answer yes or no are stored."},
		{Q: "How is the score calculated?", A: "It starts at 100. An open critical finding takes off 30, high 15, medium 6 and low 2. All low findings together take off 10 at most, an accepted risk counts half, and with anything critical open the score stays at 40 or below. The page of a site lists every step."},
		{Q: "Is a good score a guarantee?", A: "No. These checks see what is visible from outside. They do not replace updates, backups, strong passwords or a professional security test."},
		{Q: "I see NightlatchMonitor in my access log. What is it?", A: "Somebody added your address to this installation. Without proof of control only the home page is requested. Write to us through the contact page if you want it stopped."},
	},
	Plans: []platform.Plan{
		{Key: "free", Name: "One door", Blurb: "For the owner of a single business.", Limits: map[string]int64{"sites": 2, "interval": 900, "seats": 2}, Perks: []string{"2 sites, checked every 15 minutes", "2 people", "All security checks", "Email and webhook alerts"}},
		{Key: "studio", Name: "Studio", Blurb: "For freelancers with care plans.", Price: 1900, Limits: map[string]int64{"sites": 25, "interval": 300, "seats": 15}, Perks: []string{"25 sites, checked every 5 minutes", "15 people, clients included", "Client reports under your name", "Public status pages"}},
		{Key: "agency", Name: "Agency", Blurb: "For teams with many clients.", Price: 5900, Limits: map[string]int64{"sites": 200, "interval": 60, "seats": -1}, Perks: []string{"200 sites, checked every minute", "Unlimited people", "Everything in Studio"}},
	},
	Nav: []platform.NavItem{
		{Href: "/app/sites", Label: "Sites", Icon: "globe", Min: "viewer"}, {Href: "/app/findings", Label: "Findings", Icon: "shield", Min: "viewer"}, {Href: "/app/incidents", Label: "Incidents", Icon: "bolt", Min: "viewer"}, {Href: "/app/maintenance", Label: "Maintenance", Icon: "clock", Min: "editor"}, {Href: "/app/reports", Label: "Reports", Icon: "file", Min: "viewer"}, {Href: "/app/clients", Label: "Clients", Icon: "bag", Min: "editor"}, {Href: "/app/work", Label: "Work log", Icon: "list", Min: "editor"}, {Href: "/app/alerts", Label: "Alerts", Icon: "bell", Min: "editor"}, {Href: "/app/agency", Label: "Agency", Icon: "layers", Min: "manager"},
	},
	Metrics: map[string]string{},
	Roles:   map[string]string{"owner": "Owner", "manager": "Manager", "editor": "Technician", "viewer": "Client"},
	RoleInfo: []platform.QA{
		{Q: "Owner", A: "Everything, including plan and payments."},
		{Q: "Manager", A: "All sites and clients. Accepts risks, shares reports, sets up alerts and status pages, invites people, creates API keys."},
		{Q: "Technician", A: "All sites. Adds and checks sites, works on findings and incidents, plans maintenance, writes the work log."},
		{Q: "Client", A: "Reads sites, findings, incidents and shared reports of their own business and can comment. Nothing about other clients, no internal notes."},
	},
	Privacy: []platform.QA{
		{Q: "What is stored about a website", A: "Answer times, status codes, certificate dates, DNS records, names of cookies without their values, the names of outside script hosts and the visible text of the home page for comparison. The content of exposed files is never stored."},
		{Q: "How long", A: "Single checks are kept for 8 days, daily values for 13 months, sent alerts for 60 days. Deleting a site deletes its history."},
		{Q: "Who is contacted", A: "The website itself, the DNS server of this installation and the public registry for the domain. Blocklists are asked only when the operator has configured them."},
	},
	Post: platform.Post{Title: "Five things to check on a small business website", Summary: "None of them needs a developer to understand, and each has cost somebody a bad week.",
		Body: "**When does the domain end?** The certificate can be renewed in minutes. A lost domain takes the website and all email with it. Look up the date and check that the card on file is still valid.\n\n**Who is told when the site is down?** If the answer is “a customer calls”, you learn about it hours late.\n\n**Can anybody send mail in your name?** Without SPF and DMARC records a fake invoice looks real. Your mail provider has the lines ready.\n\n**Which other companies run code on your pages?** Chat windows, maps and statistics are fine if somebody can name them. A script that nobody knows is a reason to look closer.\n\n**Is there a backup outside of the server?** Ask for the date of the last one, and ask when somebody last tried to restore it."},
	About:     []string{"A night latch is the lock that catches by itself when the door closes. This software does the same for a website: it tries the handle every few minutes and tells you, in words you can use, when something does not catch.", "It is made for people who look after websites next to their real work, and for freelancers and small agencies who do it for them. Every message says what happened, why it matters and who has to do what."},
	DocsIntro: "Read sites, findings, incidents and reports from your own tools, add sites and start checks.",
}
