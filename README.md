<p align="center"><img src="web/static/icon.svg" width="84" alt="Nightlatch icon, a brass lock on a dark door"></p>
<h1 align="center">Nightlatch: self-hosted website security monitor</h1>
<p align="center">Uptime, certificates, domains, headers and page changes for small business websites, explained in plain words. Full source code in Go.</p>

![Dashboard of the website security monitor: one shop is down, urgent findings, expiry dates and answer times](docs/screenshots/today.jpg)

## What it does

Most monitoring tools talk to engineers. Nightlatch talks to the bakery, the dentist and the freelancer who looks after their sites. Every problem is shown twice on one page: what it means and what to do, then the evidence and the configuration lines for the technician.

- **Notices outages without false alarms.** An incident opens after several failed checks in a row and closes itself after two good ones.
- **Warns before things run out.** Certificates and domain registrations are listed weeks ahead.
- **Finds what should not be public.** Four well-known files, such as `/.env`, are tested. The content is never stored.
- **Sees changes.** Defaced pages, new outside scripts and changed mail servers are compared with the state you confirmed.
- **Closes findings by itself.** Press "It is fixed, check again" and the finding closes when the check no longer sees it.
- **Writes the client report.** Uptime, repairs, open points and logged work, under the name of your agency.

Nightlatch is defensive and passive. It does not guess passwords, scan ports or search for hidden paths, and it inspects a site only after you have proved that you control it.

## Screenshots

| | |
|---|---|
| ![Finding: a private file can be downloaded by anyone, with advice and nginx, Apache and Caddy lines](docs/screenshots/finding.jpg) **A finding in plain words, with the fix** | ![Website uptime monitor page with score, 90-day bars, answer times, certificate and DNS records](docs/screenshots/site.jpg) **One site and how its score comes about** |
| ![Website change detection: text comparison of a defaced home page](docs/screenshots/change.jpg) **A defaced page, line by line** | ![Incident with live timeline, internal and public notes and a list of alerts](docs/screenshots/incident.jpg) **An incident while it happens** |
| ![Monthly website maintenance report for a client](docs/screenshots/report.jpg) **Monthly client report** | ![Public status page with uptime of 7, 30 and 90 days](docs/screenshots/status.jpg) **Public status page** |
| ![Sites grouped by client with uptime bars and scores](docs/screenshots/sites.jpg) **All sites, grouped by client** | ![Three ways to prove control: DNS record, file or meta tag](docs/screenshots/proof.jpg) **Proof before any inspection** |
| ![What a client sees after signing in: only the own shop](docs/screenshots/client-view.jpg) **The view of a client** | ![Today and a finding on a phone](docs/screenshots/mobile.jpg) **On the phone** |
| ![Home page of Nightlatch](docs/screenshots/home.jpg) **Public home page** | |

## How it works

1. **Add a site.** Nightlatch requests the home page once, like a visitor.
2. **Prove that it is yours** with a DNS TXT record, a small file or a meta tag. The proof is looked at again with every inspection.
3. **Checks run.** The home page is requested every 1 to 15 minutes depending on the plan, and a full inspection follows every 12 hours or when you ask for it.
4. **Findings appear** with severity, evidence, first and last sighting, a reason and a fix. Assign them, comment on them, or accept a risk with a reason and an end date.
5. **Incidents open** when a site fails repeatedly. Somebody takes it, posts notes for the team, the client or everybody, and writes a review afterwards.
6. **The report** of the past month is drafted on the first day of the next one. Add a few words and share it.

### What is checked

| Area | Checks |
|---|---|
| Reachability | Status, answer time, a text that must be on the page, redirect to https |
| Certificate | Expiry, host name, chain, old TLS versions |
| Headers and cookies | HSTS, content security policy, framing, type sniffing, referrer, cookie flags |
| Page content | Mixed content, outside scripts and frames, large text changes, typical spam words, versions of common software |
| Private files | `/.env`, `/.git/HEAD`, `/wp-config.php.bak`, `/backup.sql` |
| DNS and mail | Changes of A, NS, MX, SPF, DMARC and CAA records, missing or weak SPF and DMARC |
| Domain | Registration end through RDAP, with a date by hand if the registry does not publish one |
| Blocklists | Only the lists the operator configures |

### The score

It starts at 100. An open finding takes off 30 (critical), 15 (high), 6 (medium) or 2 (low, 10 in total at most). An accepted risk counts half. While something critical is open, the score is 40 at most. Each site page shows the calculation line by line.

## Modules

| Module | What it is for |
|---|---|
| Today | What needs attention first, 90-day uptime bars, answer times, dates that run out |
| Sites | Groups by client, intervals, pause, settings, score |
| Findings | Filters, assignment, comments, accepted risks, automatic re-test, developer message |
| Incidents | Timeline, taking over, notes, review |
| Maintenance | Planned windows that open no incident and cost no uptime |
| Alerts | Email and signed webhooks, quiet hours, bundling, repeated delivery, log |
| Reports | Monthly, printable, private link, by email |
| Clients and work log | Contacts, access for clients, hours that appear in the report |
| Agency | Name, logo text, closing line and time zone for everything a client sees |

## Roles

| Role | May |
|---|---|
| Owner | Everything, including billing |
| Manager | Clients, reports, alerts, status pages, accepting risks, deleting sites, API keys |
| Technician | Sites, findings, incidents, maintenance, work log |
| Client | Read the own sites, findings, incidents and shared reports, and comment on findings |

A client never sees another client: not on pages, not in exports and not through the API.

## Public pages and business features

Home, features, pricing, documentation, blog, questions, contact, status, terms and privacy pages are included. So are sign-up, password reset, invitations, plans with limits, invoices with manual approval or Stripe Checkout, support tickets, an activity log, CSV exports and an administration panel for the operator. Each monitored site can have its own public status page.

## Real-time features

Open pages update themselves over server-sent events: site states, findings with their comments, incident timelines, the alert log and the notification bell. Public status pages refresh every 30 seconds.

## API

```bash
curl https://monitor.example.com/api/v1/findings?severity=critical \
  -H "Authorization: Bearer $API_KEY"
```

Sites, findings, incidents, maintenance, reports, clients and work are available. A key can be read-only or limited to one client. Webhooks are signed with HMAC-SHA256. The page `/docs` has the examples.

## Quick start

You need Go 1.27 or newer. There is no database server and no build step for the front end.

```bash
git clone https://github.com/imranbru99/website-security-monitor-source-code.git
cd website-security-monitor-source-code
go run . -demo
```

Open http://127.0.0.1:8080 and sign in with the password `demo-pass-2026`:

| Email | Role |
|---|---|
| owner@demo.test | Owner |
| manager@demo.test | Manager |
| editor@demo.test | Technician |
| viewer@demo.test | Client |
| admin@demo.test | Operator of the installation |

The demo contacts no real website. Nine fictional sites with their own DNS, certificates and domain registry answer inside the process, so the checks really run. One shop is down at the start and recovers after a while. To try the whole path, open "Petal and Post" and press "Look for the proof".

## Production

```bash
cp .env.example .env   # set BASE_URL, ADMIN_EMAIL, ADMIN_PASSWORD and SMTP
docker compose up -d
```

Put a reverse proxy with https in front and set `TRUST_PROXY=true`:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;   # live updates
}
```

Everything is stored in `DATA_DIR`. Back up that folder. Without Docker, `go build` gives you one binary that reads the same variables.

Checks and webhooks connect only to public addresses on ports 80 and 443. The address is tested at the moment of the connection, so neither a redirect nor a changed DNS record leads into your own network.

## Technology

Go standard library, server-rendered HTML, SQLite through a driver without C, plain CSS and one small script. No front-end framework and no outside requests from the pages.

```text
main.go              start-up
internal/app         sites, findings, incidents, alerts, reports, sample data
internal/probe       the checks: HTTP, TLS, DNS, RDAP, page comparison
internal/safenet     the guarded network connection
internal/demoweb     the fictional internet of the demo
internal/platform    accounts, roles, billing, API, live updates, administration
web                  templates and static files, built into the binary
```

## Tests

```bash
go vet ./...
go test ./...
```

The tests cover the score, the life of incidents, maintenance, re-tests, quiet hours, bundling, webhook signatures, page changes, reports, role and client isolation on pages and in the API, and simultaneous clicks on plan limits and incidents. The checks run against local test servers.

## Known limits

- All checks start from one server, so a network problem there looks like an outage.
- Only the home page is examined. Pages behind a login and scripts loaded by other scripts are not seen.
- Software versions come from what a site says about itself. The table of old versions is part of the source and needs an update now and then.
- Some registries offer no RDAP date. Enter it by hand in that case.
- The first inspection takes the present scripts and text as known. Review them once.
- SQLite fits one server. Several servers would need another database.
- The full inspection was tested with the built-in demo sites and local test servers, and the basic page check with a real website. Docker, a live mail server, Stripe and a live RDAP server were not part of the release checks.
- It is a monitor. It does not replace updates, backups or a penetration test.

## License

MIT, see [LICENSE](LICENSE).

## 🤝 Let's Connect & Collaborate

I am open to **Senior Remote Full-Stack Roles**, **AI Platform Architecture Contracts**, and **Enterprise Technical Advisory**.

- **Timezone:** UTC+6 (Dhaka / Rangpur, Bangladesh) — Flexible overlap with US, UK, and European business hours.
- **Delivery Mode:** Async-ready, Slack, Discord, Jira, GitHub, and production-first accountability.

| Channel | Address / Handle | Quick Action |
| --- | --- | --- |
| 🌐 **Primary Portfolio** | [imrandev.bd](https://imrandev.bd) | [Visit Site ↗](https://imrandev.bd) |
| 📝 **Contact Page** | [imrandev.bd/contact](https://imrandev.bd/contact) | [Start a Project ↗](https://imrandev.bd/contact) |
| 📦 **Packagist Packages** | [packagist.org/packages/imrandevbd/](https://packagist.org/packages/imrandevbd/) | [View Packages ↗](https://packagist.org/packages/imrandevbd/) |
| 💼 **LinkedIn Profile** | [linkedin.com/in/imranbru99](https://www.linkedin.com/in/imranbru99) | [Connect ↗](https://www.linkedin.com/in/imranbru99) |
| 🐙 **GitHub Profile** | [github.com/imranbru99](https://github.com/imranbru99) | [Follow ↗](https://github.com/imranbru99) |
| 💬 **WhatsApp Direct** | +880 1576-918420 | [Chat Now ↗](https://wa.me/8801576918420) |
| 📧 **Direct Email** | me@imrandev.bd | [Send Email ↗](mailto:me@imrandev.bd) |
| 🐦 **X (Twitter)** | [@imrandev_bd](https://x.com/imrandev_bd) | [Follow ↗](https://x.com/imrandev_bd) |
| 📺 **YouTube Tech** | [@ImranDevBD](https://www.youtube.com/@ImranDevBD) | [Subscribe ↗](https://www.youtube.com/@ImranDevBD) |
