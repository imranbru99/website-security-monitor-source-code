package app

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/imranbru99/website-security-monitor-source-code/internal/platform"
)

// publicPages serves the status page of a site. It shows a name, the uptime and
// what the team chose to say in public: no findings, no address and no error text.
func (s *service) publicPages() {
	s.a.Public("GET /s/{slug}", func(c *ctx) error {
		c.W.Header().Set("X-Robots-Tag", "noindex")
		if !s.a.Allow("status:"+c.IP(), 120, time.Minute) {
			return oops("Too many requests. Try again in a minute.")
		}
		site, err := s.a.DB.One(siteSQL+"s.public_slug=? AND s.public_on=1 AND s.verified_at>0 AND EXISTS(SELECT 1 FROM workspaces w WHERE w.id=s.workspace_id AND w.status='active')", c.R.PathValue("slug"))
		if err != nil {
			return err
		}
		if site == nil {
			return platform.ErrNotFound
		}
		id, now := site.I("id"), s.now().Unix()
		inc, err := s.a.DB.All("SELECT * FROM incidents WHERE site_id=? AND started_at>? ORDER BY started_at DESC LIMIT 15", id, now-90*86400)
		if err != nil {
			return err
		}
		s.long(inc)
		for _, i := range inc {
			log, err := s.a.DB.All("SELECT at,kind,text FROM incident_log WHERE incident_id=? AND public=1 ORDER BY id DESC", i.I("id"))
			if err != nil {
				return err
			}
			for _, l := range log { // technical details stay inside
				switch l.S("kind") {
				case "check":
					l["text"] = "We noticed that the site does not answer."
				case "open":
					l["text"] = "The site stopped answering again."
				case "resolved":
					l["text"] = "The site works again."
				}
			}
			i["log"] = log
		}
		plan, err := s.a.DB.All("SELECT title,starts,ends FROM maintenance WHERE site_id=? AND public=1 AND ends>? ORDER BY starts", id, now)
		if err != nil {
			return err
		}
		st := s.strip(id, 90, s.now())
		name := site.S("public_title")
		if name == "" {
			name = site.S("name")
		}
		return c.Render("status_page", Row{"Title": name + " status", "Name": name, "State": stateOf(site), "Strip": st, "Incidents": inc, "Plan": plan, "Last": site.I("last_at"), "Now": now, "Agency": s.agency(site.I("workspace_id")), "Week": st[83:], "Month": st[60:]})
	})
}

var siteFields = []string{"id", "name", "url", "client", "client_id", "score", "last_at", "last_ms", "last_status", "last_error", "cert_until", "cert_issuer", "domain", "domain_until", "scanned_at", "every", "created_at"}

func pick(r Row, keys ...string) Row {
	out := Row{}
	for _, k := range keys {
		out[k] = r[k]
	}
	return out
}

func siteJSON(r Row) Row {
	out := pick(r, siteFields...)
	out["state"], out["verified"], out["paused"] = stateOf(r), r.I("verified_at") > 0, r.B("paused")
	return out
}

func findingJSON(f Row) Row {
	out := pick(f, "id", "site_id", "site", "code", "subject", "severity", "status", "evidence", "who", "first_seen", "last_seen", "fixed_at", "accepted_until", "reason")
	e := catalogue[f.S("code")].For(f.S("site_url"), f.S("domain"))
	out["title"], out["why"], out["what_to_do"], out["technical_fix"] = e.Title, e.Why, e.Do, e.Fix
	return out
}

// body reads a JSON object and returns its values as text.
func body(c *ctx) (func(string) string, error) {
	var in map[string]any
	if json.NewDecoder(c.R.Body).Decode(&in) != nil {
		return nil, oops("Send a JSON object.")
	}
	return func(k string) string {
		if b, ok := in[k].(bool); ok {
			if b {
				return "1"
			}
			return ""
		}
		return strings.TrimSpace(Row{"v": in[k]}.S("v"))
	}, nil
}

func (s *service) apiRoutes() {
	a := s.a
	a.API("GET /api/v1/sites", "viewer", func(c *ctx) error {
		rs, err := a.DB.All(siteSQL + s.see(c).sites() + " ORDER BY s.id")
		if err != nil {
			return err
		}
		out := []Row{}
		for _, r := range rs {
			out = append(out, siteJSON(r))
		}
		return c.JSON(200, Row{"data": out, "total": len(out)})
	})
	a.API("POST /api/v1/sites", "editor", func(c *ctx) error {
		get, err := body(c)
		if err != nil {
			return err
		}
		n := func(k string) int64 { return Row{"n": get(k)}.I("n") }
		id, err := s.add(c, get("url"), get("name"), n("client_id"), n("every"))
		if err != nil {
			return err
		}
		r, err := s.siteBy(s.see(c), id)
		if err != nil {
			return err
		}
		out := siteJSON(r)
		out["proof"] = Row{"dns_name": "_nightlatch." + r.S("host"), "dns_value": "nightlatch=" + r.S("token"), "token": r.S("token")}
		return c.JSON(201, out)
	})
	a.API("GET /api/v1/sites/{id}", "viewer", func(c *ctx) error {
		r, err := s.site(c)
		if err != nil {
			return err
		}
		out := siteJSON(r)
		days := s.strip(r.I("id"), 90, s.now())
		out["uptime_90_days"], out["uptime_30_days"] = days.Uptime(), days[60:].Uptime()
		return c.JSON(200, out)
	})
	a.API("POST /api/v1/sites/{id}/check", "editor", func(c *ctx) error {
		r, err := s.site(c)
		if err != nil {
			return err
		}
		if err := s.recheck(r); err != nil {
			return err
		}
		return c.JSON(202, Row{"status": "running"})
	})
	a.API("GET /api/v1/findings", "viewer", func(c *ctx) error {
		pg := max(1, Row{"n": c.F("page")}.I("n"))
		rs, total, err := s.findings(s.see(c), c.F, c.UID(), pg, 50)
		if err != nil {
			return err
		}
		out := []Row{}
		for _, f := range rs {
			out = append(out, findingJSON(f))
		}
		return c.JSON(200, Row{"data": out, "total": total, "page": pg})
	})
	a.API("GET /api/v1/findings/{id}", "viewer", func(c *ctx) error {
		f, err := s.finding(c)
		if err != nil {
			return err
		}
		return c.JSON(200, findingJSON(f))
	})
	a.API("POST /api/v1/findings/{id}/retest", "editor", func(c *ctx) error {
		f, err := s.finding(c)
		if err != nil {
			return err
		}
		if _, err := s.act(c, f, "retest", c.F); err != nil {
			return err
		}
		return c.JSON(202, Row{"status": "running"})
	})
	a.API("GET /api/v1/incidents", "viewer", func(c *ctx) error {
		rs, err := a.DB.All(incidentSQL + s.see(c).sites() + " ORDER BY i.started_at DESC LIMIT 200")
		if err != nil {
			return err
		}
		out := []Row{}
		for _, i := range rs {
			out = append(out, pick(i, "id", "site_id", "site", "status", "cause", "started_at", "opened_at", "acked_at", "resolved_at"))
		}
		return c.JSON(200, Row{"data": out, "total": len(out)})
	})
	a.API("POST /api/v1/incidents/{id}/acknowledge", "editor", func(c *ctx) error {
		i, err := s.incident(c)
		if err != nil {
			return err
		}
		if _, err := s.handle(c, i, "ack", c.F); err != nil {
			return err
		}
		return c.JSON(200, Row{"id": i.I("id"), "status": "acknowledged"})
	})
	a.API("POST /api/v1/maintenance", "editor", func(c *ctx) error {
		get, err := body(c)
		if err != nil {
			return err
		}
		n := func(k string) int64 { return Row{"n": get(k)}.I("n") }
		id, err := s.addMaintenance(c, n("site_id"), get("title"), get("starts"), n("minutes"), get("public") == "1")
		if err != nil {
			return err
		}
		return c.JSON(201, Row{"id": id})
	})
	a.API("GET /api/v1/reports", "viewer", func(c *ctx) error {
		v := s.see(c)
		q := "SELECT r.id,r.month,r.status,r.data FROM reports r WHERE " + v.may("r.workspace_id", "r.client_id")
		if !v.staff {
			q += " AND r.status='shared'"
		}
		rs, err := a.DB.All(q + " ORDER BY r.month DESC,r.id LIMIT 100")
		if err != nil {
			return err
		}
		for _, r := range rs {
			r["data"] = json.RawMessage(r.S("data"))
		}
		return c.JSON(200, Row{"data": rs, "total": len(rs)})
	})
	a.Member("GET /app/sites/export.csv", "viewer", func(c *ctx) error {
		rs, err := a.DB.All(siteSQL + s.see(c).sites() + " ORDER BY s.id")
		if err != nil {
			return err
		}
		for _, r := range rs {
			r["state"], r["uptime_90_days"] = stateOf(r), s.strip(r.I("id"), 90, s.now()).Uptime()
		}
		return s.csv(c, "sites", []string{"name", "url", "client", "state", "uptime_90_days", "score", "cert_until", "domain", "domain_until", "scanned_at"}, rs)
	})
}

// developerNote is the text an owner can send to whoever looks after the site.
func developerNote(f Row, e Entry) string {
	u, _ := url.Parse(f.S("site_url"))
	host := f.S("host")
	if u != nil && u.Host != "" {
		host = u.Host
	}
	return fmt.Sprintf("Hello,\n\nour monitoring found something on %s that needs you:\n\n%s\n%s\n\nWhat to do: %s\n\nPlease tell me when it is done, then I run the check again.", host, e.Title, f.S("evidence"), e.Fix)
}
