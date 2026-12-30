package app

import (
	"database/sql"
	"fmt"

	"github.com/imranbru99/website-security-monitor-source-code/internal/platform"
)

const incidentSQL = "SELECT i.*,s.name AS site,s.host,s.url AS site_url,s.client_id,s.last_ms,s.last_ok,s.last_at,s.last_error,COALESCE(cl.name,'') AS client,COALESCE(cl.contact,'') AS contact,COALESCE(cl.phone,'') AS phone,COALESCE(u.name,'') AS who FROM incidents i JOIN sites s ON s.id=i.site_id LEFT JOIN clients cl ON cl.id=s.client_id LEFT JOIN users u ON u.id=i.acked_by WHERE "

func (s *service) incident(c *ctx) (Row, error) {
	r, err := s.a.DB.One(incidentSQL+"i.id=? AND "+s.see(c).sites(), c.ID("id"))
	if err == nil && r == nil {
		err = platform.ErrNotFound
	}
	return r, err
}

func (s *service) long(rs []Row) {
	for _, r := range rs {
		end := r.I("resolved_at")
		if end == 0 {
			end = s.now().Unix()
		}
		r["span"] = span(end - r.I("started_at"))
	}
}

func (s *service) incidentRoutes() {
	a := s.a
	a.Member("GET /app/incidents", "viewer", func(c *ctx) error {
		v := s.see(c)
		pg := max(1, Row{"n": c.F("page")}.I("n"))
		rs, err := a.DB.All(incidentSQL+v.sites()+" ORDER BY i.status='resolved',i.started_at DESC LIMIT 41 OFFSET ?", (pg-1)*40)
		if err != nil {
			return err
		}
		more := len(rs) > 40
		s.long(rs)
		since := s.now().Unix() - 90*86400
		q := " FROM incidents i JOIN sites s ON s.id=i.site_id WHERE i.started_at>? AND " + v.sites()
		return c.Render("incidents", Row{"Title": "Incidents", "Rows": rs[:min(40, len(rs))], "Page": pg, "Prev": pg - 1, "Next": pg + 1, "More": more,
			"Count": a.DB.Int("SELECT COUNT(*)"+q, since), "Mean": span(a.DB.Int("SELECT AVG(i.resolved_at-i.started_at)"+q+" AND i.status='resolved'", since)), "Ack": span(a.DB.Int("SELECT AVG(i.acked_at-i.opened_at)"+q+" AND i.acked_at>0", since))})
	})
	a.Member("GET /app/incidents/export.csv", "viewer", func(c *ctx) error {
		rs, err := a.DB.All(incidentSQL + s.see(c).sites() + " ORDER BY i.started_at DESC")
		if err != nil {
			return err
		}
		return s.csv(c, "incidents", []string{"id", "site", "client", "status", "cause", "started_at", "opened_at", "acked_at", "who", "resolved_at", "review"}, rs)
	})
	a.Member("GET /app/incidents/{id}", "viewer", func(c *ctx) error {
		i, err := s.incident(c)
		if err != nil {
			return err
		}
		s.long([]Row{i})
		q := "SELECT l.*,COALESCE(u.name,'') AS who FROM incident_log l LEFT JOIN users u ON u.id=l.user_id WHERE l.incident_id=?"
		if !s.see(c).staff {
			q += " AND l.internal=0"
		}
		log, err := a.DB.All(q+" ORDER BY l.at DESC,l.id DESC", i.I("id"))
		if err != nil {
			return err
		}
		sent, err := a.DB.All("SELECT a.status,a.sent_at,a.due_at,a.kind,c.name FROM alerts a JOIN channels c ON c.id=a.channel_id WHERE a.workspace_id=? AND a.dedupe LIKE ? ORDER BY a.id", c.WSID(), fmt.Sprintf("incident-%d-%%", i.I("id")))
		if err != nil {
			return err
		}
		return c.Render("incident", Row{"Title": i.S("site"), "Inc": i, "Log": log, "Sent": sent})
	})
	a.Member("POST /app/incidents/{id}", "editor", func(c *ctx) error {
		i, err := s.incident(c)
		if err != nil {
			return err
		}
		msg, err := s.handle(c, i, c.F("do"), c.F)
		if err != nil {
			return err
		}
		return c.Go(fmt.Sprintf("/app/incidents/%d", i.I("id")), msg)
	})
}

func (s *service) handle(c *ctx, i Row, do string, get func(string) string) (string, error) {
	id, now := i.I("id"), s.now().Unix()
	say := func(t *sql.Tx, kind, text string, public, internal bool) error {
		_, err := t.Exec("INSERT INTO incident_log(incident_id,at,user_id,kind,text,public,internal) VALUES(?,?,?,?,?,?,?)", id, now, c.UID(), kind, text, public, internal)
		return err
	}
	msg := ""
	err := s.tx(func(t *sql.Tx) error {
		switch do {
		case "ack":
			res, err := t.Exec("UPDATE incidents SET status='acknowledged',acked_at=?,acked_by=? WHERE id=? AND status='open'", now, c.UID(), id)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return oops("Somebody else was faster. The incident is already being handled.")
			}
			msg = "It is yours. Everybody can see that you are on it."
			return say(t, "ack", "Working on it.", false, false)
		case "note":
			if get("text") == "" {
				return oops("Write an update first.")
			}
			public := get("who") == "public"
			return say(t, "note", platform.Trunc(2000, get("text")), public, get("who") != "public" && get("who") != "client")
		case "resolve":
			res, err := t.Exec("UPDATE incidents SET status='resolved',resolved_at=? WHERE id=? AND status<>'resolved'", now, id)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return oops("This incident is already closed.")
			}
			if _, err := t.Exec("UPDATE sites SET fails=0,oks=0 WHERE id=?", i.I("site_id")); err != nil {
				return err
			}
			msg = "Closed. If the site keeps failing, the incident opens again."
			return say(t, "resolved", "Closed by hand.", true, false)
		case "review":
			if i.S("status") != "resolved" {
				return oops("Write the review when the incident is over.")
			}
			msg = "Saved."
			_, err := t.Exec("UPDATE incidents SET review=?,review_public=? WHERE id=?", platform.Trunc(6000, get("review")), get("public") == "1", id)
			return err
		}
		return oops("Choose what to do.")
	})
	if err != nil {
		return "", err
	}
	c.Audit("incident."+do, fmt.Sprintf("%d %s", id, i.S("site")))
	s.live(c.WSID(), "incident")
	return msg, nil
}
