package app

import (
	"database/sql"
	"encoding/csv"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/imranbru99/website-security-monitor-source-code/internal/platform"
)

const findingSQL = "SELECT f.*,s.name AS site,s.url AS site_url,s.host,s.domain,s.client_id,s.verified_at,s.paused,COALESCE(cl.name,'') AS client,COALESCE(u.name,'') AS who FROM findings f JOIN sites s ON s.id=f.site_id LEFT JOIN clients cl ON cl.id=s.client_id LEFT JOIN users u ON u.id=f.assignee WHERE "

const bySeverity = "CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END"

func (s *service) findingNote(id, user int64, kind, text string, internal bool) error {
	_, err := s.a.DB.Insert("finding_log", Row{"finding_id": id, "at": s.now().Unix(), "user_id": user, "kind": kind, "text": text, "internal": internal})
	return err
}

func (s *service) finding(c *ctx) (Row, error) {
	f, err := s.a.DB.One(findingSQL+"f.id=? AND "+s.see(c).sites(), c.ID("id"))
	if err == nil && f == nil {
		err = platform.ErrNotFound
	}
	return f, err
}

func (s *service) findings(v view, get func(string) string, me, page, size int64) ([]Row, int64, error) {
	where, args := v.sites(), []any{}
	switch st := get("status"); st {
	case "", "open":
		where += " AND f.status='open'"
	case "accepted", "fixed":
		where += " AND f.status='" + st + "'"
	}
	if sev := get("severity"); slices.Contains(severities, sev) {
		where += " AND f.severity='" + sev + "'"
	}
	if get("mine") == "1" {
		where += " AND f.assignee=?"
		args = append(args, me)
	}
	if n := (Row{"n": get("site")}).I("n"); n > 0 {
		where += " AND f.site_id=?"
		args = append(args, n)
	}
	total := s.a.DB.Int("SELECT COUNT(*) FROM findings f JOIN sites s ON s.id=f.site_id WHERE "+where, args...)
	rs, err := s.a.DB.All(findingSQL+where+" ORDER BY f.status='fixed',"+bySeverity+",f.opened_at DESC,f.id DESC LIMIT ? OFFSET ?", append(args, size, (page-1)*size)...)
	for _, f := range rs {
		f["title"], f["area"] = catalogue[f.S("code")].Title, catalogue[f.S("code")].Area
	}
	return rs, total, err
}

func (s *service) findingRoutes() {
	a := s.a
	a.Member("GET /app/findings", "viewer", func(c *ctx) error {
		pg := max(1, Row{"n": c.F("page")}.I("n"))
		rs, total, err := s.findings(s.see(c), c.F, c.UID(), pg, 40)
		if err != nil {
			return err
		}
		st := c.F("status")
		if st == "" {
			st = "open"
		}
		return c.Render("findings", Row{"Title": "Findings", "Rows": rs, "Total": total, "Status": st, "Severity": c.F("severity"), "Mine": c.F("mine"), "Severities": severities, "Page": pg, "Prev": pg - 1, "Next": pg + 1, "More": total > pg*40})
	})
	a.Member("GET /app/findings/export.csv", "viewer", func(c *ctx) error {
		rs, _, err := s.findings(s.see(c), func(k string) string {
			if k == "status" && c.F(k) == "" {
				return "all"
			}
			return c.F(k)
		}, c.UID(), 1, 100000)
		if err != nil {
			return err
		}
		return s.csv(c, "findings", []string{"site", "client", "severity", "status", "title", "subject", "evidence", "who", "first_seen", "last_seen", "fixed_at"}, rs)
	})
	a.Member("GET /app/findings/{id}", "viewer", func(c *ctx) error {
		f, err := s.finding(c)
		if err != nil {
			return err
		}
		q := "SELECT l.*,COALESCE(u.name,'') AS who,COALESCE(m.role,'') AS role FROM finding_log l LEFT JOIN users u ON u.id=l.user_id LEFT JOIN members m ON m.user_id=l.user_id AND m.workspace_id=" + fmt.Sprint(c.WSID()) + " WHERE l.finding_id=?"
		if !s.see(c).staff {
			q += " AND l.internal=0"
		}
		log, err := a.DB.All(q+" ORDER BY l.id", f.I("id"))
		if err != nil {
			return err
		}
		e := catalogue[f.S("code")].For(f.S("site_url"), f.S("domain"))
		d := Row{"Title": e.Title, "F": f, "E": e, "Log": log, "Staff": s.staff(c.WSID()), "Busy": s.isBusy(f.I("site_id")), "Kind": strings.SplitN(f.S("code"), "_", 2)[0], "MaxDay": s.now().AddDate(1, 0, 0).Format("2006-01-02"), "Day": s.now().AddDate(0, 3, 0).Format("2006-01-02"), "Note": developerNote(f, e)}
		if e.Confirm != "" {
			h, _ := a.DB.One("SELECT detail FROM changes WHERE site_id=? AND kind=? AND subject=? AND detail<>'' ORDER BY id DESC LIMIT 1", f.I("site_id"), d.S("Kind"), f.S("subject"))
			d["Edits"] = edits(h.S("detail"))
		}
		return c.Render("finding", d)
	})
	a.Member("POST /app/findings/{id}/comment", "viewer", func(c *ctx) error {
		f, err := s.finding(c)
		if err != nil {
			return err
		}
		if c.F("text") == "" {
			return oops("Write a comment first.")
		}
		staff := s.see(c).staff
		if err := s.findingNote(f.I("id"), c.UID(), "comment", platform.Trunc(4000, c.F("text")), staff && c.F("internal") == "1"); err != nil {
			return err
		}
		if n := f.I("assignee"); n > 0 && n != c.UID() {
			a.Notify(n, c.User.S("name")+" commented on a finding of "+f.S("site"), fmt.Sprintf("/app/findings/%d", f.I("id")))
		}
		s.live(c.WSID(), "finding")
		return c.Go(fmt.Sprintf("/app/findings/%d#log", f.I("id")), "")
	})
	a.Member("POST /app/findings/{id}", "editor", func(c *ctx) error {
		f, err := s.finding(c)
		if err != nil {
			return err
		}
		msg, err := s.act(c, f, c.F("do"), c.F)
		if err != nil {
			return err
		}
		return c.Go(fmt.Sprintf("/app/findings/%d", f.I("id")), msg)
	})
}

// act changes a finding: who works on it, a re-test, or accepting the risk for a time.
func (s *service) act(c *ctx, f Row, do string, get func(string) string) (string, error) {
	id, now := f.I("id"), s.now()
	switch do {
	case "assign":
		who := Row{"n": get("assignee")}.I("n")
		name := ""
		for _, p := range s.staff(c.WSID()) {
			if p.I("id") == who {
				name = p.S("name")
			}
		}
		if who > 0 && name == "" {
			return "", oops("Choose someone from the team.")
		}
		if err := s.update("findings", id, Row{"assignee": who}); err != nil {
			return "", err
		}
		text := "Nobody is assigned any more."
		if who > 0 {
			text = "Assigned to " + name + "."
			if who != c.UID() {
				s.a.Notify(who, "For you: "+catalogue[f.S("code")].Title+" ("+f.S("site")+")", fmt.Sprintf("/app/findings/%d", id))
			}
		}
		if err := s.findingNote(id, c.UID(), "assign", text, true); err != nil {
			return "", err
		}
		s.live(c.WSID(), "finding")
		return text, nil
	case "retest":
		site, err := s.siteBy(s.see(c), f.I("site_id"))
		if err != nil {
			return "", err
		}
		if err := s.recheck(site); err != nil {
			return "", err
		}
		if err := s.findingNote(id, c.UID(), "retest", "Reported as fixed. A new check was started.", false); err != nil {
			return "", err
		}
		return "The re-test is running. The finding closes by itself when the problem is gone.", nil
	case "accept":
		if !c.Can("manager") {
			return "", platform.ErrForbidden
		}
		until, err := time.Parse("2006-01-02", get("until"))
		if err != nil || until.Before(now.UTC().Truncate(24*time.Hour)) || until.After(now.AddDate(1, 0, 1)) {
			return "", oops("Choose a date within the next year. An accepted risk has to come up again.")
		}
		if len([]rune(get("reason"))) < 5 {
			return "", oops("Write down why this risk is acceptable.")
		}
		reason := platform.Trunc(500, get("reason"))
		n, err := s.a.DB.Changed("UPDATE findings SET status='accepted',reason=?,accepted_until=?,accepted_by=? WHERE id=? AND status='open'", reason, get("until"), c.UID(), id)
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", oops("This finding is no longer open.")
		}
		c.Audit("finding.accept", fmt.Sprint(id)+" "+reason)
		if err := s.findingNote(id, c.UID(), "accepted", "Risk accepted until "+until.Format("2 January 2006")+": "+reason, false); err != nil {
			return "", err
		}
		return "Accepted. It opens again on its own after that date.", s.rescore(f.I("site_id"), c.WSID())
	case "reopen":
		if !c.Can("manager") {
			return "", platform.ErrForbidden
		}
		n, err := s.a.DB.Changed("UPDATE findings SET status='open',reason='',accepted_until='',opened_at=? WHERE id=? AND status='accepted'", now.Unix(), id)
		if err != nil || n == 0 {
			return "", err
		}
		if err := s.findingNote(id, c.UID(), "back", "Opened again.", false); err != nil {
			return "", err
		}
		return "Open again.", s.rescore(f.I("site_id"), c.WSID())
	}
	return "", oops("Choose what to do.")
}

func (s *service) rescore(site, ws int64) error {
	defer s.live(ws, "finding")
	return s.tx(func(t *sql.Tx) error { return s.score(t, site, s.now().Unix()) })
}

// csv sends rows as a file. Text that a spreadsheet would run as a formula is defused.
func (s *service) csv(c *ctx, name string, cols []string, rs []Row) error {
	c.W.Header().Set("Content-Type", "text/csv; charset=utf-8")
	c.W.Header().Set("Content-Disposition", `attachment; filename="`+name+`.csv"`)
	w := csv.NewWriter(c.W)
	_ = w.Write(cols)
	for _, r := range rs {
		rec := []string{}
		for _, k := range cols {
			v := platform.CSVSafe(r.S(k))
			if strings.HasSuffix(k, "_at") || strings.HasSuffix(k, "_seen") || strings.HasSuffix(k, "_until") {
				if v = ""; r.I(k) > 0 {
					v = time.Unix(r.I(k), 0).UTC().Format(time.RFC3339)
				}
			}
			rec = append(rec, v)
		}
		_ = w.Write(rec)
	}
	w.Flush()
	return w.Error()
}
