package app

import (
	"encoding/json"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/imranbru99/website-security-monitor-source-code/internal/platform"
)

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,58}[a-z0-9]$`)

// Report is the content of a monthly report. It is stored when the report is
// made, so that a shared report never changes behind the reader's back.
type Report struct {
	Agency, Logo, Line, Client string
	Month                      string // 2006-01
	Until                      string // last day covered
	Sites                      []ReportSite
	Work                       []ReportWork
	Minutes                    int64
	Fixed, Open, Incidents     int
}

// ReportSite is one website in a report.
type ReportSite struct {
	Name, Host                  string
	Up, Down                    int64
	Ms                          int64
	ScoreFrom, Score            int64
	CertUntil, DomainUntil      int64
	Strip                       Strip
	Incidents                   []ReportIncident
	Fixed, Open, Accepted, News []ReportLine
}

// ReportIncident is an outage in a report.
type ReportIncident struct {
	At           int64
	Span, Review string
}

// ReportLine is one finding in a report.
type ReportLine struct{ Title, Severity, Do, Extra string }

// ReportWork is an entry of the work log.
type ReportWork struct {
	Day, Title string
	Minutes    int64
}

// Uptime returns the availability of the month.
func (r ReportSite) Uptime() string { return share(r.Up, r.Down) }

// Grade returns the word for the score.
func (r ReportSite) Grade() string { return Grade(r.Score) }

// DownText returns the time without service.
func (r ReportSite) DownText() string {
	if r.Down == 0 {
		return "none"
	}
	return span(r.Down)
}

// Hours returns the logged time in words.
func (r Report) Hours() string {
	if r.Minutes < 60 {
		return fmt.Sprintf("%d min", r.Minutes)
	}
	return fmt.Sprintf("%d h %02d min", r.Minutes/60, r.Minutes%60)
}

// MonthName returns the month in words.
func (r Report) MonthName() string { return monthName(r.Month) }

func monthName(m string) string {
	t, err := time.Parse("2006-01", m)
	if err != nil {
		return m
	}
	return t.Format("January 2006")
}

func (s *service) build(ws, client int64, month string) (Report, error) {
	from, err := time.Parse("2006-01", month)
	if err != nil || from.After(s.now()) {
		return Report{}, oops("Choose a month that has begun.")
	}
	cl, err := s.a.Record("clients", ws, client)
	if err != nil {
		return Report{}, oops("Choose a client.")
	}
	end := from.AddDate(0, 1, 0)
	last := end.AddDate(0, 0, -1)
	if now := s.now().UTC(); now.Before(end) {
		last = now
	}
	ag := s.agency(ws)
	r := Report{Agency: ag.S("name"), Logo: ag.S("logo"), Line: ag.S("line"), Client: cl.S("name"), Month: month, Until: last.Format("2006-01-02")}
	sites, err := s.a.DB.All("SELECT * FROM sites WHERE workspace_id=? AND client_id=? AND verified_at>0 AND created_at<? ORDER BY name", ws, client, end.Unix())
	if err != nil {
		return r, err
	}
	for _, x := range sites {
		id := x.I("id")
		rs := ReportSite{Name: x.S("name"), Host: x.S("host"), Score: x.I("score"), ScoreFrom: -1, CertUntil: x.I("cert_until"), DomainUntil: x.I("domain_until"), Strip: s.strip(id, last.Day(), last)}
		sum, n := int64(0), int64(0)
		for _, d := range rs.Strip {
			rs.Up, rs.Down = rs.Up+d.Up, rs.Down+d.Down
			if d.Ms > 0 {
				sum, n = sum+d.Ms, n+1
			}
			if d.Score >= 0 {
				if rs.ScoreFrom < 0 {
					rs.ScoreFrom = d.Score
				}
				rs.Score = d.Score
			}
		}
		if n > 0 {
			rs.Ms = sum / n
		}
		inc, err := s.a.DB.All("SELECT * FROM incidents WHERE site_id=? AND started_at>=? AND started_at<? ORDER BY started_at", id, from.Unix(), end.Unix())
		if err != nil {
			return r, err
		}
		s.long(inc)
		for _, i := range inc {
			t := ReportIncident{At: i.I("started_at"), Span: i.S("span")}
			if i.B("review_public") {
				t.Review = i.S("review")
			}
			rs.Incidents = append(rs.Incidents, t)
		}
		r.Incidents += len(inc)
		fs, err := s.a.DB.All("SELECT * FROM findings f WHERE site_id=? AND first_seen<? AND severity<>'info' ORDER BY "+bySeverity+",id", id, end.Unix())
		if err != nil {
			return r, err
		}
		for _, f := range fs {
			e := catalogue[f.S("code")]
			l := ReportLine{named(e.Title, f.S("subject")), f.S("severity"), e.Do, f.S("subject")}
			switch fixed := f.I("fixed_at"); {
			case f.S("status") == "fixed" && fixed >= from.Unix() && fixed < end.Unix():
				rs.Fixed = append(rs.Fixed, l)
				r.Fixed++
			case f.S("status") == "fixed" && fixed < from.Unix():
			case f.S("status") == "accepted":
				l.Extra = "Accepted until " + f.S("accepted_until") + ": " + f.S("reason")
				rs.Accepted = append(rs.Accepted, l)
			default:
				rs.Open = append(rs.Open, l)
				r.Open++
			}
		}
		r.Sites = append(r.Sites, rs)
	}
	work, err := s.a.DB.All("SELECT * FROM work WHERE workspace_id=? AND client=? AND day>=? AND day<? ORDER BY day,id", ws, client, from.Format("2006-01-02"), end.Format("2006-01-02"))
	if err != nil {
		return r, err
	}
	for _, w := range work {
		r.Work = append(r.Work, ReportWork{w.S("day"), w.S("title"), w.I("minutes")})
		r.Minutes += w.I("minutes")
	}
	return r, nil
}

func (s *service) makeReport(ws, client int64, month string) (int64, error) {
	r, err := s.build(ws, client, month)
	if err != nil {
		return 0, err
	}
	if len(r.Sites) == 0 {
		return 0, oops("This client had no confirmed site in that month.")
	}
	b, err := json.Marshal(r)
	if err != nil {
		return 0, err
	}
	if _, err := s.a.DB.Run("INSERT INTO reports(workspace_id,client_id,month,data,token,created_at) VALUES(?,?,?,?,?,?) ON CONFLICT(workspace_id,client_id,month) DO UPDATE SET data=excluded.data WHERE status='draft'", ws, client, month, string(b), platform.Token(16), s.now().Unix()); err != nil {
		return 0, err
	}
	return s.a.DB.Int("SELECT id FROM reports WHERE workspace_id=? AND client_id=? AND month=?", ws, client, month), nil
}

// draftReports prepares last month's report for every client once the month is over.
func (s *service) draftReports() {
	m := s.now().UTC().AddDate(0, 0, -s.now().UTC().Day()).Format("2006-01")
	rs, err := s.a.DB.All("SELECT c.id,c.workspace_id FROM clients c JOIN workspaces w ON w.id=c.workspace_id AND w.status='active' WHERE EXISTS(SELECT 1 FROM sites s JOIN days d ON d.site_id=s.id WHERE s.client_id=c.id AND s.workspace_id=c.workspace_id AND s.verified_at>0 AND substr(d.day,1,7)=?1) AND NOT EXISTS(SELECT 1 FROM reports r WHERE r.client_id=c.id AND r.month=?1)", m)
	s.fault("due reports", err)
	told := map[int64]bool{}
	for _, r := range rs {
		ws := r.I("workspace_id")
		if _, err := s.makeReport(ws, r.I("id"), m); err != nil {
			s.fault("draft report", err)
			continue
		}
		if !told[ws] {
			told[ws] = true
			s.a.NotifyWorkspace(ws, "manager", "The reports for "+monthName(m)+" are ready to read and share", "/app/reports")
		}
	}
}

func (s *service) report(c *ctx) (Row, Report, error) {
	v := s.see(c)
	q := "SELECT r.*,c.name AS client,c.email,c.contact FROM reports r JOIN clients c ON c.id=r.client_id WHERE r.id=? AND " + v.may("r.workspace_id", "r.client_id")
	if !v.staff {
		q += " AND r.status='shared'"
	}
	r, err := s.a.DB.One(q, c.ID("id"))
	if err != nil {
		return nil, Report{}, err
	}
	if r == nil {
		return nil, Report{}, platform.ErrNotFound
	}
	var d Report
	return r, d, json.Unmarshal([]byte(r.S("data")), &d)
}

func (s *service) reportRoutes() {
	a := s.a
	a.Member("GET /app/reports", "viewer", func(c *ctx) error {
		v := s.see(c)
		q := "SELECT r.id,r.month,r.status,r.shared_at,r.link_on,r.client_id,r.data,c.name AS client FROM reports r JOIN clients c ON c.id=r.client_id WHERE " + v.may("r.workspace_id", "r.client_id")
		if !v.staff {
			q += " AND r.status='shared'"
		}
		rs, err := a.DB.All(q + " ORDER BY r.month DESC,c.name LIMIT 300")
		if err != nil {
			return err
		}
		for _, r := range rs {
			var d Report
			if err := json.Unmarshal([]byte(r.S("data")), &d); err != nil {
				return err
			}
			r["D"], r["monthname"] = d, monthName(r.S("month"))
			delete(r, "data")
		}
		months := []Row{}
		for i := range 12 {
			t := time.Date(s.now().UTC().Year(), s.now().UTC().Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -i, 0)
			months = append(months, Row{"key": t.Format("2006-01"), "name": t.Format("January 2006")})
		}
		return c.Render("reports", Row{"Title": "Reports", "Rows": rs, "Clients": s.clients(c.WSID()), "Months": months})
	})
	a.Member("POST /app/reports", "manager", func(c *ctx) error {
		id, err := s.makeReport(c.WSID(), Row{"n": c.F("client")}.I("n"), c.F("month"))
		if err != nil {
			return err
		}
		c.Audit("report.create", c.F("month"))
		return c.Go(fmt.Sprintf("/app/reports/%d", id), "")
	})
	a.Member("GET /app/reports/{id}", "viewer", func(c *ctx) error {
		r, d, err := s.report(c)
		if err != nil {
			return err
		}
		return c.Render("report", Row{"Title": d.Client + ", " + d.MonthName(), "R": r, "D": d, "Base": a.Cfg.BaseURL, "Public": false})
	})
	a.Member("POST /app/reports/{id}", "manager", func(c *ctx) error {
		r, d, err := s.report(c)
		if err != nil {
			return err
		}
		to, id, now := fmt.Sprintf("/app/reports/%d", r.I("id")), r.I("id"), s.now().Unix()
		switch c.F("do") {
		case "intro":
			if err := s.update("reports", id, Row{"intro": platform.Trunc(3000, c.F("intro"))}); err != nil {
				return err
			}
			return c.Go(to, "Saved.")
		case "refresh":
			if r.S("status") != "draft" {
				return oops("A shared report stays as it is. Withdraw it first.")
			}
			if _, err := s.makeReport(c.WSID(), r.I("client_id"), r.S("month")); err != nil {
				return err
			}
			return c.Go(to, "Up to date.")
		case "share":
			if err := s.update("reports", id, Row{"status": "shared", "shared_at": now}); err != nil {
				return err
			}
			rs, _ := a.DB.All("SELECT u.id FROM client_people p JOIN users u ON lower(u.email)=p.email JOIN members m ON m.user_id=u.id AND m.workspace_id=p.workspace_id WHERE p.workspace_id=? AND p.client_id=?", c.WSID(), r.I("client_id"))
			for _, u := range rs {
				a.Notify(u.I("id"), "Your website report for "+d.MonthName()+" is here", to)
			}
			c.Audit("report.share", d.Client+" "+r.S("month"))
			return c.Go(to, "Shared. People of this client can read it now.")
		case "withdraw":
			if err := s.update("reports", id, Row{"status": "draft", "link_on": 0, "token": platform.Token(16)}); err != nil {
				return err
			}
			c.Audit("report.withdraw", d.Client+" "+r.S("month"))
			return c.Go(to, "Withdrawn. The old link no longer works.")
		case "link", "mail":
			if r.S("status") != "shared" {
				return oops("Share the report first.")
			}
			if c.F("do") == "link" {
				if _, err := a.DB.Run("UPDATE reports SET link_on=1-link_on,token=CASE WHEN link_on=1 THEN ? ELSE token END WHERE id=?", platform.Token(16), id); err != nil {
					return err
				}
				return c.Go(to, "Saved.")
			}
			if _, err := mail.ParseAddress(r.S("email")); err != nil {
				return oops("The client has no email address yet. Add it to the client first.")
			}
			if !a.Allow(fmt.Sprintf("reportmail:%d", id), 3, time.Hour) {
				return oops("This report was sent several times just now.")
			}
			if err := s.update("reports", id, Row{"link_on": 1}); err != nil {
				return err
			}
			hello := "Hello"
			if n := r.S("contact"); n != "" {
				hello += " " + n
			}
			body := hello + ",\n\nyour website report for " + d.MonthName() + " is ready:\n" + a.Cfg.BaseURL + "/r/" + r.S("token") + "\n\n"
			if r.S("intro") != "" {
				body += r.S("intro") + "\n\n"
			}
			s.mail(r.S("email"), "Website report "+d.MonthName()+", "+d.Client, body+d.Agency+"\n")
			c.Audit("report.mail", d.Client+" "+r.S("month"))
			if a.Cfg.SMTPHost == "" {
				return c.Go(to, "The link is on, but this server has no mail server configured. Copy the link and send it yourself.")
			}
			return c.Go(to, "Sent to "+r.S("email")+".")
		}
		return oops("Choose what to do.")
	})
	a.Public("GET /r/{token}", func(c *ctx) error {
		c.W.Header().Set("X-Robots-Tag", "noindex")
		c.W.Header().Set("Referrer-Policy", "no-referrer")
		r, err := a.DB.One("SELECT r.* FROM reports r JOIN workspaces w ON w.id=r.workspace_id AND w.status='active' WHERE r.token=? AND r.link_on=1 AND r.status='shared'", c.R.PathValue("token"))
		if err != nil {
			return err
		}
		if r == nil {
			return platform.ErrNotFound
		}
		var d Report
		if err := json.Unmarshal([]byte(r.S("data")), &d); err != nil {
			return err
		}
		return c.Render("report", Row{"Title": d.Client + ", " + d.MonthName(), "R": r, "D": d, "Public": true})
	})
	a.Member("GET /app/agency", "manager", func(c *ctx) error {
		return c.Render("agency", Row{"Title": "Agency", "A": s.agency(c.WSID())})
	})
	a.Member("POST /app/agency", "manager", func(c *ctx) error {
		if _, err := time.LoadLocation(c.F("timezone")); err != nil || c.F("timezone") == "" || c.F("timezone") == "Local" {
			return oops("Enter a time zone such as Europe/London.")
		}
		if c.F("name") == "" {
			return oops("Enter the name of your agency.")
		}
		logo := c.F("logo")
		if logo == "" {
			logo = c.F("name")
		}
		_, err := a.DB.Run("INSERT INTO agency(workspace_id,name,logo,line,timezone) VALUES(?,?,?,?,?) ON CONFLICT(workspace_id) DO UPDATE SET name=excluded.name,logo=excluded.logo,line=excluded.line,timezone=excluded.timezone", c.WSID(), platform.Trunc(80, c.F("name")), platform.Trunc(40, logo), platform.Trunc(200, c.F("line")), c.F("timezone"))
		if err != nil {
			return err
		}
		c.Audit("agency.save", c.F("name"))
		return c.Go("/app/agency", "Saved. New reports carry this name.")
	})
	a.Member("POST /app/clients/{id}/people", "manager", func(c *ctx) error {
		cl, err := a.Record("clients", c.WSID(), c.ID("id"))
		if err != nil {
			return err
		}
		to := fmt.Sprintf("/app/clients/%d", cl.I("id"))
		m, err := mail.ParseAddress(strings.ToLower(c.F("email")))
		if err != nil {
			return oops("Enter an email address.")
		}
		if c.F("do") == "remove" {
			if _, err := a.DB.Run("DELETE FROM client_people WHERE workspace_id=? AND client_id=? AND email=?", c.WSID(), cl.I("id"), m.Address); err != nil {
				return err
			}
			c.Audit("client.access", "removed "+m.Address+" from "+cl.S("name"))
			return c.Go(to, m.Address+" no longer sees this client.")
		}
		mem, _ := a.DB.One("SELECT m.role FROM members m JOIN users u ON u.id=m.user_id WHERE m.workspace_id=? AND lower(u.email)=?", c.WSID(), m.Address)
		if mem != nil && mem.S("role") != "viewer" {
			return oops("This person is on your team and sees all clients already.")
		}
		if mem == nil && a.DB.Int("SELECT COUNT(*) FROM invites WHERE workspace_id=? AND email=? AND accepted_at IS NULL", c.WSID(), m.Address) == 0 {
			if err := a.Invite(c, m.Address, "viewer"); err != nil {
				return err
			}
		}
		if _, err := a.DB.Run("INSERT OR IGNORE INTO client_people(workspace_id,client_id,email) VALUES(?,?,?)", c.WSID(), cl.I("id"), m.Address); err != nil {
			return err
		}
		c.Audit("client.access", "added "+m.Address+" to "+cl.S("name"))
		if mem == nil {
			return c.Go(to, "Invited. The link is also under Team if you want to send it yourself.")
		}
		return c.Go(to, "Added.")
	})
}
