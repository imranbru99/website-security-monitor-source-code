package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/imranbru99/website-security-monitor-source-code/internal/platform"
	"github.com/imranbru99/website-security-monitor-source-code/internal/safenet"
)

// what each level of a channel lets through
var levels = map[string][]string{
	"down":     {"incident", "recovery"},
	"critical": {"incident", "recovery", "critical"},
	"high":     {"incident", "recovery", "critical", "high"},
}

// alert queues a message for every channel that wants it. The key makes sure
// that the same event is never queued twice.
func (s *service) alert(site Row, kind, dedupe, subject, body, link string, urgent bool) {
	now, ws := s.now().Unix(), site.I("workspace_id")
	if kind == "recovery" {
		// nobody needs to hear about an outage that ended before the message was sent
		var inc int64
		if _, err := fmt.Sscanf(dedupe, "incident-%d-", &inc); err == nil {
			like := fmt.Sprintf("incident-%d-open-%%", inc)
			_, err := s.a.DB.Run("UPDATE alerts SET status='skipped',error='The site was back before this was due.' WHERE workspace_id=? AND status='queued' AND attempts=0 AND dedupe LIKE ?", ws, like)
			s.fault("skip alerts", err)
		}
	}
	cs, err := s.a.DB.All("SELECT * FROM channels WHERE workspace_id=? AND active=1 AND (client_id=0 OR client_id=?)", ws, site.I("client_id"))
	s.fault("channels", err)
	for _, ch := range cs {
		if !slices.Contains(levels[ch.S("level")], kind) {
			continue
		}
		if kind == "recovery" { // only where the outage was announced
			var inc int64
			_, _ = fmt.Sscanf(dedupe, "incident-%d-", &inc)
			if s.a.DB.Int("SELECT COUNT(*) FROM alerts WHERE channel_id=? AND dedupe LIKE ? AND status<>'skipped'", ch.I("id"), fmt.Sprintf("incident-%d-open-%%", inc)) == 0 {
				continue
			}
		}
		_, err := s.a.DB.Run("INSERT OR IGNORE INTO alerts(workspace_id,channel_id,site_id,dedupe,kind,urgent,subject,body,link,due_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)", ws, ch.I("id"), site.I("id"), dedupe, kind, urgent && ch.B("through"), subject, body, link, now, now)
		s.fault("queue alert", err)
	}
}

// quietUntil returns the end of the quiet hours if they cover the moment.
func quietUntil(from, to string, at time.Time) (time.Time, bool) {
	a, e1 := time.Parse("15:04", from)
	b, e2 := time.Parse("15:04", to)
	if e1 != nil || e2 != nil || from == to {
		return time.Time{}, false
	}
	m, start, end := at.Hour()*60+at.Minute(), a.Hour()*60+a.Minute(), b.Hour()*60+b.Minute()
	day := func(add int) time.Time {
		return time.Date(at.Year(), at.Month(), at.Day()+add, b.Hour(), b.Minute(), 0, 0, at.Location())
	}
	switch {
	case start < end && m >= start && m < end, start > end && m < end:
		return day(0), true
	case start > end && m >= start:
		return day(1), true
	}
	return time.Time{}, false
}

// deliver sends what is due: one message per channel, however much has happened.
func (s *service) deliver(c context.Context) {
	now := s.now()
	cs, err := s.a.DB.All("SELECT DISTINCT c.* FROM channels c JOIN alerts a ON a.channel_id=c.id WHERE a.status='queued' AND a.due_at<=? AND c.active=1", now.Unix())
	if err != nil {
		s.fault("due alerts", err)
		return
	}
	for _, ch := range cs {
		if c.Err() != nil {
			return
		}
		if ch.I("last_sent") > now.Unix()-ch.I("gap")*60 {
			continue // everything new waits and is sent together
		}
		where := ""
		if end, quiet := quietUntil(ch.S("quiet_from"), ch.S("quiet_to"), now.In(zone(s.agency(ch.I("workspace_id"))))); quiet {
			if _, err := s.a.DB.Run("UPDATE alerts SET due_at=? WHERE channel_id=? AND status='queued' AND urgent=0", end.Unix(), ch.I("id")); err != nil {
				s.fault("quiet hours", err)
				continue
			}
			where = " AND urgent=1"
		}
		bundle := platform.Token(8)
		n, err := s.a.DB.Changed("UPDATE alerts SET status='sending',bundle=?,attempts=attempts+1 WHERE channel_id=? AND status='queued' AND due_at<=?"+where, bundle, ch.I("id"), now.Unix())
		if err != nil || n == 0 {
			s.fault("claim alerts", err)
			continue
		}
		list, err := s.a.DB.All("SELECT a.*,s.name AS site,s.host FROM alerts a LEFT JOIN sites s ON s.id=a.site_id WHERE a.bundle=? ORDER BY a.urgent DESC,a.id", bundle)
		if err != nil {
			s.fault("read alerts", err)
			continue
		}
		status, err := s.send(c, ch, bundle, list)
		set := Row{"status": status, "sent_at": s.now().Unix(), "error": ""}
		if err != nil {
			set = Row{"status": "failed", "error": platform.Trunc(300, err.Error())}
			waits := []int64{60, 300, 1800}
			if t := list[0].I("attempts"); t <= int64(len(waits)) {
				set = Row{"status": "queued", "due_at": s.now().Unix() + waits[t-1], "error": set["error"]}
			}
		}
		for _, x := range list {
			s.fault("store alert", s.update("alerts", x.I("id"), set))
		}
		if err == nil {
			s.fault("store channel", s.update("channels", ch.I("id"), Row{"last_sent": s.now().Unix()}))
		}
		s.live(ch.I("workspace_id"), "alert")
	}
}

func sign(secret, stamp string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(stamp + "."))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

func (s *service) send(c context.Context, ch Row, id string, list []Row) (string, error) {
	if ch.S("kind") == "email" {
		subject := list[0].S("subject")
		if len(list) > 1 {
			subject += fmt.Sprintf(" and %d more", len(list)-1)
		}
		var b strings.Builder
		for _, x := range list {
			fmt.Fprintf(&b, "%s\n%s\n%s\n\n", x.S("subject"), x.S("body"), s.a.Cfg.BaseURL+x.S("link"))
		}
		b.WriteString("You receive this because the address is an alert channel of " + s.agency(ch.I("workspace_id")).S("name") + ". Change it under Alerts.\n")
		s.mail(ch.S("target"), subject, b.String())
		if s.a.Cfg.SMTPHost == "" {
			return "no_mail_server", nil
		}
		return "sent", nil
	}
	items := []Row{}
	for _, x := range list {
		items = append(items, Row{"event": x.S("kind"), "site": x.S("site"), "host": x.S("host"), "subject": x.S("subject"), "text": x.S("body"), "url": s.a.Cfg.BaseURL + x.S("link"), "at": time.Unix(x.I("created_at"), 0).UTC().Format(time.RFC3339)})
	}
	body, err := json.Marshal(Row{"id": id, "alerts": items})
	if err != nil {
		return "", err
	}
	stamp := fmt.Sprint(s.now().Unix())
	rq, err := http.NewRequestWithContext(c, "POST", ch.S("target"), bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	rq.Header.Set("Content-Type", "application/json")
	rq.Header.Set("User-Agent", s.p.Agent)
	rq.Header.Set("Nightlatch-Signature", "t="+stamp+",v1="+sign(s.a.Open(ch.S("secret")), stamp, body))
	cl := safenet.Client(s.p.Dial, s.p.Roots, 10*time.Second)
	cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // a signed message goes only where it was addressed
	rs, err := cl.Do(rq)
	if err != nil {
		return "", err
	}
	defer rs.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(rs.Body, 64<<10))
	if rs.StatusCode < 200 || rs.StatusCode > 299 {
		return "", fmt.Errorf("the address answered with status %d", rs.StatusCode)
	}
	return "sent", nil
}

func (s *service) alertRoutes() {
	a := s.a
	a.Member("GET /app/alerts", "editor", func(c *ctx) error {
		cs, err := a.DB.All("SELECT h.*,COALESCE(cl.name,'') AS client FROM channels h LEFT JOIN clients cl ON cl.id=h.client_id WHERE h.workspace_id=? ORDER BY h.id", c.WSID())
		if err != nil {
			return err
		}
		log, err := a.DB.All("SELECT a.*,h.name AS channel FROM alerts a JOIN channels h ON h.id=a.channel_id WHERE a.workspace_id=? ORDER BY a.id DESC LIMIT 60", c.WSID())
		if err != nil {
			return err
		}
		return c.Render("alerts", Row{"Title": "Alerts", "Channels": cs, "Log": log, "Clients": s.clients(c.WSID()), "Agency": s.agency(c.WSID()), "Mail": a.Cfg.SMTPHost != ""})
	})
	a.Member("POST /app/alerts", "manager", func(c *ctx) error {
		kind, target := c.F("kind"), c.F("target")
		r := Row{"workspace_id": c.WSID(), "name": platform.Trunc(60, c.F("name")), "kind": kind, "level": c.F("level"), "client_id": Row{"n": c.F("client")}.I("n"), "quiet_from": c.F("quiet_from"), "quiet_to": c.F("quiet_to"), "through": c.F("through") == "1", "gap": min(max(Row{"n": c.F("gap")}.I("n"), 1), 60), "created_at": s.now().Unix()}
		if r.S("name") == "" || levels[r.S("level")] == nil {
			return oops("Give the channel a name and choose what it receives.")
		}
		if (r.S("quiet_from") == "") != (r.S("quiet_to") == "") {
			return oops("Quiet hours need a beginning and an end.")
		}
		for _, k := range []string{"quiet_from", "quiet_to"} {
			if _, err := time.Parse("15:04", r.S(k)); err != nil && r.S(k) != "" {
				return oops("Enter the quiet hours as times.")
			}
		}
		if r.I("client_id") > 0 {
			if _, err := a.Record("clients", c.WSID(), r.I("client_id")); err != nil {
				return oops("This client does not exist.")
			}
		}
		if a.DB.Int("SELECT COUNT(*) FROM channels WHERE workspace_id=?", c.WSID()) >= 30 {
			return oops("30 channels are the limit.")
		}
		secret := ""
		switch kind {
		case "email":
			m, err := mail.ParseAddress(target)
			if err != nil {
				return oops("Enter an email address.")
			}
			r["target"] = m.Address
		case "webhook":
			u, err := url.Parse(target)
			if err != nil || u.Scheme != "https" || u.Host == "" || len(target) > 500 {
				return oops("A webhook needs an address that starts with https://.")
			}
			secret = "whsec_" + platform.Token(20)
			r["target"], r["secret"] = target, a.Seal(secret)
		default:
			return oops("Choose email or webhook.")
		}
		if _, err := a.DB.Insert("channels", r); err != nil {
			return err
		}
		c.Audit("alerts.create", r.S("name"))
		if secret != "" {
			return c.Go("/app/alerts", "Created. Use “Show secret” next to the channel to copy the signing secret.")
		}
		return c.Go("/app/alerts", "Created. Send a test message to be sure.")
	})
	a.Member("POST /app/alerts/{id}", "manager", func(c *ctx) error {
		ch, err := a.Record("channels", c.WSID(), c.ID("id"))
		if err != nil {
			return err
		}
		switch c.F("do") {
		case "test":
			if !a.Allow(fmt.Sprintf("test:%d", ch.I("id")), 5, 10*time.Minute) {
				return oops("Wait a few minutes before the next test.")
			}
			now := s.now().Unix()
			x := Row{"workspace_id": c.WSID(), "channel_id": ch.I("id"), "dedupe": "test-" + platform.Token(6), "kind": "test", "urgent": 1, "subject": "Test message", "body": "If you can read this, the channel works.", "link": "/app/alerts", "due_at": now, "created_at": now}
			st, err := s.send(c.R.Context(), ch, platform.Token(8), []Row{x})
			x["status"], x["sent_at"], x["attempts"] = st, now, 1
			if err != nil {
				x["status"], x["error"] = "failed", platform.Trunc(300, err.Error())
			}
			if _, e := a.DB.Insert("alerts", x); e != nil {
				return e
			}
			if err != nil {
				return c.Fail("/app/alerts", "The test failed: "+platform.Trunc(200, err.Error()))
			}
			if st != "sent" {
				return c.Go("/app/alerts", "The message was written, but this server has no mail server configured yet.")
			}
			return c.Go("/app/alerts", "Sent.")
		case "secret":
			return c.Go("/app/alerts", "Signing secret of "+ch.S("name")+": "+a.Open(ch.S("secret")))
		case "toggle":
			_, err = a.DB.Run("UPDATE channels SET active=1-active WHERE id=? AND workspace_id=?", ch.I("id"), c.WSID())
		case "delete":
			_, err = a.DB.Run("DELETE FROM channels WHERE id=? AND workspace_id=?", ch.I("id"), c.WSID())
		default:
			return oops("Choose what to do.")
		}
		if err != nil {
			return err
		}
		c.Audit("alerts."+c.F("do"), ch.S("name"))
		return c.Go("/app/alerts", "Saved.")
	})
}
