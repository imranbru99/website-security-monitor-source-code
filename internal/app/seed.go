package app

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/imranbru99/website-security-monitor-source-code/internal/platform"
)

type past struct {
	host          string
	daysAgo, hour int
	minutes       int64
	cause, review string
	public        bool
}

// Seed fills the demo. The websites are fictional and answer from inside the
// process, but the findings are real results of the checks. Only the history
// before today is written directly.
func Seed(a *platform.App, ws, owner int64) error {
	if running == nil || running.world == nil {
		return oops("sample data needs the demo mode")
	}
	w := running.world
	w.Quick(true)
	defer func() { w.Quick(false) }()
	real := time.Now()
	clockNow := real
	s := &service{a: a, p: running.p, world: w, bg: context.Background(), slots: running.slots, busy: map[int64]bool{}, now: func() time.Time { return clockNow }, mail: func(string, string, string) {}}
	db := a.DB
	for mail, name := range map[string]string{"owner": "Olivia Hart", "manager": "Mahin Rahman", "editor": "Elena Ruiz", "viewer": "Victor Kestrel"} {
		if _, err := db.Run("UPDATE users SET name=? WHERE email=?", name, mail+"@demo.test"); err != nil {
			return err
		}
	}
	user := func(m string) int64 { return db.Int("SELECT id FROM users WHERE email=?", m+"@demo.test") }
	if _, err := db.Run("UPDATE workspaces SET name='Oak and Wire Studio' WHERE id=?", ws); err != nil {
		return err
	}
	if _, err := db.Insert("agency", Row{"workspace_id": ws, "name": "Oak and Wire Studio", "logo": "Oak & Wire", "line": "Websites with a care plan. studio@oakandwire.test", "timezone": "Europe/London"}); err != nil {
		return err
	}
	ago := func(days int, hour int) int64 {
		d := real.UTC().AddDate(0, 0, -days)
		return time.Date(d.Year(), d.Month(), d.Day(), hour, 12, 0, 0, time.UTC).Unix()
	}
	cl := map[string]int64{}
	for _, x := range [][5]string{
		{"Marlow Bakery", "Ines Marlow", "ines@marlowbakery.test", "+44 1632 960114", "Orders come in by phone, the site mainly shows opening hours."},
		{"Kestrel Cycles", "Victor Kestrel", "victor@kestrelcycles.test", "+44 1632 960127", "Old shop system. Quote for the rebuild was sent in autumn."},
		{"Harbour Group", "Amara Osei", "amara@harbourdental.test", "+44 1632 960143", "Dental practice and the guest rooms next door."},
		{"Fenwick and Rowe", "Tom Fenwick", "office@fenwickrowe.test", "+44 1632 960158", "Hosting is with their nephew. Ask before changing anything on the server."},
		{"Lindgren Joinery", "Maja Lindgren", "maja@lindgrenjoinery.test", "+44 1632 960162", ""},
		{"Tidewater Café", "Paulo Reis", "paulo@tidewatercafe.test", "+44 1632 960175", "Paulo edits the page himself."},
	} {
		id, err := db.Insert("clients", Row{"workspace_id": ws, "created_by": owner, "created_at": ago(150, 9), "name": x[0], "contact": x[1], "email": x[2], "phone": x[3], "note": x[4]})
		if err != nil {
			return err
		}
		cl[x[0]] = id
	}
	if _, err := db.Insert("client_people", Row{"workspace_id": ws, "client_id": cl["Kestrel Cycles"], "email": "viewer@demo.test"}); err != nil {
		return err
	}
	site := map[string]int64{}
	order := []string{}
	for _, x := range []struct {
		host, name, client, slug string
		base                     float64
	}{
		{"marlowbakery.test", "Marlow Bakery", "Marlow Bakery", "marlow-bakery", 150}, {"kestrelcycles.test", "Kestrel Cycles shop", "Kestrel Cycles", "kestrel-cycles", 430},
		{"harbourdental.test", "Harbour Dental", "Harbour Group", "", 220}, {"northquayrooms.test", "North Quay Rooms", "Harbour Group", "", 250},
		{"fenwickrowe.test", "Fenwick and Rowe", "Fenwick and Rowe", "", 270}, {"lindgrenjoinery.test", "Lindgren Joinery", "Lindgren Joinery", "", 190},
		{"tidewatercafe.test", "Tidewater Café", "Tidewater Café", "", 340}, {"oakandwire.test", "Our own site", "", "oak-and-wire", 100},
	} {
		slug, on := x.slug, 1
		if slug == "" {
			slug, on = platform.Token(8), 0
		}
		id, err := db.Insert("sites", Row{"workspace_id": ws, "client_id": cl[x.client], "name": x.name, "url": "https://" + x.host + "/", "host": x.host, "token": platform.Token(12), "every": 300, "verified_at": ago(120, 10), "proof": "file", "proof_seen": real.Unix(), "next_at": real.Unix() + 3600, "public_slug": slug, "public_on": on, "public_title": x.name, "created_by": owner, "created_at": ago(120, 9)})
		if err != nil {
			return err
		}
		site[x.host], order = id, append(order, x.host)
	}
	s.publishProofs()
	// first as things were when the sites were added, then as they are today
	round := func(scheduled bool, hosts ...string) error {
		var wg sync.WaitGroup
		errs := make([]error, len(hosts))
		for i, h := range hosts {
			wg.Go(func() { errs[i] = s.look(context.Background(), site[h], scheduled, !scheduled) })
		}
		wg.Wait()
		for _, e := range errs {
			if e != nil {
				return e
			}
		}
		return nil
	}
	clockNow = time.Unix(ago(120, 11), 0)
	if err := round(false, order...); err != nil {
		return err
	}
	// problems that turned up at different times
	for code, days := range map[string]int{"tls_old": 74, "caa_missing": 118, "software_old": 61, "software_shown": 61, "cookie": 61, "mixed_media": 33, "dmarc_none": 88, "exposed_file": 1, "cert_expiring": 12, "domain_expiring": 19, "no_redirect": 97, "spf_missing": 52, "dmarc_missing": 52} {
		if _, err := db.Run("UPDATE findings SET first_seen=?,opened_at=? WHERE workspace_id=? AND code=?", ago(days, 6), ago(days, 6), ws, code); err != nil {
			return err
		}
	}
	if _, err := db.Run("UPDATE findings SET last_seen=? WHERE workspace_id=? AND status<>'fixed'", real.Unix()-2300, ws); err != nil {
		return err
	}
	if _, err := db.Run("UPDATE finding_log SET at=(SELECT first_seen FROM findings WHERE id=finding_id)"); err != nil {
		return err
	}
	incidents := []past{
		{"kestrelcycles.test", 9, 14, 47, "The server answered with error 503 (Service Unavailable).", "The shop database ran out of connections during the Saturday sale. We raised the limit and removed an old statistics plugin that kept connections open.\n\nNext step: move the shop to the new server in January.", true},
		{"kestrelcycles.test", 31, 3, 22, "The server answered with error 503 (Service Unavailable).", "", false},
		{"kestrelcycles.test", 58, 20, 95, "The server did not answer in time.", "The hosting company had a network fault. They confirmed it and extended the contract by a week.", true},
		{"tidewatercafe.test", 41, 11, 16, "The server refused the connection.", "", false},
		{"harbourdental.test", 26, 2, 12, "The server did not answer in time.", "Short restart of the server after system updates. We now plan them as maintenance.", true},
		{"fenwickrowe.test", 67, 9, 134, "The domain name could not be found in DNS.", "A DNS record was deleted by mistake while the mail was being moved. It was restored from our copy of the old values.", true},
		{"northquayrooms.test", 80, 17, 9, "The server closed the connection without an answer.", "", false},
	}
	scores := map[string][3]int64{"marlowbakery.test": {74, 90, 0}, "kestrelcycles.test": {71, 67, 0}, "harbourdental.test": {82, 80, 0}, "northquayrooms.test": {88, 100, 0}, "fenwickrowe.test": {76, 70, 0}, "lindgrenjoinery.test": {79, 100, 0}, "tidewatercafe.test": {84, 80, 0}, "oakandwire.test": {96, 100, 0}}
	base := map[string]float64{"marlowbakery.test": 150, "kestrelcycles.test": 430, "harbourdental.test": 220, "northquayrooms.test": 250, "fenwickrowe.test": 270, "lindgrenjoinery.test": 190, "tidewatercafe.test": 340, "oakandwire.test": 100}
	rnd := rand.New(rand.NewPCG(7, 11))
	err := s.tx(func(t *sql.Tx) error {
		for _, h := range order {
			id := site[h]
			if _, err := t.Exec("DELETE FROM days WHERE site_id=?", id); err != nil {
				return err
			}
			for d := 100; d >= 1; d-- {
				down := int64(0)
				for _, p := range incidents {
					if p.host == h && p.daysAgo == d {
						down = p.minutes * 60
					}
				}
				sc := scores[h][0] + (scores[h][1]-scores[h][0])*int64(100-d)/70
				if hi, lo := max(scores[h][0], scores[h][1]), min(scores[h][0], scores[h][1]); sc > hi || sc < lo {
					sc = scores[h][1]
				}
				ms := base[h] * (1 + .12*math.Sin(float64(d)/6) + .14*rnd.Float64())
				if h == "kestrelcycles.test" && d < 12 {
					ms *= 1.5
				}
				if _, err := t.Exec("INSERT INTO days(site_id,day,up_s,down_s,n,ms_sum,score) VALUES(?,?,?,?,288,?,?)", id, dayOf(real.Unix()-int64(d)*86400), 86400-down, down, int64(ms*288), sc); err != nil {
					return err
				}
			}
			// single checks of the last week, in detail for the last day
			sum, n := 0.0, 0
			midnight := real.UTC().Truncate(24 * time.Hour).Unix()
			for at := real.Unix() - 7*86400; at < real.Unix()-15*60; {
				hour := float64(at%86400) / 3600
				ms := base[h] * (.86 + .3*math.Exp(-math.Pow((hour-14)/4.5, 2)) + .16*rnd.Float64())
				if rnd.IntN(60) == 0 {
					ms *= 1.9
				}
				if _, err := t.Exec("INSERT INTO pulses(site_id,at,ok,ms,status) VALUES(?,?,1,?,200)", id, at, int64(ms)); err != nil {
					return err
				}
				if at >= midnight {
					sum, n = sum+ms, n+1
				}
				if at > real.Unix()-26*3600 {
					at += 300
				} else {
					at += 1800
				}
			}
			if _, err := t.Exec("INSERT INTO days(site_id,day,up_s,n,ms_sum) VALUES(?,?,?,?,?)", id, dayOf(real.Unix()), max(real.Unix()-900-midnight, 0), n, int64(sum)); err != nil {
				return err
			}
			if _, err := t.Exec("UPDATE sites SET last_at=?,last_ok=1,last_ms=?,last_status=200 WHERE id=?", real.Unix()-900, int64(base[h]), id); err != nil {
				return err
			}
		}
		for _, p := range incidents {
			at := ago(p.daysAgo, p.hour)
			end := at + p.minutes*60
			res, err := t.Exec("INSERT INTO incidents(workspace_id,site_id,status,cause,started_at,opened_at,acked_at,acked_by,resolved_at,review,review_public) VALUES(?,?,'resolved',?,?,?,?,?,?,?,?)", ws, site[p.host], p.cause, at, at+120, at+120+int64(3+p.daysAgo%9)*60, user("editor"), end, p.review, p.public)
			if err != nil {
				return err
			}
			id, _ := res.LastInsertId()
			for _, l := range []struct {
				at     int64
				who    int64
				kind   string
				text   string
				public int
			}{{at, 0, "check", "First failed check. " + p.cause, 1}, {at + 120, 0, "open", "Incident opened after 3 failed checks in a row.", 0}, {at + 120 + int64(3+p.daysAgo%9)*60, user("editor"), "ack", "Working on it.", 0}, {end, 0, "resolved", "Back to normal after " + span(p.minutes*60) + ".", 1}} {
				if _, err := t.Exec("INSERT INTO incident_log(incident_id,at,user_id,kind,text,public) VALUES(?,?,?,?,?,?)", id, l.at, l.who, l.kind, l.text, l.public); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	month := func(back int) string {
		return time.Date(real.UTC().Year(), real.UTC().Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -back, 0).Format("2006-01")
	}
	for _, x := range []struct {
		client, day, title string
		min                int
	}{
		{"Marlow Bakery", month(1) + "-04", "Updates installed and tested on a copy first", 35}, {"Marlow Bakery", month(1) + "-12", "Security headers added", 25}, {"Marlow Bakery", month(1) + "-20", "Winter opening hours changed on all pages", 15}, {"Marlow Bakery", month(0) + "-02", "Updates installed and tested on a copy first", 30},
		{"Kestrel Cycles", month(1) + "-06", "Backup restored on a test server to prove that it works", 50}, {"Kestrel Cycles", month(1) + "-21", "Payment page checked with two test orders", 20}, {"Kestrel Cycles", month(0) + "-03", "Old statistics plugin removed", 40},
		{"Harbour Group", month(1) + "-09", "Appointment form: spam filter added", 45}, {"Harbour Group", month(0) + "-05", "Updates installed", 30}, {"Lindgren Joinery", month(1) + "-15", "Twelve new photos resized and published", 40}, {"Fenwick and Rowe", month(1) + "-18", "Letter with open points sent to Mr Fenwick", 20},
	} {
		if _, err := db.Insert("work", Row{"workspace_id": ws, "created_by": user("editor"), "created_at": real.Unix() - 86400, "title": x.title, "client": cl[x.client], "day": x.day, "minutes": x.min}); err != nil {
			return err
		}
	}
	// repaired earlier
	for _, x := range []struct {
		host, code, evidence, sev string
		from, to                  int
	}{
		{"marlowbakery.test", "hdr_hsts", "The answer of https://marlowbakery.test/ has no Strict-Transport-Security header.", "medium", 118, 47}, {"marlowbakery.test", "hdr_nosniff", "The answer of https://marlowbakery.test/ has no X-Content-Type-Options: nosniff header.", "low", 118, 47}, {"marlowbakery.test", "spf_missing", "marlowbakery.test receives mail but has no SPF record.", "medium", 118, 44},
		{"kestrelcycles.test", "cert_expiring", "The certificate ends in 6 days.", "high", 49, 45}, {"northquayrooms.test", "dmarc_missing", "_dmarc.northquayrooms.test has no DMARC record.", "medium", 118, 40}, {"lindgrenjoinery.test", "software_old", "The site says it runs PHP 8.0.30; PHP 8.1 and older no longer get security updates.", "medium", 118, 18}, {"tidewatercafe.test", "mixed_active", "Loaded without encryption: http://tidewatercafe.test/menu.js.", "high", 90, 11},
	} {
		sub := ""
		if x.code == "software_old" {
			sub = "PHP"
		}
		id, err := db.Insert("findings", Row{"workspace_id": ws, "site_id": site[x.host], "code": x.code, "subject": sub, "severity": x.sev, "evidence": x.evidence, "status": "fixed", "assignee": user("editor"), "first_seen": ago(x.from, 10), "last_seen": ago(x.to, 7), "opened_at": ago(x.from, 10), "fixed_at": ago(x.to, 15)})
		if err != nil {
			return err
		}
		for _, l := range []Row{{"at": ago(x.from, 10), "kind": "found", "text": "Found by the automatic check."}, {"at": ago(x.to, 15), "kind": "fixed", "text": "The automatic re-test no longer finds it."}} {
			l["finding_id"] = id
			if _, err := db.Insert("finding_log", l); err != nil {
				return err
			}
		}
	}
	for _, x := range []Row{
		{"name": "Studio inbox", "kind": "email", "target": "alerts@oakandwire.test", "level": "high", "quiet_from": "21:00", "quiet_to": "07:00", "gap": 5},
		{"name": "Team chat", "kind": "webhook", "target": "https://hooks.oakandwire.test/alerts", "secret": a.Seal("whsec_" + platform.Token(20)), "level": "critical", "gap": 2},
		{"name": "Night phone", "kind": "email", "target": "oncall@oakandwire.test", "level": "down", "gap": 1},
	} {
		x["workspace_id"], x["created_at"] = ws, ago(110, 9)
		if _, err := db.Insert("channels", x); err != nil {
			return err
		}
	}
	// what changed on the sites since yesterday, seen by the real checks
	w.Change()
	w.Restart()
	clockNow = real.Add(-38 * time.Minute)
	if err := round(false, order...); err != nil {
		return err
	}
	for i := range 4 { // the shop goes down while the demo starts
		clockNow = real.Add(time.Duration(-14+i) * time.Minute)
		if err := round(true, "kestrelcycles.test"); err != nil {
			return err
		}
	}
	clockNow = real
	fid := func(host, code string) int64 {
		return db.Int("SELECT id FROM findings WHERE site_id=? AND code=? ORDER BY id LIMIT 1", site[host], code)
	}
	for _, x := range []struct {
		host, code, who string
	}{{"fenwickrowe.test", "exposed_file", "editor"}, {"harbourdental.test", "cert_expiring", "editor"}, {"tidewatercafe.test", "page_changed", "manager"}, {"kestrelcycles.test", "software_old", "manager"}, {"fenwickrowe.test", "tls_old", "editor"}, {"harbourdental.test", "spf_missing", "manager"}} {
		if err := s.update("findings", fid(x.host, x.code), Row{"assignee": user(x.who)}); err != nil {
			return err
		}
	}
	for _, x := range []struct {
		host, code, who, text string
		min                   int64
		internal              bool
	}{
		{"fenwickrowe.test", "exposed_file", "editor", "Called the nephew. He moves the file tonight, and I asked for a list of all passwords that were in it.", 420, true},
		{"fenwickrowe.test", "exposed_file", "manager", "Please send Mr Fenwick a short note as well, so that it does not come from the family first.", 300, true},
		{"kestrelcycles.test", "software_old", "viewer", "Is this the update you mentioned in the quote? Can we do it before the spring season?", 2900, false},
		{"kestrelcycles.test", "software_old", "manager", "Yes. The new version is part of the move to the new server. I suggest the second week of January.", 2700, false},
		{"harbourdental.test", "cert_expiring", "editor", "The renewal stopped after the server move, port 80 is closed. Waiting for the hosting company.", 180, false},
	} {
		if _, err := db.Insert("finding_log", Row{"finding_id": fid(x.host, x.code), "at": real.Unix() - x.min*60, "user_id": user(x.who), "kind": "comment", "text": x.text, "internal": x.internal}); err != nil {
			return err
		}
	}
	until := real.AddDate(0, 2, 0).Format("2006-01-02")
	why := "The old shop system breaks with a strict policy. It will be part of the rebuild."
	if err := s.update("findings", fid("kestrelcycles.test", "hdr_csp"), Row{"status": "accepted", "reason": why, "accepted_until": until, "accepted_by": user("manager")}); err != nil {
		return err
	}
	if err := s.findingNote(fid("kestrelcycles.test", "hdr_csp"), user("manager"), "accepted", "Risk accepted until "+until+": "+why, false); err != nil {
		return err
	}
	if err := s.rescore(site["kestrelcycles.test"], ws); err != nil {
		return err
	}
	inc := db.Int("SELECT id FROM incidents WHERE site_id=? AND status<>'resolved'", site["kestrelcycles.test"])
	if inc > 0 {
		at := real.Unix() - 7*60
		if err := s.update("incidents", inc, Row{"status": "acknowledged", "acked_at": at, "acked_by": user("editor")}); err != nil {
			return err
		}
		for _, l := range []Row{{"at": at, "user_id": user("editor"), "kind": "ack", "text": "Working on it."}, {"at": at + 150, "user_id": user("editor"), "kind": "note", "text": "The web server runs, but the shop cannot reach its database. Opened a ticket with the hosting company.", "internal": 1}, {"at": at + 260, "user_id": user("editor"), "kind": "note", "text": "The shop is not available at the moment. We are working with the hosting company and expect it back within the hour.", "public": 1}} {
			l["incident_id"] = inc
			if _, err := db.Insert("incident_log", l); err != nil {
				return err
			}
		}
	}
	tomorrow := real.UTC().AddDate(0, 0, 1)
	start := time.Date(tomorrow.Year(), tomorrow.Month(), tomorrow.Day(), 21, 0, 0, 0, time.UTC).Unix()
	for _, m := range []Row{{"site_id": site["marlowbakery.test"], "title": "System updates and a short restart", "starts": start, "ends": start + 3600, "public": 1}, {"site_id": site["harbourdental.test"], "title": "Move of the appointment form", "starts": start + 3*86400, "ends": start + 3*86400 + 5400, "public": 0}, {"site_id": site["harbourdental.test"], "title": "Server updates", "starts": ago(12, 21), "ends": ago(12, 22), "public": 1}} {
		m["workspace_id"], m["created_by"], m["created_at"] = ws, user("editor"), real.Unix()-7200
		if _, err := db.Insert("maintenance", m); err != nil {
			return err
		}
	}
	for name, id := range cl {
		if name == "Tidewater Café" {
			continue // one is left to try
		}
		rep, err := s.makeReport(ws, id, month(1))
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if name == "Marlow Bakery" || name == "Kestrel Cycles" {
			intro := "A quiet month. The missing mail protection and two headers are in place now, and the site was reachable all the time. For December we suggest tightening the DMARC rule."
			if name == "Kestrel Cycles" {
				intro = "The shop software is the main open point. We propose the move to the new server for the second week of January, so that everything is ready before the season."
			}
			if err := s.update("reports", rep, Row{"status": "shared", "shared_at": real.Unix() - 20*86400, "link_on": 1, "intro": intro}); err != nil {
				return err
			}
		}
	}
	// a site that still waits for its proof
	petal, err := db.Insert("sites", Row{"workspace_id": ws, "client_id": 0, "name": "Petal and Post", "url": "https://petalandpost.test/", "host": "petalandpost.test", "token": platform.Token(12), "every": 300, "public_slug": platform.Token(8), "created_by": user("editor"), "created_at": real.Unix() - 1800})
	if err != nil {
		return err
	}
	site["petalandpost.test"] = petal
	s.publishProofs()
	if err := s.look(context.Background(), petal, false, false); err != nil {
		return err
	}
	for h, ms := range base {
		if _, err := db.Run("UPDATE sites SET last_ms=? WHERE id=?", int64(ms), site[h]); err != nil {
			return err
		}
	}
	if err := s.update("sites", petal, Row{"last_ms": 138}); err != nil {
		return err
	}
	// spread the checks so that something happens every few seconds
	i := int64(0)
	for _, h := range order {
		i++
		if _, err := db.Run("UPDATE sites SET next_at=?,next_scan=? WHERE id=?", real.Unix()+20+i*35, real.Unix()+scanEvery+i*600, site[h]); err != nil {
			return err
		}
	}
	return nil
}
