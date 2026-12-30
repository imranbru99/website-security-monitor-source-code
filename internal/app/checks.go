package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/imranbru99/website-security-monitor-source-code/internal/probe"
)

var hostRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

const (
	scanEvery  = 12 * 3600
	proofGrace = 14 * 86400
	goodAgain  = 2       // good checks in a row that end an incident
	reopen     = 10 * 60 // a new outage this soon continues the old incident
)

// interval is the time between two checks: the wish of the site, but not faster than the plan.
func (s *service) interval(site, ws Row) int64 {
	return max(site.I("every"), s.a.PlanOf(ws).Limits["interval"], 60)
}

// tick starts the checks that are due.
func (s *service) tick() {
	now := s.now().Unix()
	due, err := s.a.DB.All("SELECT s.* FROM sites s JOIN workspaces w ON w.id=s.workspace_id WHERE s.verified_at>0 AND s.paused=0 AND s.next_at<=? AND w.status='active' ORDER BY s.next_at LIMIT 200", now)
	if err != nil {
		s.fault("due sites", err)
		return
	}
	for _, site := range due {
		ws, _ := s.a.DB.One("SELECT * FROM workspaces WHERE id=?", site.I("workspace_id"))
		every := s.interval(site, ws)
		if s.beyondPlan(ws, site.I("id")) {
			_, _ = s.a.DB.Run("UPDATE sites SET next_at=? WHERE id=?", now+3600, site.I("id"))
			continue
		}
		// claim the slot first, so that a slow answer never leads to a second check
		n, err := s.a.DB.Changed("UPDATE sites SET next_at=? WHERE id=? AND next_at=?", now+every, site.I("id"), site.I("next_at"))
		if err != nil || n == 0 {
			continue
		}
		scan := site.I("next_scan") <= now
		s.start(site.I("id"), true, scan)
	}
}

// beyondPlan reports sites that no longer fit the plan. The oldest ones keep running.
func (s *service) beyondPlan(ws Row, id int64) bool {
	lim, ok := s.a.PlanOf(ws).Limits["sites"]
	return ok && lim >= 0 && s.a.DB.Int("SELECT COUNT(*) FROM sites WHERE workspace_id=? AND id<?", ws.I("id"), id) >= lim
}

// start looks at a site in the background unless that is already happening.
func (s *service) start(id int64, scheduled, scan bool) bool {
	s.mu.Lock()
	if s.busy[id] {
		s.mu.Unlock()
		return false
	}
	s.busy[id] = true
	s.mu.Unlock()
	go func() {
		defer func() {
			s.mu.Lock()
			delete(s.busy, id)
			s.mu.Unlock()
		}()
		select {
		case s.slots <- struct{}{}:
		case <-s.bg.Done():
			return
		}
		defer func() { <-s.slots }()
		c, cancel := context.WithTimeout(s.bg, 3*time.Minute)
		defer cancel()
		s.fault("check", s.look(c, id, scheduled, scan))
	}()
	return true
}

func (s *service) isBusy(id int64) bool { s.mu.Lock(); defer s.mu.Unlock(); return s.busy[id] }

// look checks a site once. Only scheduled checks count for uptime and incidents.
func (s *service) look(c context.Context, id int64, scheduled, scan bool) error {
	site, err := s.a.DB.One("SELECT * FROM sites WHERE id=?", id)
	if err != nil || site == nil {
		return err
	}
	home := s.p.Home(c, site.S("url"))
	if c.Err() != nil {
		return nil // shutting down says nothing about the site
	}
	ok, why := home.Works(site.S("must_contain"))
	if err := s.record(site, home, ok, why, scheduled); err != nil {
		return err
	}
	if site.I("verified_at") > 0 {
		if ok {
			if err := s.content(site, home); err != nil {
				return err
			}
		}
		if scan {
			if err := s.inspect(c, site, home); err != nil {
				return err
			}
		}
	}
	s.live(site.I("workspace_id"), "site")
	return nil
}

type entry struct {
	id       int64
	started  int64
	reopened bool
}

// record stores the result of a request and opens or closes the incident.
func (s *service) record(site Row, home probe.Page, ok bool, why string, scheduled bool) error {
	now, id, ms := s.now().Unix(), site.I("id"), home.Took.Milliseconds()
	yes := 0
	if ok {
		yes = 1
	}
	var opened, closed *entry
	err := s.tx(func(t *sql.Tx) error {
		if !scheduled {
			_, err := t.Exec("UPDATE sites SET last_ms=?,last_status=?,last_error=?,last_ok=CASE WHEN verified_at=0 OR last_at=0 THEN ? ELSE last_ok END,last_at=CASE WHEN verified_at=0 OR last_at=0 THEN ? ELSE last_at END WHERE id=?", ms, home.Status, why, yes, now, id)
			if err == nil {
				word := "Checked by hand: " + why
				if ok {
					word = fmt.Sprintf("Checked by hand: the site answered in %d ms.", ms)
				}
				_, err = t.Exec("INSERT INTO incident_log(incident_id,at,kind,text) SELECT id,?,'check',? FROM incidents WHERE site_id=? AND status<>'resolved'", now, word, id)
			}
			return err
		}
		var lastAt, lastOK, fails, oks, after, every, since, maint int64
		if err := t.QueryRow("SELECT last_at,last_ok,fails,oks,fail_after,every,failing_since,(SELECT COUNT(*) FROM maintenance WHERE site_id=sites.id AND starts<=?1 AND ends>?1) FROM sites WHERE id=?2", now, id).Scan(&lastAt, &lastOK, &fails, &oks, &after, &every, &since, &maint); err != nil {
			if err == sql.ErrNoRows {
				return errGone
			}
			return err
		}
		if _, err := t.Exec("INSERT INTO pulses(site_id,at,ok,ms,status,error,maint) VALUES(?,?,?,?,?,?,?)", id, now, yes, ms, home.Status, why, min(maint, 1)); err != nil {
			return err
		}
		// the time since the last check belongs to what that check saw; long gaps are unknown
		up, down := int64(0), int64(0)
		if gap := now - lastAt; lastAt > 0 && maint == 0 && gap > 0 {
			gap = min(gap, 2*max(every, 900))
			if lastOK == 1 {
				up = gap
			} else {
				down = gap
			}
		}
		n := yes
		if maint > 0 {
			n = 0
		}
		if _, err := t.Exec("INSERT INTO days(site_id,day,up_s,down_s,n,ms_sum) VALUES(?,?,?,?,?,?) ON CONFLICT(site_id,day) DO UPDATE SET up_s=up_s+excluded.up_s,down_s=down_s+excluded.down_s,n=n+excluded.n,ms_sum=ms_sum+excluded.ms_sum", id, dayOf(now), up, down, n, int64(n)*ms); err != nil {
			return err
		}
		next := int64(0)
		switch {
		case ok:
			fails, oks, since = 0, oks+1, 0
		case maint == 0:
			if fails == 0 {
				since = now
			}
			fails, oks = fails+1, 0
			next = now + min(every, 60) // look again soon: is it only a hiccup?
		}
		if _, err := t.Exec("UPDATE sites SET last_at=?,last_ok=?,last_ms=?,last_status=?,last_error=?,fails=?,oks=?,failing_since=?,next_at=CASE WHEN ?>0 THEN MIN(next_at,?) ELSE next_at END WHERE id=?", now, yes, ms, home.Status, why, fails, oks, since, next, next, id); err != nil {
			return err
		}
		var err error
		if !ok && maint == 0 {
			opened, err = s.open(t, site, why, since, now, fails >= after)
		} else if ok {
			closed, err = s.close(t, id, now, oks >= goodAgain, ms)
		}
		return err
	})
	if err == errGone {
		return nil
	}
	if err != nil {
		return err
	}
	name := site.S("name")
	if opened != nil {
		link := fmt.Sprintf("/app/incidents/%d", opened.id)
		s.tell(site, name+" is down", link)
		s.alert(site, "incident", fmt.Sprintf("incident-%d-open-%d", opened.id, now), name+" is down", why+" First seen at "+clock(opened.started)+".", link, true)
	}
	if closed != nil {
		link := fmt.Sprintf("/app/incidents/%d", closed.id)
		text := "The site answers again after " + span(now-closed.started) + "."
		s.tell(site, name+" is back", link)
		s.alert(site, "recovery", fmt.Sprintf("incident-%d-closed-%d", closed.id, now), name+" is back", text, link, true)
	}
	if opened != nil || closed != nil || !ok {
		s.live(site.I("workspace_id"), "incident")
	}
	return nil
}

// open adds to the running incident or starts one when the site failed often enough.
func (s *service) open(t *sql.Tx, site Row, why string, since, now int64, enough bool) (*entry, error) {
	id := site.I("id")
	var inc, started, resolved int64
	var status, cause string
	err := t.QueryRow("SELECT id,started_at,status,resolved_at,cause FROM incidents WHERE site_id=? ORDER BY started_at DESC LIMIT 1", id).Scan(&inc, &started, &status, &resolved, &cause)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	switch {
	case inc > 0 && status != "resolved":
		if cause != why { // repeated failures are not listed one by one
			if _, err := t.Exec("UPDATE incidents SET cause=? WHERE id=?", why, inc); err != nil {
				return nil, err
			}
			_, err := t.Exec("INSERT INTO incident_log(incident_id,at,kind,text) VALUES(?,?,'check',?)", inc, now, why)
			return nil, err
		}
		return nil, nil
	case !enough:
		return nil, nil
	case inc > 0 && now-resolved < reopen:
		if _, err := t.Exec("UPDATE incidents SET status='open',resolved_at=0,acked_at=0,acked_by=0,cause=? WHERE id=?", why, inc); err != nil {
			return nil, err
		}
		_, err := t.Exec("INSERT INTO incident_log(incident_id,at,kind,text,public) VALUES(?,?,'open',?,1)", inc, now, "Down again shortly after the recovery. "+why)
		return &entry{inc, started, true}, err
	}
	res, err := t.Exec("INSERT INTO incidents(workspace_id,site_id,cause,started_at,opened_at) VALUES(?,?,?,?,?)", site.I("workspace_id"), id, why, since, now)
	if err != nil {
		return nil, err
	}
	inc, _ = res.LastInsertId()
	if _, err := t.Exec("INSERT INTO incident_log(incident_id,at,kind,text,public) VALUES(?,?,'check',?,1)", inc, since, "First failed check. "+why); err != nil {
		return nil, err
	}
	_, err = t.Exec("INSERT INTO incident_log(incident_id,at,kind,text) VALUES(?,?,'open',?)", inc, now, fmt.Sprintf("Incident opened after %d failed checks in a row.", site.I("fail_after")))
	return &entry{inc, since, false}, err
}

func (s *service) close(t *sql.Tx, site, now int64, enough bool, ms int64) (*entry, error) {
	var inc, started, oks int64
	err := t.QueryRow("SELECT i.id,i.started_at,s.oks FROM incidents i JOIN sites s ON s.id=i.site_id WHERE i.site_id=? AND i.status<>'resolved'", site).Scan(&inc, &started, &oks)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !enough {
		_, err := t.Exec("INSERT INTO incident_log(incident_id,at,kind,text) VALUES(?,?,'check',?)", inc, now, fmt.Sprintf("The site answered in %d ms. One more good check ends the incident.", ms))
		return nil, err
	}
	if _, err := t.Exec("UPDATE incidents SET status='resolved',resolved_at=? WHERE id=?", now, inc); err != nil {
		return nil, err
	}
	_, err = t.Exec("INSERT INTO incident_log(incident_id,at,kind,text,public) VALUES(?,?,'resolved',?,1)", inc, now, "Back to normal after "+span(now-started)+".")
	return &entry{inc, started, false}, err
}

// content compares the text of the page and the hosts of its scripts with what is known.
func (s *service) content(site Row, home probe.Page) error {
	id, ws, now := site.I("id"), site.I("workspace_id"), s.now().Unix()
	title, lines := probe.Title(home.Body), probe.Lines(home.Body)
	hash := probe.Fingerprint(title, lines)
	found, done := []probe.Finding{}, map[string]bool{"page_changed": true, "script_new": true}
	text := strings.Join(lines, "\n")
	base := site.S("base_hash")
	bad := probe.Defaced(title, lines)
	if site.S("watch") == "off" {
		base = ""
	}
	switch {
	case bad != "":
		found = append(found, probe.Finding{Code: "page_changed", Evidence: "The page contains the words “" + bad + "”, which vandals leave behind.", Severity: "critical"})
		if site.S("now_hash") != hash {
			if err := s.note(ws, id, now, "page", "", "The page carries the marks of vandals", editsJSON(site.S("base_text"), lines), "open"); err != nil {
				return err
			}
		}
		_, err := s.a.DB.Run("UPDATE sites SET now_hash=?,now_title=?,now_text=?,changed_at=CASE WHEN now_hash=? THEN changed_at ELSE ? END WHERE id=?", hash, title, text, hash, now, id)
		if err != nil {
			return err
		}
	case base == "":
		if _, err := s.a.DB.Run("UPDATE sites SET base_hash=?,base_text=?,page_title=?,now_hash=?,now_title=?,now_text=? WHERE id=?", hash, text, title, hash, title, text, id); err != nil {
			return err
		}
	case base == hash:
		if site.S("now_hash") != hash {
			if _, err := s.a.DB.Run("UPDATE sites SET now_hash=?,now_title=?,now_text=? WHERE id=?", hash, title, text, id); err != nil {
				return err
			}
			if err := s.note(ws, id, now, "page", "", "The page is back to its known text", "", "noted"); err != nil {
				return err
			}
		}
	default:
		_, part := probe.Diff(strings.Split(site.S("base_text"), "\n"), lines)
		big := part >= .4 || title != site.S("page_title") && part >= .2 || site.S("watch") == "every"
		percent := int(math.Round(part * 100))
		if site.S("now_hash") != hash {
			label, status := fmt.Sprintf("Small change: about %d%% of the text", percent), "noted"
			if big {
				label, status = fmt.Sprintf("Large change: about %d%% of the text", percent), "open"
			}
			// pages that differ on every visit would fill the list
			if big || s.a.DB.Int("SELECT COUNT(*) FROM changes WHERE site_id=? AND kind='page' AND at>?", id, now-3600) == 0 {
				if err := s.note(ws, id, now, "page", "", label, editsJSON(site.S("base_text"), lines), status); err != nil {
					return err
				}
			}
			if _, err := s.a.DB.Run("UPDATE sites SET now_hash=?,now_title=?,now_text=?,changed_at=? WHERE id=?", hash, title, text, now, id); err != nil {
				return err
			}
		}
		if big {
			ev := fmt.Sprintf("About %d%% of the text differs from the known version.", percent)
			if title != site.S("page_title") {
				ev += " The title changed from “" + site.S("page_title") + "” to “" + title + "”."
			}
			found = append(found, probe.Finding{Code: "page_changed", Evidence: ev})
		} else if _, err := s.a.DB.Run("UPDATE sites SET base_hash=?,base_text=?,page_title=? WHERE id=?", hash, text, title, id); err != nil {
			return err
		}
	}
	known, err := s.a.DB.All("SELECT * FROM scripts WHERE site_id=?", id)
	if err != nil {
		return err
	}
	// what the first inspection sees is the starting point and is listed for review
	first := site.I("scanned_at") == 0
	for _, h := range probe.Outside(home) {
		i := slices.IndexFunc(known, func(r Row) bool { return r.S("host") == h })
		if i < 0 {
			k := 0
			if first {
				k = 1
			}
			if _, err := s.a.DB.Run("INSERT OR IGNORE INTO scripts(site_id,host,known,first_seen,last_seen) VALUES(?,?,?,?,?)", id, h, k, now, now); err != nil {
				return err
			}
			if !first {
				if err := s.note(ws, id, now, "script", h, "A script or frame from "+h+" appeared", "", "open"); err != nil {
					return err
				}
			}
		} else if _, err := s.a.DB.Run("UPDATE scripts SET last_seen=? WHERE site_id=? AND host=?", now, id, h); err != nil {
			return err
		}
		if i < 0 && !first || i >= 0 && known[i].I("known") == 0 {
			found = append(found, probe.Finding{Code: "script_new", Subject: h, Evidence: "The home page loads code from " + h + ". It was not there at the earlier checks."})
		}
	}
	return s.sync(site, found, done)
}

func (s *service) note(ws, site, at int64, kind, subject, title, detail, status string) error {
	_, err := s.a.DB.Insert("changes", Row{"workspace_id": ws, "site_id": site, "at": at, "kind": kind, "subject": subject, "title": title, "detail": detail, "status": status})
	return err
}

// editsJSON keeps the changed lines with a little context.
func editsJSON(old string, lines []string) string {
	all, _ := probe.Diff(strings.Split(old, "\n"), lines)
	keep := []probe.Edit{}
	for i, e := range all {
		near := e.Kind != " " || i > 0 && all[i-1].Kind != " " || i+1 < len(all) && all[i+1].Kind != " "
		if near && len(keep) < 120 {
			keep = append(keep, e)
		}
	}
	b, _ := json.Marshal(keep)
	return string(b)
}

var dnsNames = map[string]string{"A": "web server address", "NS": "name servers", "MX": "mail servers", "SPF": "SPF record", "DMARC": "DMARC record", "CAA": "CAA record"}

// inspect runs the slower checks and updates the findings.
func (s *service) inspect(c context.Context, site Row, home probe.Page) error {
	id, ws, now := site.I("id"), site.I("workspace_id"), s.now().Unix()
	how, proven := s.p.Prove(c, site.S("url"), site.S("token"))
	domain := site.S("domain")
	scan := s.p.Inspect(c, site.S("url"), domain, home)
	if c.Err() != nil {
		return nil
	}
	set := Row{"scanned_at": now, "next_scan": now + scanEvery, "notes": strings.Join(scan.Notes, "\n"), "domain_note": scan.DomainNote}
	reachable, _ := home.Works("")
	scan.Done["proof_missing"] = proven || reachable
	if proven {
		set["proof"], set["proof_seen"] = how, now
	} else if reachable { // an outage says nothing about the proof
		scan.Findings = append(scan.Findings, probe.Finding{Code: "proof_missing", Evidence: "Neither the DNS record nor the file nor the tag was found."})
		if at := s.a.DB.Int("SELECT opened_at FROM findings WHERE site_id=? AND code='proof_missing' AND status<>'fixed'", id); at > 0 && now-at > proofGrace {
			set["verified_at"] = 0
			s.tell(site, "Checks of "+site.S("name")+" stopped: the proof of control is missing", fmt.Sprintf("/app/sites/%d", id))
		}
	}
	if scan.Cert != nil {
		set["cert_until"], set["cert_issuer"], set["cert_proto"] = scan.Cert.Until.Unix(), scan.Cert.Issuer, scan.Cert.Protocol
	}
	if !scan.DomainEnds.IsZero() {
		set["domain"], set["domain_until"] = scan.Domain, scan.DomainEnds.Unix()
	} else if t, err := time.Parse("2006-01-02", site.S("domain_manual")); err == nil {
		set["domain_until"] = t.Unix()
		scan.Done["domain_expiring"] = true
		if f := probe.DomainFinding(scan.Domain, t, s.now()); f != nil {
			scan.Findings = append(scan.Findings, *f)
		}
	}
	base, seen := map[string][]string{}, map[string][]string{}
	_ = json.Unmarshal([]byte(site.S("dns")), &base)
	_ = json.Unmarshal([]byte(site.S("dns_now")), &seen)
	scan.Done["dns_changed"] = true
	for k := range dnsNames {
		cur, ok := scan.DNS[k]
		if !ok { // not readable today: keep what is known and close nothing
			delete(scan.Done, "dns_changed")
			continue
		}
		old, had := base[k]
		switch {
		case !had, slices.Equal(old, cur):
			base[k] = cur
		case len(old) == 0 && k != "MX", k == "CAA", k == "A" && slices.ContainsFunc(cur, func(v string) bool { return slices.Contains(old, v) }):
			base[k] = cur // a protection was added, or one of several addresses rotated
			if len(old) == 0 {
				if err := s.note(ws, id, now, "dns", k, "The "+dnsNames[k]+" was added", dnsJSON(old, cur), "noted"); err != nil {
					return err
				}
			}
		default:
			sev := "high"
			if k == "A" || k == "SPF" || k == "DMARC" {
				sev = "medium"
			}
			scan.Findings = append(scan.Findings, probe.Finding{Code: "dns_changed", Subject: k, Severity: sev, Evidence: "The " + dnsNames[k] + " changed from " + listOr(old) + " to " + listOr(cur) + "."})
			if !slices.Equal(seen[k], cur) {
				if err := s.note(ws, id, now, "dns", k, "The "+dnsNames[k]+" changed", dnsJSON(old, cur), "open"); err != nil {
					return err
				}
			}
		}
		seen[k] = cur
	}
	b1, _ := json.Marshal(base)
	b2, _ := json.Marshal(seen)
	set["dns"], set["dns_now"] = string(b1), string(b2)
	if err := s.update("sites", id, set); err != nil {
		return err
	}
	return s.sync(site, scan.Findings, scan.Done)
}

func dnsJSON(old, cur []string) string {
	e := []probe.Edit{}
	for _, v := range old {
		if !slices.Contains(cur, v) {
			e = append(e, probe.Edit{Kind: "-", Text: v})
		}
	}
	for _, v := range cur {
		if !slices.Contains(old, v) {
			e = append(e, probe.Edit{Kind: "+", Text: v})
		}
	}
	b, _ := json.Marshal(e)
	return string(b)
}

func listOr(v []string) string {
	if len(v) == 0 {
		return "nothing"
	}
	return strings.Join(v, ", ")
}

// update changes columns whose names come from code.
func (s *service) update(table string, id int64, r Row) error {
	sets, args := []string{}, []any{}
	for k, v := range r {
		sets, args = append(sets, k+"=?"), append(args, v)
	}
	_, err := s.a.DB.Run("UPDATE "+table+" SET "+strings.Join(sets, ",")+" WHERE id=?", append(args, id)...)
	return err
}

// sync brings the stored findings in line with what was seen. A finding is
// closed only when its check was completed and saw nothing.
func (s *service) sync(site Row, found []probe.Finding, done map[string]bool) error {
	id, ws, now := site.I("id"), site.I("workspace_id"), s.now().Unix()
	fresh := []Row{}
	changed := false
	err := s.tx(func(t *sql.Tx) error {
		rows, err := t.Query("SELECT id,code,subject,status,accepted_until FROM findings WHERE site_id=?", id)
		if err != nil {
			return err
		}
		type old struct {
			id                    int64
			code, subject, status string
			until                 string
			seen                  bool
		}
		have := []*old{}
		for rows.Next() {
			o := &old{}
			if err := rows.Scan(&o.id, &o.code, &o.subject, &o.status, &o.until); err != nil {
				_ = rows.Close()
				return err
			}
			have = append(have, o)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		log := func(id int64, kind, text string) error {
			_, err := t.Exec("INSERT INTO finding_log(finding_id,at,kind,text) VALUES(?,?,?,?)", id, now, kind, text)
			return err
		}
		for _, f := range found {
			if f.Severity == "" {
				f.Severity = catalogue[f.Code].Severity
			}
			i := slices.IndexFunc(have, func(o *old) bool { return o.code == f.Code && o.subject == f.Subject })
			if i < 0 {
				res, err := t.Exec("INSERT INTO findings(workspace_id,site_id,code,subject,severity,evidence,first_seen,last_seen,opened_at) VALUES(?,?,?,?,?,?,?,?,?)", ws, id, f.Code, f.Subject, f.Severity, f.Evidence, now, now, now)
				if err != nil {
					return err
				}
				n, _ := res.LastInsertId()
				if err := log(n, "found", "Found by the automatic check."); err != nil {
					return err
				}
				fresh, changed = append(fresh, Row{"id": n, "code": f.Code, "severity": f.Severity, "evidence": f.Evidence}), true
				continue
			}
			o := have[i]
			o.seen = true
			if _, err := t.Exec("UPDATE findings SET severity=?,evidence=?,last_seen=? WHERE id=?", f.Severity, f.Evidence, now, o.id); err != nil {
				return err
			}
			word := ""
			if o.status == "fixed" {
				word = "Found again after it had been fixed."
			} else if o.status == "accepted" && o.until < dayOf(now) {
				word = "The accepted period is over. The finding is open again."
			}
			if word != "" {
				if _, err := t.Exec("UPDATE findings SET status='open',opened_at=?,fixed_at=0,reason='',accepted_until='' WHERE id=?", now, o.id); err != nil {
					return err
				}
				if err := log(o.id, "back", word); err != nil {
					return err
				}
				fresh, changed = append(fresh, Row{"id": o.id, "code": f.Code, "severity": f.Severity, "evidence": f.Evidence}), true
			}
		}
		for _, o := range have {
			if o.seen || o.status == "fixed" || !done[o.code] {
				continue
			}
			if _, err := t.Exec("UPDATE findings SET status='fixed',fixed_at=? WHERE id=?", now, o.id); err != nil {
				return err
			}
			if err := log(o.id, "fixed", "The automatic re-test no longer finds it."); err != nil {
				return err
			}
			changed = true
		}
		return s.score(t, id, now)
	})
	if err != nil {
		return err
	}
	if changed {
		s.live(ws, "finding")
	}
	// a first inspection is announced as one message, not as a dozen
	first, name := site.I("scanned_at") == 0, site.S("name")
	bad := 0
	for _, f := range fresh {
		sev := f.S("severity")
		if sev != "critical" && sev != "high" {
			continue
		}
		bad++
		if !first {
			link := fmt.Sprintf("/app/findings/%d", f.I("id"))
			title := catalogue[f.S("code")].Title
			s.tell(site, name+": "+title, link)
			s.alert(site, sev, fmt.Sprintf("finding-%d-%d", f.I("id"), now), name+": "+title, f.S("evidence"), link, false)
		}
	}
	if first && len(fresh) > 0 && done["hdr_csp"] {
		link := fmt.Sprintf("/app/sites/%d", id)
		s.tell(site, fmt.Sprintf("First inspection of %s: %s, %d of them pressing", name, count(len(fresh), "finding"), bad), link)
		if bad > 0 {
			s.alert(site, "high", fmt.Sprintf("first-%d", id), "First inspection of "+name, fmt.Sprintf("%s, %d of them pressing.", count(len(fresh), "finding"), bad), link, false)
		}
	}
	return nil
}

func count(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// score stores the present score with the site and with the day.
func (s *service) score(t *sql.Tx, id, now int64) error {
	rows, err := t.Query("SELECT code,severity,status FROM findings WHERE site_id=? AND status<>'fixed'", id)
	if err != nil {
		return err
	}
	fs := []Row{}
	for rows.Next() {
		var c, v, st string
		if err := rows.Scan(&c, &v, &st); err != nil {
			_ = rows.Close()
			return err
		}
		fs = append(fs, Row{"code": c, "severity": v, "status": st})
	}
	if err := rows.Close(); err != nil {
		return err
	}
	n, _ := Score(fs)
	if _, err := t.Exec("UPDATE sites SET score=? WHERE id=?", n, id); err != nil {
		return err
	}
	_, err = t.Exec("INSERT INTO days(site_id,day,score) VALUES(?,?,?) ON CONFLICT(site_id,day) DO UPDATE SET score=excluded.score", id, dayOf(now), n)
	return err
}

// tidy removes single checks that are no longer shown and prepares reports.
func (s *service) tidy() {
	now := s.now()
	_, err := s.a.DB.Run("DELETE FROM pulses WHERE at<?", now.Unix()-8*86400)
	s.fault("tidy", err)
	_, err = s.a.DB.Run("DELETE FROM days WHERE day<?", now.AddDate(0, -13, 0).UTC().Format("2006-01-02"))
	s.fault("tidy", err)
	_, err = s.a.DB.Run("DELETE FROM alerts WHERE created_at<? AND status NOT IN('queued','sending')", now.Unix()-60*86400)
	s.fault("tidy", err)
	s.draftReports()
}

func dayOf(unix int64) string { return time.Unix(unix, 0).UTC().Format("2006-01-02") }
func clock(unix int64) string { return time.Unix(unix, 0).UTC().Format("15:04 UTC on 2 January") }

// span writes a length of time in words.
func span(sec int64) string {
	switch {
	case sec < 60:
		return "less than a minute"
	case sec < 7200:
		if sec < 120 {
			return "1 minute"
		}
		return fmt.Sprintf("%d minutes", sec/60)
	case sec < 2*86400:
		return fmt.Sprintf("%d h %02d min", sec/3600, sec%3600/60)
	}
	return fmt.Sprintf("%d days", sec/86400)
}
