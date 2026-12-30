package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imranbru99/website-security-monitor-source-code/internal/platform"
	"github.com/imranbru99/website-security-monitor-source-code/internal/probe"
	"github.com/imranbru99/website-security-monitor-source-code/web"
)

// fresh returns a service with an empty workspace and a clock the test controls.
func fresh(t *testing.T) (*service, *time.Time, int64) {
	t.Helper()
	bg, stop := context.WithCancel(context.Background())
	stop() // the timers of Setup must not run during a test
	dir := t.TempDir()
	a, err := platform.New(platform.Config{DataDir: dir, BaseURL: "http://127.0.0.1", Secret: strings.Repeat("k", 32), Demo: true}, Brand, web.FS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.DB.Close() })
	if err := Setup(bg, a); err != nil {
		t.Fatal(err)
	}
	s := running
	s.bg = context.Background()
	s.world.Quick(true)
	at := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return at }
	u, err := a.CreateUser("Test Owner", "test@example.test", "long-enough-pass", "user")
	if err != nil {
		t.Fatal(err)
	}
	ws, err := a.CreateWorkspace("Test", u)
	if err != nil {
		t.Fatal(err)
	}
	return s, &at, ws
}

func newSite(t *testing.T, s *service, ws, client int64, host string) Row {
	t.Helper()
	id, err := s.a.DB.Insert("sites", Row{"workspace_id": ws, "client_id": client, "name": host, "url": "https://" + host + "/", "host": host, "token": platform.Token(8), "every": 300, "fail_after": 3, "verified_at": 1, "public_slug": platform.Token(8), "created_at": 1})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := s.a.DB.One("SELECT * FROM sites WHERE id=?", id)
	return r
}

func TestScore(t *testing.T) {
	f := func(sev, status string) Row { return Row{"severity": sev, "status": status, "code": "hdr_csp"} }
	for name, c := range map[string]struct {
		in   []Row
		want int64
	}{
		"nothing found":            {nil, 100},
		"fixed does not count":     {[]Row{f("critical", "fixed")}, 100},
		"one of each":              {[]Row{f("high", "open"), f("medium", "open"), f("low", "open"), f("info", "open")}, 77},
		"accepted counts half":     {[]Row{f("high", "accepted"), f("medium", "accepted")}, 90},
		"low is limited to ten":    {[]Row{f("low", "open"), f("low", "open"), f("low", "open"), f("low", "open"), f("low", "open"), f("low", "open"), f("low", "open")}, 90},
		"critical holds it at 40":  {[]Row{f("critical", "open")}, 40},
		"accepted critical is -15": {[]Row{f("critical", "accepted")}, 85},
		"never below zero":         {[]Row{f("critical", "open"), f("critical", "open"), f("critical", "open"), f("critical", "open")}, 0},
	} {
		got, lines := Score(c.in)
		if got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
		sum := int64(100)
		for _, l := range lines {
			sum -= l.Points
		}
		if got != 40 && max(sum, 0) != got {
			t.Errorf("%s: the shown lines give %d, the score is %d", name, sum, got)
		}
	}
}

func TestQuietHours(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 6, 10, h, m, 0, 0, time.UTC) }
	for _, c := range []struct {
		from, to string
		at       time.Time
		until    string
	}{
		{"21:00", "07:00", at(23, 0), "11 07:00"}, {"21:00", "07:00", at(6, 59), "10 07:00"}, {"21:00", "07:00", at(7, 0), ""},
		{"12:00", "13:00", at(12, 0), "10 13:00"}, {"12:00", "13:00", at(11, 59), ""}, {"", "", at(3, 0), ""}, {"08:00", "08:00", at(8, 0), ""},
	} {
		end, quiet := quietUntil(c.from, c.to, c.at)
		got := ""
		if quiet {
			got = end.Format("2 15:04")
		}
		if got != c.until {
			t.Errorf("%s to %s at %s: %q, want %q", c.from, c.to, c.at.Format("15:04"), got, c.until)
		}
	}
}

func TestIncidentLife(t *testing.T) {
	s, at, ws := fresh(t)
	site := newSite(t, s, ws, 0, "one.test")
	n := func(q string) int64 { return s.a.DB.Int(q) }
	hit := func(ok, scheduled bool, wait time.Duration) {
		t.Helper()
		*at = at.Add(wait)
		if err := s.record(site, probe.Page{Status: 503, Took: 80 * time.Millisecond}, ok, map[bool]string{false: "The server answered with error 503."}[ok], scheduled); err != nil {
			t.Fatal(err)
		}
	}
	const open = "SELECT COUNT(*) FROM incidents WHERE status<>'resolved'"
	hit(true, true, 0)
	hit(false, true, 5*time.Minute)
	first := at.Unix()
	hit(false, true, time.Minute)
	for range 5 {
		hit(false, false, time.Second) // checks by hand never open an incident
	}
	if n(open) != 0 {
		t.Fatal("incident before the third scheduled failure")
	}
	hit(false, true, time.Minute)
	if n(open) != 1 || n("SELECT started_at FROM incidents") != first {
		t.Fatal("the third failure must open an incident that begins with the first one")
	}
	hit(false, true, time.Minute)
	if n("SELECT COUNT(*) FROM incidents") != 1 {
		t.Fatal("a second incident for the same outage")
	}
	hit(true, true, time.Minute)
	if n(open) != 1 {
		t.Fatal("one good check is not enough to close")
	}
	hit(true, true, 5*time.Minute)
	if n(open) != 0 {
		t.Fatal("two good checks must close the incident")
	}
	// down again within ten minutes: the same incident goes on
	for range 3 {
		hit(false, true, time.Minute)
	}
	if n("SELECT COUNT(*) FROM incidents") != 1 || n(open) != 1 {
		t.Fatal("a quick relapse must reopen the incident")
	}
	hit(true, true, time.Minute)
	hit(true, true, time.Minute)
	// planned maintenance neither opens an incident nor costs uptime
	down := n("SELECT SUM(down_s) FROM days")
	if _, err := s.a.DB.Insert("maintenance", Row{"workspace_id": ws, "site_id": site["id"], "title": "x", "created_by": 1, "starts": at.Unix(), "ends": at.Unix() + 7200, "created_at": 1}); err != nil {
		t.Fatal(err)
	}
	*at = at.Add(20 * time.Minute)
	for range 5 {
		hit(false, true, 5*time.Minute)
	}
	if n(open) != 0 || n("SELECT SUM(down_s) FROM days") != down {
		t.Fatal("maintenance counted as an outage")
	}
}

func TestFindingsFollowTheChecks(t *testing.T) {
	s, at, ws := fresh(t)
	site := newSite(t, s, ws, 0, "one.test")
	env := probe.Finding{Code: "exposed_file", Subject: "/.env", Severity: "critical", Evidence: "seen"}
	csp := probe.Finding{Code: "hdr_csp", Severity: "low"}
	all := map[string]bool{"exposed_file": true, "hdr_csp": true}
	run := func(done map[string]bool, f ...probe.Finding) {
		t.Helper()
		*at = at.Add(time.Hour)
		if err := s.sync(site, f, done); err != nil {
			t.Fatal(err)
		}
	}
	want := func(step, code, status string, score int64) {
		t.Helper()
		r, _ := s.a.DB.One("SELECT status FROM findings WHERE code=?", code)
		if r.S("status") != status || s.a.DB.Int("SELECT score FROM sites") != score {
			t.Errorf("%s: %s with score %d, want %s with %d", step, r.S("status"), s.a.DB.Int("SELECT score FROM sites"), status, score)
		}
	}
	run(all, env, csp)
	want("first inspection", "exposed_file", "open", 40)
	run(map[string]bool{"hdr_csp": true}, csp)
	want("the file check did not finish", "exposed_file", "open", 40)
	run(all, csp)
	want("file removed", "exposed_file", "fixed", 98)
	run(all, env, csp)
	want("file is back", "exposed_file", "open", 40)
	if _, err := s.a.DB.Run("UPDATE findings SET status='accepted',accepted_until=? WHERE code='hdr_csp'", dayOf(at.Unix())); err != nil {
		t.Fatal(err)
	}
	run(all, csp)
	want("accepted until today", "hdr_csp", "accepted", 99)
	*at = at.Add(24 * time.Hour)
	run(all, csp)
	want("the period is over", "hdr_csp", "open", 98)
	if n := s.a.DB.Int("SELECT COUNT(*) FROM findings"); n != 2 {
		t.Errorf("%d findings, want 2: the same problem keeps its history", n)
	}
}

func TestAlerts(t *testing.T) {
	s, at, ws := fresh(t)
	*at = time.Date(2026, 6, 10, 22, 0, 0, 0, time.UTC)
	site := newSite(t, s, ws, 0, "one.test")
	type mail struct{ to, subject, body string }
	sent := []mail{}
	s.mail = func(to, subject, body string) { sent = append(sent, mail{to, subject, body}) }
	if _, err := s.a.DB.Insert("channels", Row{"workspace_id": ws, "name": "x", "kind": "email", "target": "a@example.test", "level": "high", "quiet_from": "21:00", "quiet_to": "07:00", "through": 1, "gap": 5, "active": 1, "created_at": 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.a.DB.Run("INSERT INTO agency(workspace_id,name,logo,timezone) VALUES(?,'Test','T','UTC') ON CONFLICT(workspace_id) DO UPDATE SET timezone='UTC'", ws); err != nil {
		t.Fatal(err)
	}
	for i := range 6 {
		s.alert(site, "high", fmt.Sprintf("finding-%d", i), fmt.Sprintf("Finding %d", i), "text", "/x", false)
		s.alert(site, "high", fmt.Sprintf("finding-%d", i), "the same event again", "text", "/x", false)
	}
	s.deliver(context.Background())
	if len(sent) != 0 {
		t.Fatal("a finding was sent during quiet hours")
	}
	s.alert(site, "incident", "incident-1-open-1", "one.test is down", "text", "/x", true)
	s.deliver(context.Background())
	if len(sent) != 1 || strings.Contains(sent[0].body, "Finding") {
		t.Fatalf("an outage must come through alone: %v", sent)
	}
	*at = time.Date(2026, 6, 11, 7, 0, 0, 0, time.UTC)
	s.deliver(context.Background())
	s.deliver(context.Background())
	if len(sent) != 2 || sent[1].subject != "Finding 0 and 5 more" || strings.Contains(sent[1].body, "again") {
		t.Fatalf("six findings must arrive as one message in the morning: %+v", sent[1:])
	}
	// an outage that is over before the message was due stays silent
	s.alert(site, "incident", "incident-2-open-1", "down", "text", "/x", true)
	s.alert(site, "recovery", "incident-2-closed-2", "back", "text", "/x", true)
	*at = at.Add(time.Hour)
	s.deliver(context.Background())
	if len(sent) != 2 {
		t.Fatalf("a finished outage was announced: %+v", sent[2:])
	}
}

func TestWebhookSignatureAndRetry(t *testing.T) {
	s, at, ws := fresh(t)
	site := newSite(t, s, ws, 0, "one.test")
	fail, got, good := true, 0, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got++
		m := regexp.MustCompile(`^t=(\d+),v1=([0-9a-f]{64})$`).FindStringSubmatch(r.Header.Get("Nightlatch-Signature"))
		good = m != nil && m[2] == sign("topsecret", m[1], b) && m[2] != sign("topsecret", m[1], append(b, ' '))
		if fail {
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	s.p.Dial = nil // the test server listens on this machine
	if _, err := s.a.DB.Insert("channels", Row{"workspace_id": ws, "name": "x", "kind": "webhook", "target": srv.URL, "secret": s.a.Seal("topsecret"), "level": "down", "gap": 1, "active": 1, "created_at": 1}); err != nil {
		t.Fatal(err)
	}
	s.alert(site, "high", "finding-1", "not wanted by this channel", "", "/x", false)
	s.alert(site, "incident", "incident-1-open-1", "down", "", "/x", true)
	s.deliver(context.Background())
	s.deliver(context.Background())
	if got != 1 || !good {
		t.Fatalf("%d deliveries, signature valid: %v", got, good)
	}
	fail = false
	*at = at.Add(61 * time.Second)
	s.deliver(context.Background())
	if r, _ := s.a.DB.One("SELECT status,attempts FROM alerts"); got != 2 || r.S("status") != "sent" || r.I("attempts") != 2 {
		t.Fatalf("after the retry: %d deliveries, %v", got, r)
	}
}

func TestPageChange(t *testing.T) {
	s, at, ws := fresh(t)
	site := newSite(t, s, ws, 0, "one.test")
	page := func(text, script string) probe.Page {
		return probe.Page{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: "<html><head><title>One</title>" + script + "</head><body><p>" + strings.ReplaceAll(text, "|", "</p><p>") + "</p></body></html>", URL: "https://one.test/", Final: "https://one.test/"}
	}
	look := func(p probe.Page) {
		t.Helper()
		*at = at.Add(time.Minute)
		r, _ := s.a.DB.One("SELECT * FROM sites WHERE id=?", site["id"])
		if err := s.content(r, p); err != nil {
			t.Fatal(err)
		}
	}
	open := func(code string) int64 {
		return s.a.DB.Int("SELECT COUNT(*) FROM findings WHERE code=? AND status='open'", code)
	}
	text := "Fresh bread every morning|Open from seven to four|Cakes on order|Find us at the harbour|Call us for large orders"
	look(page(text, `<script src="https://cdn.known.test/a.js"></script>`))
	if err := s.update("sites", site.I("id"), Row{"scanned_at": 1}); err != nil {
		t.Fatal(err)
	}
	look(page(text+"|Closed on Monday", `<script src="https://cdn.known.test/a.js"></script>`))
	if open("page_changed")+open("script_new") != 0 {
		t.Fatal("a small edit or a known script was reported")
	}
	look(page("Casino bonus|Replica watches|Betting slots|Fast loans|Play now", `<script src="https://evil.test/x.js"></script>`))
	if open("page_changed") != 1 || open("script_new") != 1 {
		t.Fatalf("changed page %d, new script %d, want both", open("page_changed"), open("script_new"))
	}
}

// --- through the browser and the API, with the sample data ---

type person struct {
	t    *testing.T
	base string
	c    *http.Client
	key  string
}

func (p *person) do(method, path string, form url.Values) (int, string) {
	p.t.Helper()
	rq, _ := http.NewRequest(method, p.base+path, strings.NewReader(form.Encode()))
	rq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if p.key != "" {
		rq.Header.Set("Authorization", "Bearer "+p.key)
	}
	rs, err := p.c.Do(rq)
	if err != nil {
		p.t.Fatal(err)
	}
	defer rs.Body.Close()
	b, _ := io.ReadAll(rs.Body)
	return rs.StatusCode, string(b)
}

func (p *person) code(method, path string, form url.Values, want ...int) string {
	p.t.Helper()
	got, body := p.do(method, path, form)
	for _, w := range want {
		if got == w {
			return body
		}
	}
	p.t.Errorf("%s %s: status %d, want %v", method, path, got, want)
	return body
}

func demo(t *testing.T) (*service, func(role string) *person) {
	t.Helper()
	s, _, _ := fresh(t)
	s.now = time.Now
	if err := s.a.SeedDemo(Seed); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.a.Handler())
	t.Cleanup(srv.Close)
	return s, func(role string) *person {
		jar, _ := cookiejar.New(nil)
		p := &person{t: t, base: srv.URL, c: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
		if role != "" {
			p.code("POST", "/login", url.Values{"email": {role + "@demo.test"}, "password": {"demo-pass-2026"}}, 303)
		}
		return p
	}
}

func TestDemoRolesAndIsolation(t *testing.T) {
	s, as := demo(t)
	db := s.a.DB
	id := func(q string, a ...any) string {
		n := db.Int(q, a...)
		if n == 0 {
			t.Fatalf("nothing found: %s %v", q, a)
		}
		return fmt.Sprint(n)
	}
	site := func(h string) string { return id("SELECT id FROM sites WHERE host=?", h) }
	mine, other := site("kestrelcycles.test"), site("fenwickrowe.test")
	ownFinding, otherFinding := id("SELECT MIN(id) FROM findings WHERE site_id=? AND status='open'", mine), id("SELECT MIN(id) FROM findings WHERE site_id=? AND status='open'", other)
	ownInc, otherInc := id("SELECT MAX(id) FROM incidents WHERE site_id=?", mine), id("SELECT MIN(id) FROM incidents WHERE site_id<>?", mine)
	report := func(c string) string {
		return id("SELECT r.id FROM reports r JOIN clients c ON c.id=r.client_id WHERE c.name=?", c)
	}
	owner, manager, editor, viewer, admin := as("owner"), as("manager"), as("editor"), as("viewer"), as("admin")

	for _, path := range []string{"/app", "/app/sites", "/app/sites/" + mine, "/app/sites/" + mine + "?tab=changes", "/app/findings?status=all", "/app/findings/" + ownFinding, "/app/incidents", "/app/incidents/" + ownInc, "/app/reports", "/app/reports/" + report("Kestrel Cycles"), "/app/sites/export.csv", "/app/findings/export.csv?status=all", "/app/incidents/export.csv"} {
		body := viewer.code("GET", path, nil, 200)
		for _, word := range []string{"Fenwick", "fenwickrowe", "Harbour", "Marlow", "Lindgren", "Tidewater", "ticket\n"} {
			if strings.Contains(body, word) {
				t.Errorf("the client reads %q on %s", word, path)
			}
		}
		owner.code("GET", path, nil, 200)
		editor.code("GET", path, nil, 200)
	}
	if strings.Contains(viewer.code("GET", "/app/incidents/"+ownInc, nil, 200), "Opened a ticket") {
		t.Error("the client reads a note that is only for the team")
	}
	for _, path := range []string{"/app/sites/" + other, "/app/findings/" + otherFinding, "/app/incidents/" + otherInc, "/app/reports/" + report("Marlow Bakery"), "/app/reports/" + report("Harbour Group")} {
		viewer.code("GET", path, nil, 404, 403)
	}
	for _, p := range []*person{admin} { // another workspace
		for _, path := range []string{"/app/sites/" + mine, "/app/findings/" + ownFinding, "/app/incidents/" + ownInc, "/app/reports/" + report("Marlow Bakery"), "/app/clients/1"} {
			p.code("GET", path, nil, 404)
		}
		p.code("POST", "/app/findings/"+ownFinding, url.Values{"do": {"assign"}}, 404)
		p.code("POST", "/app/sites/"+mine+"/delete", nil, 404)
	}
	for _, path := range []string{"/app/sites/new", "/app/clients", "/app/clients/1", "/app/maintenance", "/app/alerts", "/app/work", "/app/agency", "/app/team"} {
		viewer.code("GET", path, nil, 403, 404)
	}
	for _, x := range [][2]string{{"/app/sites/" + mine + "/check", ""}, {"/app/sites/" + mine + "/pause", ""}, {"/app/sites/" + mine + "/settings", ""}, {"/app/sites/" + mine + "/confirm", ""}, {"/app/findings/" + ownFinding, "assign"}, {"/app/incidents/" + ownInc, "ack"}, {"/app/maintenance", ""}, {"/app/sites", ""}} {
		viewer.code("POST", x[0], url.Values{"do": {x[1]}}, 403, 404)
	}
	for _, x := range [][2]string{{"/app/sites/" + mine + "/delete", ""}, {"/app/sites/" + mine + "/public", ""}, {"/app/reports", ""}, {"/app/alerts", ""}, {"/app/agency", ""}, {"/app/findings/" + ownFinding, "accept"}} {
		editor.code("POST", x[0], url.Values{"do": {x[1]}, "reason": {"because of tests"}, "until": {time.Now().AddDate(0, 1, 0).Format("2006-01-02")}}, 403, 404)
	}
	as("").code("GET", "/app/sites", nil, 303)

	// a client may comment on an own finding, and never as an internal note
	viewer.code("POST", "/app/findings/"+ownFinding+"/comment", url.Values{"text": {"When will this be done?"}, "internal": {"1"}}, 303)
	if db.Int("SELECT COUNT(*) FROM finding_log WHERE text='When will this be done?' AND internal=0") != 1 {
		t.Error("the comment of the client was not stored as visible")
	}
	viewer.code("POST", "/app/findings/"+otherFinding+"/comment", url.Values{"text": {"x"}}, 404, 403)

	// a key that belongs to one client sees only that client
	body := manager.code("POST", "/app/api-keys", url.Values{"name": {"k"}, "role": {"editor"}, "client": {id("SELECT id FROM clients WHERE name='Kestrel Cycles'")}}, 200)
	key := regexp.MustCompile(`sk_[A-Za-z0-9_-]+`).FindString(body)
	api := as("")
	api.key = key
	for _, path := range []string{"sites", "findings?status=all", "incidents", "reports"} {
		out := api.code("GET", "/api/v1/"+path, nil, 200)
		if !json.Valid([]byte(out)) || !strings.Contains(strings.ToLower(out), "kestrel") || strings.Contains(out, "Fenwick") || strings.Contains(out, "Marlow") {
			t.Errorf("/api/v1/%s: %.200s", path, out)
		}
	}
	api.code("GET", "/api/v1/sites/"+other, nil, 404)
	api.code("GET", "/api/v1/findings/"+otherFinding, nil, 404)
	api.code("POST", "/api/v1/sites/"+mine+"/check", nil, 403)
	api.key = "sk_wrong"
	api.code("GET", "/api/v1/sites", nil, 401)
}

func TestDemoWorkflow(t *testing.T) {
	s, as := demo(t)
	db, manager, public := s.a.DB, as("manager"), as("")
	wait := func(what, q string, args ...any) {
		t.Helper()
		for range 200 {
			if db.Int(q, args...) > 0 {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("waited in vain for: %s", what)
	}
	// the whole demo network is fictional
	if manager.code("POST", "/app/sites", url.Values{"url": {"https://example.com"}, "every": {"300"}}, 303); db.Int("SELECT COUNT(*) FROM sites WHERE host='example.com'") != 0 {
		t.Error("the demo accepted a real website")
	}
	petal := db.Int("SELECT id FROM sites WHERE host='petalandpost.test'")
	path := fmt.Sprintf("/app/sites/%d", petal)
	manager.code("POST", path+"/check", nil, 303)
	if db.Int("SELECT COUNT(*) FROM findings WHERE site_id=?", petal) != 0 {
		t.Error("a site without proof was inspected")
	}
	manager.code("POST", path+"/prove", nil, 303)
	wait("first inspection", "SELECT COUNT(*) FROM sites WHERE id=? AND verified_at>0 AND scanned_at>0 AND score>=0", petal)

	// a shared report opens with its link, a withdrawn one does not
	rep, _ := db.One("SELECT id,token FROM reports WHERE status='draft' ORDER BY id LIMIT 1")
	link, act := "/r/"+rep.S("token"), fmt.Sprintf("/app/reports/%d", rep.I("id"))
	public.code("GET", link, nil, 404)
	manager.code("POST", act, url.Values{"do": {"share"}}, 303)
	if db.Int("SELECT link_on FROM reports WHERE id=?", rep.I("id")) == 0 {
		manager.code("POST", act, url.Values{"do": {"link"}}, 303)
	}
	public.code("GET", link, nil, 200)
	manager.code("POST", act, url.Values{"do": {"withdraw"}}, 303)
	public.code("GET", link, nil, 404)

	// the status page shows public notes only and can be switched off
	page := public.code("GET", "/s/kestrel-cycles", nil, 200)
	if strings.Contains(page, "Opened a ticket") || strings.Contains(page, "WordPress") || !strings.Contains(page, "expect it back within the hour") {
		t.Error("the status page shows too much or too little")
	}
	k := db.Int("SELECT id FROM sites WHERE host='kestrelcycles.test'")
	manager.code("POST", fmt.Sprintf("/app/sites/%d/public", k), url.Values{"slug": {"kestrel-cycles"}, "title": {"x"}}, 303)
	public.code("GET", "/s/kestrel-cycles", nil, 404)

	// only one of several people takes an incident
	inc := db.Int("SELECT id FROM incidents WHERE status<>'resolved'")
	if _, err := db.Run("UPDATE incidents SET status='open',acked_at=0,acked_by=0 WHERE id=?", inc); err != nil {
		t.Fatal(err)
	}
	was := db.Int("SELECT COUNT(*) FROM incident_log WHERE incident_id=? AND kind='ack'", inc)
	var wg sync.WaitGroup
	for _, p := range []*person{manager, as("editor"), as("owner"), manager} {
		wg.Go(func() { p.do("POST", fmt.Sprintf("/app/incidents/%d", inc), url.Values{"do": {"ack"}}) })
	}
	wg.Wait()
	if n := db.Int("SELECT COUNT(*) FROM incident_log WHERE incident_id=? AND kind='ack'", inc); n != was+1 {
		t.Errorf("the incident was taken %d times", n-was)
	}
}

func TestSiteLimitHoldsUnderLoad(t *testing.T) {
	s, as := demo(t)
	db, p := s.a.DB, as("admin") // the workspace of the administrator is on the free plan with two sites
	ws := db.Int("SELECT workspace_id FROM members m JOIN users u ON u.id=m.user_id WHERE u.email='admin@demo.test'")
	var wg sync.WaitGroup
	for _, h := range []string{"marlowbakery", "kestrelcycles", "harbourdental", "fenwickrowe", "oakandwire", "marlowbakery"} {
		wg.Go(func() { p.do("POST", "/app/sites", url.Values{"url": {"https://" + h + ".test"}}) })
	}
	wg.Wait()
	if n := db.Int("SELECT COUNT(*) FROM sites WHERE workspace_id=?", ws); n != 2 {
		t.Errorf("%d sites on a plan for two", n)
	}
}

func TestMonthlyReport(t *testing.T) {
	s, at, ws := fresh(t)
	cl, err := s.a.DB.Insert("clients", Row{"workspace_id": ws, "name": "Client", "created_at": 1})
	if err != nil {
		t.Fatal(err)
	}
	site := newSite(t, s, ws, cl, "one.test")
	newSite(t, s, ws, 0, "not-this-client.test")
	*at = time.Date(2026, 7, 1, 8, 0, 0, 0, time.UTC)
	may, june := time.Date(2026, 5, 31, 0, 0, 0, 0, time.UTC).Unix(), time.Date(2026, 6, 30, 0, 0, 0, 0, time.UTC).Unix()
	for _, r := range []Row{{"day": "2026-05-31", "down_s": 80000}, {"day": "2026-06-01", "up_s": 90000, "score": 70}, {"day": "2026-06-30", "up_s": 9000, "down_s": 1000, "score": 90}} {
		r["site_id"] = site["id"]
		if _, err := s.a.DB.Insert("days", r); err != nil {
			t.Fatal(err)
		}
	}
	for _, at := range []int64{may, june, june + 90000} {
		if _, err := s.a.DB.Insert("incidents", Row{"workspace_id": ws, "site_id": site["id"], "status": "resolved", "cause": "x", "started_at": at, "opened_at": at, "resolved_at": at + 1000}); err != nil {
			t.Fatal(err)
		}
	}
	r, err := s.build(ws, cl, "2026-06")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Sites) != 1 || r.Incidents != 1 || r.Sites[0].Uptime() != "99.00%" || r.Sites[0].ScoreFrom != 70 || r.Sites[0].Score != 90 {
		t.Errorf("%d sites, %d incidents, %+v", len(r.Sites), r.Incidents, r.Sites)
	}
	if _, err := s.build(ws+1, cl, "2026-06"); err == nil {
		t.Error("a report for the client of another workspace")
	}
}
