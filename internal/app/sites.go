package app

import (
	"encoding/json"
	"fmt"
	"html/template"
	"slices"
	"strings"
	"time"

	"github.com/imranbru99/website-security-monitor-source-code/internal/platform"
	"github.com/imranbru99/website-security-monitor-source-code/internal/probe"
)

// Card is a site prepared for display.
type Card struct {
	Row
	Strip Strip
	Open  int64
}

// State returns the condition of a site in one word.
func (c Card) State() string { return stateOf(c.Row) }

// StateText returns the words shown for the state.
func (c Card) StateText() string { return stateText[c.State()] }

// Grade returns the word for the score.
func (c Card) Grade() string { return Grade(c.I("score")) }

var stateText = map[string]string{"unverified": "Waiting for proof", "paused": "Paused", "maintenance": "Maintenance", "new": "First check runs", "down": "Down", "shaky": "Not answering", "up": "Up"}

func stateOf(r Row) string {
	switch {
	case r.I("verified_at") == 0:
		return "unverified"
	case r.B("paused"):
		return "paused"
	case r.I("maint") > 0:
		return "maintenance"
	case r.I("incident") > 0:
		return "down"
	case r.I("last_at") == 0:
		return "new"
	case !r.B("last_ok"):
		return "shaky"
	}
	return "up"
}

// Left returns the days until a moment.
func Left(unix int64) int64 { return (unix - time.Now().Unix()) / 86400 }

func (s *service) cards(v view, where string, args ...any) ([]Card, error) {
	rs, err := s.a.DB.All(siteSQL+v.sites()+where+" ORDER BY cl.name='' , cl.name, s.name", args...)
	if err != nil {
		return nil, err
	}
	out := []Card{}
	for _, r := range rs {
		out = append(out, Card{r, s.strip(r.I("id"), 90, s.now()), s.a.DB.Int("SELECT COUNT(*) FROM findings WHERE site_id=? AND status='open' AND severity<>'info'", r.I("id"))})
	}
	return out, nil
}

// Due is a certificate or domain that ends soon.
type Due struct {
	Site     Row
	What     string
	At, Days int64
}

func (s *service) dues(cs []Card, within int64) []Due {
	out := []Due{}
	for _, c := range cs {
		for _, k := range []string{"cert", "domain"} {
			at := c.I(k + "_until")
			if at > 0 && c.I("verified_at") > 0 && Left(at) <= within {
				w := "Certificate"
				if k == "domain" {
					w = "Domain name"
				}
				out = append(out, Due{c.Row, w, at, Left(at)})
			}
		}
	}
	slices.SortFunc(out, func(a, b Due) int { return int(a.At - b.At) })
	return out
}

func (s *service) dashboard(c *ctx) (string, Row, error) {
	v := s.see(c)
	cs, err := s.cards(v, "")
	if err != nil {
		return "", nil, err
	}
	inc, err := s.a.DB.All("SELECT i.*,s.name AS site,s.client_id,COALESCE(cl.name,'') AS client,COALESCE(cl.contact,'') AS contact,COALESCE(cl.phone,'') AS phone FROM incidents i JOIN sites s ON s.id=i.site_id LEFT JOIN clients cl ON cl.id=s.client_id WHERE i.status<>'resolved' AND " + v.sites() + " ORDER BY i.id DESC")
	if err != nil {
		return "", nil, err
	}
	urgent, err := s.a.DB.All("SELECT f.*,s.name AS site,COALESCE(u.name,'') AS who FROM findings f JOIN sites s ON s.id=f.site_id LEFT JOIN users u ON u.id=f.assignee WHERE f.status='open' AND f.severity IN('critical','high') AND " + v.sites() + " ORDER BY f.severity<>'critical', f.opened_at DESC LIMIT 8")
	if err != nil {
		return "", nil, err
	}
	for _, f := range urgent {
		f["title"] = catalogue[f.S("code")].Title
	}
	up, watched := 0, 0
	for _, x := range cs {
		switch x.State() {
		case "up":
			up++
			watched++
		case "down", "shaky", "maintenance", "new":
			watched++
		}
	}
	pick := Row{}
	want := platform.Row{"n": c.F("site")}.I("n")
	for _, x := range cs {
		if x.I("verified_at") > 0 && (len(pick) == 0 && x.State() == "up" || x.I("id") == want) {
			pick = x.Row
		}
	}
	chart := template.HTML("")
	if len(pick) > 0 {
		chart = s.speed(pick.I("id"), "24h", 430)
	}
	open := s.a.DB.Int("SELECT COUNT(*) FROM findings f JOIN sites s ON s.id=f.site_id WHERE f.status='open' AND f.severity<>'info' AND " + v.sites())
	fixed := s.a.DB.Int("SELECT COUNT(*) FROM findings f JOIN sites s ON s.id=f.site_id WHERE f.status='fixed' AND f.fixed_at>? AND "+v.sites(), s.now().Unix()-30*86400)
	return "dash", Row{"Title": "Today", "Sites": cs, "Incidents": inc, "Urgent": urgent, "Dues": s.dues(cs, 45), "Up": up, "Watched": watched, "Open": open, "Fixed": fixed, "Pick": pick, "Chart": chart, "Now": s.now().Unix()}, nil
}

func (s *service) siteRoutes() {
	a := s.a
	a.Member("GET /app/sites", "viewer", func(c *ctx) error {
		v := s.see(c)
		where, args := "", []any{}
		if q := c.F("q"); q != "" {
			where, args = " AND (s.name LIKE ? OR s.host LIKE ? OR cl.name LIKE ?)", []any{"%" + q + "%", "%" + q + "%", "%" + q + "%"}
		}
		cs, err := s.cards(v, where, args...)
		if err != nil {
			return err
		}
		type group struct {
			Name  string
			ID    int64
			Sites []Card
		}
		gs := []*group{}
		for _, x := range cs {
			if len(gs) == 0 || gs[len(gs)-1].ID != x.I("client_id") {
				gs = append(gs, &group{Name: x.S("client"), ID: x.I("client_id")})
			}
			gs[len(gs)-1].Sites = append(gs[len(gs)-1].Sites, x)
		}
		return c.Render("sites", Row{"Title": "Sites", "Groups": gs, "Count": len(cs), "Q": c.F("q")})
	})
	a.Member("GET /app/sites/new", "editor", func(c *ctx) error {
		return c.Render("site_new", Row{"Title": "Add a site", "Clients": s.clients(c.WSID()), "Every": s.choices(c.WS), "ClientID": Row{"n": c.F("client")}.I("n"), "Free": "petalandpost.test"})
	})
	a.Member("POST /app/sites", "editor", func(c *ctx) error {
		id, err := s.add(c, c.F("url"), c.F("name"), Row{"n": c.F("client")}.I("n"), Row{"n": c.F("every")}.I("n"))
		if err != nil {
			return err
		}
		return c.Go(fmt.Sprintf("/app/sites/%d", id), "Added. The home page is requested once. Everything else starts when you have shown that the site is yours to check.")
	})
	a.Member("GET /app/sites/{id}", "viewer", s.sitePage)
	a.Member("POST /app/sites/{id}/prove", "editor", func(c *ctx) error {
		site, err := s.site(c)
		if err != nil {
			return err
		}
		to := fmt.Sprintf("/app/sites/%d", site.I("id"))
		if !a.Allow(fmt.Sprintf("prove:%d", site.I("id")), 6, 10*time.Minute) {
			return c.Fail(to, "Please wait a few minutes before the next attempt.")
		}
		how, ok := s.p.Prove(c.R.Context(), site.S("url"), site.S("token"))
		if !ok {
			return c.Fail(to, "The proof was not found yet. DNS records can take up to an hour. A file or tag must be on "+site.S("host")+" itself, without a redirect to another host.")
		}
		now := s.now().Unix()
		if err := s.update("sites", site.I("id"), Row{"verified_at": now, "proof": how, "proof_seen": now, "next_at": now, "next_scan": now}); err != nil {
			return err
		}
		c.Audit("site.verified", site.S("host")+" by "+how)
		s.tick()
		return c.Go(to, "Confirmed. The first full inspection is running.")
	})
	a.Member("POST /app/sites/{id}/check", "editor", func(c *ctx) error {
		site, err := s.site(c)
		if err != nil {
			return err
		}
		to := fmt.Sprintf("/app/sites/%d", site.I("id"))
		if err := s.recheck(site); err != nil {
			return err
		}
		if back := c.F("back"); strings.HasPrefix(back, "/app/") {
			to = back
		}
		return c.Go(to, "The inspection is running. This page updates by itself.")
	})
	a.Member("POST /app/sites/{id}/settings", "editor", func(c *ctx) error {
		site, err := s.site(c)
		if err != nil {
			return err
		}
		set, err := s.settings(c, c.F)
		if err != nil {
			return err
		}
		if err := s.update("sites", site.I("id"), set); err != nil {
			return err
		}
		c.Audit("site.settings", site.S("host"))
		return c.Go(fmt.Sprintf("/app/sites/%d?tab=settings", site.I("id")), "Saved.")
	})
	a.Member("POST /app/sites/{id}/pause", "editor", func(c *ctx) error {
		site, err := s.site(c)
		if err != nil {
			return err
		}
		word := "Checks are paused. The status page says so."
		if site.B("paused") {
			word = "Checks continue."
		}
		// the time in between was not watched and counts neither as up nor as down
		if _, err := a.DB.Run("UPDATE sites SET paused=1-paused,next_at=0,last_at=0,fails=0,oks=0 WHERE id=?", site.I("id")); err != nil {
			return err
		}
		c.Audit("site.pause", site.S("host")+" "+word)
		return c.Go(fmt.Sprintf("/app/sites/%d?tab=settings", site.I("id")), word)
	})
	a.Member("POST /app/sites/{id}/delete", "manager", func(c *ctx) error {
		site, err := s.site(c)
		if err != nil {
			return err
		}
		if _, err := a.DB.Run("DELETE FROM sites WHERE id=? AND workspace_id=?", site.I("id"), c.WSID()); err != nil {
			return err
		}
		c.Audit("site.delete", site.S("host"))
		return c.Go("/app/sites", site.S("name")+" and its history were deleted.")
	})
	a.Member("POST /app/sites/{id}/public", "manager", func(c *ctx) error {
		site, err := s.site(c)
		if err != nil {
			return err
		}
		slug := strings.ToLower(c.F("slug"))
		if slug == "" {
			slug = platform.Token(8)
		}
		if !slugRe.MatchString(slug) {
			return oops("Use 4 to 60 letters, digits and hyphens for the address.")
		}
		if a.DB.Int("SELECT COUNT(*) FROM sites WHERE public_slug=? AND id<>?", slug, site.I("id")) > 0 {
			return oops("This address is taken. Choose another one.")
		}
		on := 0
		if c.F("on") == "1" {
			on = 1
		}
		if err := s.update("sites", site.I("id"), Row{"public_on": on, "public_slug": slug, "public_title": platform.Trunc(80, c.F("title"))}); err != nil {
			return err
		}
		c.Audit("site.public", fmt.Sprintf("%s %d", site.S("host"), on))
		return c.Go(fmt.Sprintf("/app/sites/%d?tab=settings", site.I("id")), "Saved.")
	})
	a.Member("POST /app/sites/{id}/confirm", "editor", func(c *ctx) error {
		site, err := s.site(c)
		if err != nil {
			return err
		}
		if err := s.confirm(c, site, c.F("kind"), c.F("subject")); err != nil {
			return err
		}
		to := fmt.Sprintf("/app/sites/%d?tab=changes", site.I("id"))
		if back := c.F("back"); strings.HasPrefix(back, "/app/") {
			to = back
		}
		return c.Go(to, "Confirmed. The present state is the new starting point.")
	})
	a.Member("GET /app/maintenance", "editor", func(c *ctx) error {
		rs, err := a.DB.All("SELECT m.*,s.name AS site,u.name AS who FROM maintenance m JOIN sites s ON s.id=m.site_id LEFT JOIN users u ON u.id=m.created_by WHERE m.workspace_id=? ORDER BY m.ends<unixepoch(), m.starts LIMIT 200", c.WSID())
		if err != nil {
			return err
		}
		sites, err := a.DB.All("SELECT id,name FROM sites WHERE workspace_id=? ORDER BY name", c.WSID())
		if err != nil {
			return err
		}
		ag := s.agency(c.WSID())
		return c.Render("maintenance", Row{"Title": "Maintenance", "Rows": rs, "Sites": sites, "Now": s.now().Unix(), "Zone": ag.S("timezone"), "Pick": Row{"n": c.F("site")}.I("n"), "Soon": s.now().In(zone(ag)).Add(time.Hour).Format("2006-01-02T15:00")})
	})
	a.Member("POST /app/maintenance", "editor", func(c *ctx) error {
		id, err := s.addMaintenance(c, Row{"n": c.F("site")}.I("n"), c.F("title"), c.F("starts"), Row{"n": c.F("minutes")}.I("n"), c.F("public") == "1")
		if err != nil {
			return err
		}
		_ = id
		return c.Go("/app/maintenance", "Planned. Failed checks in this time count neither as downtime nor as an incident.")
	})
	a.Member("POST /app/maintenance/{id}/end", "editor", func(c *ctx) error {
		m, err := a.Record("maintenance", c.WSID(), c.ID("id"))
		if err != nil {
			return err
		}
		if m.I("starts") > s.now().Unix() {
			_, err = a.DB.Run("DELETE FROM maintenance WHERE id=? AND workspace_id=?", m.I("id"), c.WSID())
		} else {
			_, err = a.DB.Run("UPDATE maintenance SET ends=MIN(ends,?) WHERE id=? AND workspace_id=?", s.now().Unix(), m.I("id"), c.WSID())
		}
		if err != nil {
			return err
		}
		s.live(c.WSID(), "site")
		return c.Go("/app/maintenance", "Done.")
	})
}

func (s *service) addMaintenance(c *ctx, site int64, title, starts string, minutes int64, public bool) (int64, error) {
	r, err := s.siteBy(s.see(c), site)
	if err != nil {
		return 0, oops("Choose a site.")
	}
	t, err := time.ParseInLocation("2006-01-02T15:04", starts, zone(s.agency(c.WSID())))
	if err != nil {
		return 0, oops("Choose the start.")
	}
	if title == "" || minutes < 5 || minutes > 7*1440 {
		return 0, oops("Say what is planned, and choose between 5 minutes and 7 days.")
	}
	if t.Unix()+minutes*60 < s.now().Unix() {
		return 0, oops("This time is already over.")
	}
	id, err := s.a.DB.Insert("maintenance", Row{"workspace_id": c.WSID(), "site_id": r.I("id"), "title": platform.Trunc(140, title), "starts": t.Unix(), "ends": t.Unix() + minutes*60, "public": public, "created_by": c.UID(), "created_at": s.now().Unix()})
	if err == nil {
		c.Audit("maintenance.create", r.S("host"))
		s.live(c.WSID(), "site")
	}
	return id, err
}

func (s *service) clients(ws int64) []Row {
	rs, _ := s.a.DB.All("SELECT id,name FROM clients WHERE workspace_id=? ORDER BY name", ws)
	return rs
}

// Choice is one entry of a list.
type Choice struct {
	N     int64
	Label string
}

func (s *service) choices(ws Row) []Choice {
	out := []Choice{}
	for _, x := range []Choice{{60, "every minute"}, {300, "every 5 minutes"}, {900, "every 15 minutes"}, {1800, "every 30 minutes"}, {3600, "every hour"}} {
		if x.N >= s.a.PlanOf(ws).Limits["interval"] {
			out = append(out, x)
		}
	}
	return out
}

func (s *service) add(c *ctx, address, name string, client, every int64) (int64, error) {
	u, host, err := cleanAddress(address)
	if err != nil {
		return 0, err
	}
	if s.world != nil && !s.world.Has(strings.TrimPrefix(host, "www.")) {
		return 0, oops("The demo does not contact real websites. Try petalandpost.test, or run Nightlatch without -demo.")
	}
	if client > 0 {
		if _, err := s.a.Record("clients", c.WSID(), client); err != nil {
			return 0, oops("This client does not exist.")
		}
	}
	if every == 0 {
		every = 900
	}
	every = min(max(every, s.a.PlanOf(c.WS).Limits["interval"], 60), 86400)
	if name == "" {
		name = strings.TrimPrefix(host, "www.")
	}
	if !s.a.Allow(fmt.Sprintf("add:%d", c.WSID()), 30, time.Hour) {
		return 0, oops("Too many new sites within an hour. Try again later.")
	}
	if s.a.DB.Int("SELECT COUNT(*) FROM sites WHERE workspace_id=? AND url=?", c.WSID(), u) > 0 {
		return 0, oops("This address is already in the list.")
	}
	lim, limited := s.a.PlanOf(c.WS).Limits["sites"]
	if !limited || lim < 0 {
		lim = 1 << 40
	}
	// the condition is part of the statement, so that two people cannot pass the limit together
	id, err := s.a.DB.Run("INSERT INTO sites(workspace_id,client_id,name,url,host,token,every,public_slug,public_title,created_by,created_at) SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?3,?9,?10 WHERE (SELECT COUNT(*) FROM sites WHERE workspace_id=?1)<?11 RETURNING id", c.WSID(), client, platform.Trunc(80, name), u, host, platform.Token(12), every, platform.Token(8), c.UID(), s.now().Unix(), lim)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return 0, oops("This address is already in the list.")
		}
		return 0, err
	}
	r, _ := s.a.DB.One("SELECT id FROM sites WHERE workspace_id=? AND url=?", c.WSID(), u)
	if r == nil {
		return 0, oops(fmt.Sprintf("Your plan includes %d sites. Upgrade to add more.", lim))
	}
	id = r.I("id")
	if s.world != nil {
		s.publishProofs()
	}
	c.Audit("site.add", host)
	s.start(id, false, false) // one ordinary request for the home page
	return id, nil
}

// publishProofs plays the part of the site owners in the demo.
func (s *service) publishProofs() {
	rs, _ := s.a.DB.All("SELECT host,token FROM sites")
	for _, r := range rs {
		s.world.Publish(strings.TrimPrefix(r.S("host"), "www."), r.S("token"))
	}
}

func (s *service) recheck(site Row) error {
	switch {
	case site.I("verified_at") == 0:
		return oops("Show first that the site is yours to check.")
	case site.B("paused"):
		return oops("The checks of this site are paused.")
	case s.isBusy(site.I("id")):
		return nil
	case !s.a.Allow(fmt.Sprintf("check:%d", site.I("id")), 6, 5*time.Minute):
		return oops("This site was checked several times just now. Wait a few minutes, so that its server is not bothered.")
	}
	s.start(site.I("id"), false, true)
	return nil
}

func (s *service) settings(c *ctx, get func(string) string) (Row, error) {
	n := func(k string) int64 { return Row{"n": get(k)}.I("n") }
	name := get("name")
	if name == "" {
		return nil, oops("Enter a name.")
	}
	if cl := n("client"); cl > 0 {
		if _, err := s.a.Record("clients", c.WSID(), cl); err != nil {
			return nil, oops("This client does not exist.")
		}
	}
	if d := get("domain_manual"); d != "" {
		if _, err := time.Parse("2006-01-02", d); err != nil {
			return nil, oops("Enter the end of the registration as a date.")
		}
	}
	if !slices.Contains([]string{"big", "every", "off"}, get("watch")) {
		return nil, oops("Choose what counts as a page change.")
	}
	dom := strings.ToLower(strings.TrimSuffix(get("domain"), "."))
	if dom != "" && !hostRe.MatchString(dom) {
		return nil, oops("Enter the domain without https:// and without a path.")
	}
	return Row{"name": platform.Trunc(80, name), "client_id": max(n("client"), 0), "every": min(max(n("every"), s.a.PlanOf(c.WS).Limits["interval"], 60), 86400), "fail_after": min(max(n("fail_after"), 1), 10), "must_contain": platform.Trunc(200, get("must_contain")), "watch": get("watch"), "domain": dom, "domain_manual": get("domain_manual")}, nil
}

// confirm takes the present state as intended and closes the finding.
func (s *service) confirm(c *ctx, site Row, kind, subject string) error {
	id, now := site.I("id"), s.now().Unix()
	code := map[string]string{"page": "page_changed", "script": "script_new", "dns": "dns_changed"}[kind]
	var err error
	switch kind {
	case "page":
		_, err = s.a.DB.Run("UPDATE sites SET base_hash=now_hash,base_text=now_text,page_title=now_title WHERE id=? AND now_hash<>''", id)
	case "script":
		_, err = s.a.DB.Run("UPDATE scripts SET known=1 WHERE site_id=? AND host=?", id, subject)
	case "dns":
		base, seen := map[string][]string{}, map[string][]string{}
		_ = json.Unmarshal([]byte(site.S("dns")), &base)
		_ = json.Unmarshal([]byte(site.S("dns_now")), &seen)
		if v, ok := seen[subject]; ok {
			base[subject] = v
		}
		b, _ := json.Marshal(base)
		err = s.update("sites", id, Row{"dns": string(b)})
	default:
		return platform.ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := s.a.DB.Run("UPDATE changes SET status='ours',by_user=? WHERE site_id=? AND kind=? AND subject=? AND status='open'", c.UID(), id, kind, subject); err != nil {
		return err
	}
	f, err := s.a.DB.One("SELECT id FROM findings WHERE site_id=? AND code=? AND subject=? AND status<>'fixed'", id, code, subject)
	if err != nil || f == nil {
		return err
	}
	if err := s.update("findings", f.I("id"), Row{"status": "fixed", "fixed_at": now}); err != nil {
		return err
	}
	c.Audit("site.confirm", site.S("host")+" "+kind+" "+subject)
	s.live(c.WSID(), "finding")
	if err := s.findingNote(f.I("id"), c.UID(), "confirmed", "Confirmed as intended.", false); err != nil {
		return err
	}
	t, err := s.a.DB.Begin()
	if err != nil {
		return err
	}
	defer t.Rollback()
	if err := s.score(t, id, now); err != nil {
		return err
	}
	return t.Commit()
}

func edits(js string) []probe.Edit {
	out := []probe.Edit{}
	_ = json.Unmarshal([]byte(js), &out)
	return out
}

func (s *service) sitePage(c *ctx) error {
	site, err := s.site(c)
	if err != nil {
		return err
	}
	id, tab := site.I("id"), c.F("tab")
	if !slices.Contains([]string{"findings", "changes", "settings"}, tab) || tab == "settings" && !c.Can("editor") {
		tab = "overview"
	}
	d := Row{"Title": site.S("name"), "Site": Card{site, s.strip(id, 90, s.now()), 0}, "Tab": tab, "Busy": s.isBusy(id), "Zone": "UTC"}
	if site.I("verified_at") == 0 {
		d["ProofPath"], d["ProofDNS"] = probe.ProofPath(site.S("token")), "_nightlatch."+site.S("host")
		return c.Render("site_proof", d)
	}
	fs, err := s.a.DB.All("SELECT f.*,COALESCE(u.name,'') AS who FROM findings f LEFT JOIN users u ON u.id=f.assignee WHERE f.site_id=? ORDER BY f.status='fixed', CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.id", id)
	if err != nil {
		return err
	}
	open := 0
	for _, f := range fs {
		f["title"], f["area"] = catalogue[f.S("code")].Title, catalogue[f.S("code")].Area
		if f.S("status") == "open" {
			open++
		}
	}
	d["Findings"], d["OpenCount"] = fs, open
	_, d["Lines"] = Score(fs)
	switch tab {
	case "overview":
		sp := c.F("span")
		if sp != "7d" && sp != "90d" {
			sp = "24h"
		}
		d["Span"], d["Chart"] = sp, s.speed(id, sp, 760)
		d["Notes"] = strings.FieldsFunc(site.S("notes"), func(r rune) bool { return r == '\n' })
		dns := map[string][]string{}
		_ = json.Unmarshal([]byte(site.S("dns_now")), &dns)
		type rec struct {
			Name   string
			Values []string
		}
		recs := []rec{}
		for _, k := range []string{"A", "NS", "MX", "SPF", "DMARC", "CAA"} {
			if v, ok := dns[k]; ok {
				recs = append(recs, rec{k, v})
			}
		}
		d["DNS"] = recs
		d["Incidents"], err = s.a.DB.All("SELECT * FROM incidents WHERE site_id=? ORDER BY started_at DESC LIMIT 5", id)
		if err == nil {
			d["Plan"], err = s.a.DB.All("SELECT * FROM maintenance WHERE site_id=? AND ends>unixepoch() ORDER BY starts", id)
		}
	case "changes":
		var rs []Row
		if rs, err = s.a.DB.All("SELECT h.*,COALESCE(u.name,'') AS who FROM changes h LEFT JOIN users u ON u.id=h.by_user WHERE h.site_id=? ORDER BY h.id DESC LIMIT 60", id); err != nil {
			return err
		}
		for _, r := range rs {
			r["edits"] = edits(r.S("detail"))
		}
		d["Changes"] = rs
		d["Scripts"], err = s.a.DB.All("SELECT * FROM scripts WHERE site_id=? ORDER BY known,host", id)
	case "settings":
		d["Clients"], d["Every"], d["Base"] = s.clients(c.WSID()), s.choices(c.WS), s.a.Cfg.BaseURL
	}
	if err != nil {
		return err
	}
	return c.Render("site", d)
}

// clientPage shows a client with its sites and the people who may look at them.
func (s *service) clientPage(c *ctx, r Row) error {
	cs, err := s.cards(s.see(c), " AND s.client_id=?", r.I("id"))
	if err != nil {
		return err
	}
	people, err := s.a.DB.All("SELECT p.email,COALESCE(u.name,'') AS name,COALESCE(u.last_login,0) AS last_login,m.user_id IS NOT NULL AS joined FROM client_people p LEFT JOIN users u ON lower(u.email)=p.email LEFT JOIN members m ON m.user_id=u.id AND m.workspace_id=p.workspace_id WHERE p.workspace_id=? AND p.client_id=? ORDER BY p.email", c.WSID(), r.I("id"))
	if err != nil {
		return err
	}
	work, err := s.a.DB.All("SELECT * FROM work WHERE workspace_id=? AND client=? ORDER BY day DESC,id DESC LIMIT 8", c.WSID(), r.I("id"))
	if err != nil {
		return err
	}
	reps, err := s.a.DB.All("SELECT id,month,status FROM reports WHERE workspace_id=? AND client_id=? ORDER BY month DESC", c.WSID(), r.I("id"))
	if err != nil {
		return err
	}
	return c.Render("client", Row{"Title": r.S("name"), "Client": r, "Sites": cs, "People": people, "Work": work, "Reports": reps, "Base": s.a.Cfg.BaseURL, "Mail": s.a.Cfg.SMTPHost != ""})
}
