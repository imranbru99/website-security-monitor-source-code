package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/imranbru99/website-security-monitor-source-code/internal/demoweb"
	"github.com/imranbru99/website-security-monitor-source-code/internal/platform"
	"github.com/imranbru99/website-security-monitor-source-code/internal/probe"
	"github.com/imranbru99/website-security-monitor-source-code/internal/safenet"
)

type (
	// Row is a database record.
	Row  = platform.Row
	ctx  = platform.Ctx
	oops = platform.UserError
)

const schema = `
CREATE TABLE IF NOT EXISTS sites(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL, client_id INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL, url TEXT NOT NULL, host TEXT NOT NULL, domain TEXT NOT NULL DEFAULT '', token TEXT NOT NULL,
 verified_at INTEGER NOT NULL DEFAULT 0, proof TEXT NOT NULL DEFAULT '', proof_seen INTEGER NOT NULL DEFAULT 0, paused INTEGER NOT NULL DEFAULT 0, every INTEGER NOT NULL DEFAULT 300, fail_after INTEGER NOT NULL DEFAULT 3, must_contain TEXT NOT NULL DEFAULT '', watch TEXT NOT NULL DEFAULT 'big',
 next_at INTEGER NOT NULL DEFAULT 0, next_scan INTEGER NOT NULL DEFAULT 0, last_at INTEGER NOT NULL DEFAULT 0, last_ok INTEGER NOT NULL DEFAULT 0, last_ms INTEGER NOT NULL DEFAULT 0, last_status INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', fails INTEGER NOT NULL DEFAULT 0, oks INTEGER NOT NULL DEFAULT 0, failing_since INTEGER NOT NULL DEFAULT 0,
 score INTEGER NOT NULL DEFAULT -1, scanned_at INTEGER NOT NULL DEFAULT 0, cert_until INTEGER NOT NULL DEFAULT 0, cert_issuer TEXT NOT NULL DEFAULT '', cert_proto TEXT NOT NULL DEFAULT '', domain_until INTEGER NOT NULL DEFAULT 0, domain_manual TEXT NOT NULL DEFAULT '', domain_note TEXT NOT NULL DEFAULT '', dns TEXT NOT NULL DEFAULT '', dns_now TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '',
 page_title TEXT NOT NULL DEFAULT '', base_hash TEXT NOT NULL DEFAULT '', base_text TEXT NOT NULL DEFAULT '', now_hash TEXT NOT NULL DEFAULT '', now_title TEXT NOT NULL DEFAULT '', now_text TEXT NOT NULL DEFAULT '', changed_at INTEGER NOT NULL DEFAULT 0,
 public_on INTEGER NOT NULL DEFAULT 0, public_slug TEXT NOT NULL UNIQUE, public_title TEXT NOT NULL DEFAULT '', created_by INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, UNIQUE(workspace_id,url));
CREATE INDEX IF NOT EXISTS ix_sites_due ON sites(next_at) WHERE verified_at>0 AND paused=0;
CREATE TABLE IF NOT EXISTS pulses(id INTEGER PRIMARY KEY, site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE, at INTEGER NOT NULL, ok INTEGER NOT NULL, ms INTEGER NOT NULL, status INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '', maint INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_pulses ON pulses(site_id,at);
CREATE TABLE IF NOT EXISTS days(site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE, day TEXT NOT NULL, up_s INTEGER NOT NULL DEFAULT 0, down_s INTEGER NOT NULL DEFAULT 0, n INTEGER NOT NULL DEFAULT 0, ms_sum INTEGER NOT NULL DEFAULT 0, score INTEGER NOT NULL DEFAULT -1, PRIMARY KEY(site_id,day));
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL, site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE, code TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL, evidence TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', assignee INTEGER NOT NULL DEFAULT 0, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, opened_at INTEGER NOT NULL, fixed_at INTEGER NOT NULL DEFAULT 0, reason TEXT NOT NULL DEFAULT '', accepted_until TEXT NOT NULL DEFAULT '', accepted_by INTEGER NOT NULL DEFAULT 0, UNIQUE(site_id,code,subject));
CREATE INDEX IF NOT EXISTS ix_findings ON findings(workspace_id,status);
CREATE TABLE IF NOT EXISTS finding_log(id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE, at INTEGER NOT NULL, user_id INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL, text TEXT NOT NULL, internal INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_finding_log ON finding_log(finding_id,id);
CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL, site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE, status TEXT NOT NULL DEFAULT 'open', cause TEXT NOT NULL, started_at INTEGER NOT NULL, opened_at INTEGER NOT NULL, acked_at INTEGER NOT NULL DEFAULT 0, acked_by INTEGER NOT NULL DEFAULT 0, resolved_at INTEGER NOT NULL DEFAULT 0, review TEXT NOT NULL DEFAULT '', review_public INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS ix_incident_one ON incidents(site_id) WHERE status<>'resolved';
CREATE INDEX IF NOT EXISTS ix_incidents ON incidents(workspace_id,id);
CREATE TABLE IF NOT EXISTS incident_log(id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE, at INTEGER NOT NULL, user_id INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL, text TEXT NOT NULL, public INTEGER NOT NULL DEFAULT 0, internal INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_incident_log ON incident_log(incident_id,id);
CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL, site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE, at INTEGER NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '', title TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'noted', by_user INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_changes ON changes(site_id,id);
CREATE TABLE IF NOT EXISTS scripts(site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE, host TEXT NOT NULL, known INTEGER NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, PRIMARY KEY(site_id,host));
CREATE TABLE IF NOT EXISTS maintenance(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL, site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE, title TEXT NOT NULL, starts INTEGER NOT NULL, ends INTEGER NOT NULL, public INTEGER NOT NULL DEFAULT 0, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_maintenance ON maintenance(site_id,ends);
CREATE TABLE IF NOT EXISTS channels(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL, secret TEXT NOT NULL DEFAULT '', level TEXT NOT NULL DEFAULT 'high', client_id INTEGER NOT NULL DEFAULT 0, quiet_from TEXT NOT NULL DEFAULT '', quiet_to TEXT NOT NULL DEFAULT '', through INTEGER NOT NULL DEFAULT 1, gap INTEGER NOT NULL DEFAULT 5, active INTEGER NOT NULL DEFAULT 1, last_sent INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL, channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE, site_id INTEGER NOT NULL DEFAULT 0, dedupe TEXT NOT NULL, kind TEXT NOT NULL, urgent INTEGER NOT NULL DEFAULT 0, subject TEXT NOT NULL, body TEXT NOT NULL, link TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'queued', due_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '', sent_at INTEGER NOT NULL DEFAULT 0, bundle TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, UNIQUE(channel_id,dedupe));
CREATE INDEX IF NOT EXISTS ix_alerts_due ON alerts(status,due_at);
CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL, client_id INTEGER NOT NULL, month TEXT NOT NULL, intro TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'draft', data TEXT NOT NULL, token TEXT NOT NULL UNIQUE, link_on INTEGER NOT NULL DEFAULT 0, shared_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, UNIQUE(workspace_id,client_id,month));
CREATE TABLE IF NOT EXISTS agency(workspace_id INTEGER PRIMARY KEY, name TEXT NOT NULL, logo TEXT NOT NULL, line TEXT NOT NULL DEFAULT '', timezone TEXT NOT NULL DEFAULT 'UTC');
CREATE TABLE IF NOT EXISTS client_people(workspace_id INTEGER NOT NULL, client_id INTEGER NOT NULL, email TEXT NOT NULL, PRIMARY KEY(workspace_id,client_id,email));
`

type service struct {
	a     *platform.App
	p     *probe.Prober
	world *demoweb.World // only in demo mode
	bg    context.Context
	slots chan struct{} // limits how many sites are looked at together
	mu    sync.Mutex
	busy  map[int64]bool
	now   func() time.Time
	// mail sends one message; tests replace it
	mail func(to, subject, body string)
}

func newService(bg context.Context, a *platform.App) (*service, error) {
	s := &service{a: a, bg: bg, slots: make(chan struct{}, 8), busy: map[int64]bool{}, now: time.Now, mail: a.MailPrivate}
	s.p = &probe.Prober{Agent: "NightlatchMonitor/1.0 (+" + a.Cfg.BaseURL + "/faq)"}
	if a.Cfg.Demo {
		w, err := demoweb.New(demoweb.Sites())
		if err != nil {
			return nil, err
		}
		s.world = w
		s.p.Dial, s.p.Roots, s.p.DNS, s.p.RDAP, s.p.Zones = w.Dial, w.Roots(), w, "https://rdap.test", []string{"blocklist.test"}
		return s, nil
	}
	s.p.Dial, s.p.DNS, s.p.RDAP = safenet.Dialer(a.Cfg.AllowPrivateNet), probe.SystemDNS(a.Cfg.DNSServer), a.Cfg.RDAPURL
	for _, z := range strings.Split(a.Cfg.BlocklistZones, ",") {
		if z = strings.Trim(strings.TrimSpace(z), "."); z != "" {
			s.p.Zones = append(s.p.Zones, z)
		}
	}
	return s, nil
}

var running *service // used by Seed, which the start-up code calls with the application only

// Setup registers modules, pages and background work.
func Setup(bg context.Context, a *platform.App) error {
	s, err := newService(bg, a)
	if err != nil {
		return err
	}
	running = s
	for _, m := range s.modules() {
		if err := a.AddResource(m); err != nil {
			return err
		}
	}
	if _, err := a.DB.Exec(schema); err != nil {
		return err
	}
	if _, err := a.DB.Exec("UPDATE alerts SET status='queued' WHERE status='sending'"); err != nil {
		return err
	}
	s.siteRoutes()
	s.findingRoutes()
	s.incidentRoutes()
	s.alertRoutes()
	s.reportRoutes()
	s.publicPages()
	s.apiRoutes()
	a.Dashboard = s.dashboard
	a.Panel = s.panel
	if a.Cfg.Demo && a.DB.Int("SELECT COUNT(*) FROM sites") > 0 {
		s.world.Change() // a restarted demo continues where it was
		s.publishProofs()
	}
	a.Every(bg, 3*time.Second, func(context.Context) { s.tick() })
	a.Every(bg, 5*time.Second, func(c context.Context) { s.deliver(c) })
	a.Every(bg, time.Hour, func(context.Context) { s.tidy() })
	return nil
}

func (s *service) modules() []*platform.Resource {
	return []*platform.Resource{
		{Key: "clients", Title: "Clients", Singular: "client", Order: "name", Read: "editor", Write: "manager", Desc: "The businesses whose websites you look after. Sites, reports and access are grouped by client.", Fields: []platform.Field{
			{Name: "name", Label: "Business", Type: "text", Required: true, List: true},
			{Name: "contact", Label: "Contact person", Type: "text", List: true},
			{Name: "email", Label: "Email", Type: "text", List: true, Help: "Monthly reports are sent to this address."},
			{Name: "phone", Label: "Phone", Type: "text", List: true, Help: "Shown next to an incident, so that nobody has to look for it."},
			{Name: "note", Label: "Notes for the team", Type: "textarea", Help: "Clients do not see this."},
		}, Before: func(ws, id int64) error {
			if n := a1(s.a.DB, "SELECT COUNT(*) FROM sites WHERE workspace_id=? AND client_id=?", ws, id); n > 0 {
				return oops(fmt.Sprintf("This client still has %d sites. Move or delete them first.", n))
			}
			_, err := s.a.DB.Run("DELETE FROM client_people WHERE workspace_id=? AND client_id=?", ws, id)
			return err
		}, Show: s.clientPage},
		{Key: "work", Title: "Work log", Singular: "entry", Order: "day DESC, id DESC", Read: "editor", Write: "editor", Desc: "What you did for a client. Entries of the month appear in the report, so that care plans explain themselves.", Fields: []platform.Field{
			{Name: "title", Label: "What was done", Type: "text", Required: true, List: true, Help: "Write it the way the client should read it."},
			{Name: "client", Label: "Client", Type: "ref", Ref: "clients", Required: true, List: true},
			{Name: "day", Label: "Day", Type: "date", Required: true, List: true},
			{Name: "minutes", Label: "Minutes", Type: "number", List: true},
			{Name: "note", Label: "Internal note", Type: "textarea", Help: "Not part of the report."},
		}, Check: func(_ *ctx, r Row) error {
			if m := r.I("minutes"); m < 0 || m > 6000 {
				return oops("Enter the minutes as a number between 0 and 6000.")
			}
			return nil
		}},
	}
}

func a1(db *platform.DB, q string, args ...any) int64 { return db.Int(q, args...) }

func (s *service) tx(fn func(*sql.Tx) error) error {
	t, err := s.a.DB.Begin()
	if err != nil {
		return err
	}
	if err := fn(t); err != nil {
		_ = t.Rollback()
		return err
	}
	return t.Commit()
}

func (s *service) live(ws int64, event string) {
	s.a.Hub.Publish(fmt.Sprintf("ws:%d", ws), event, Row{})
}

func (s *service) fault(where string, err error) {
	if err != nil {
		slog.Error(where, "err", err)
	}
}

// view is what the person or key behind a request may see. Clients see the
// sites of the businesses their email address is linked to, and nothing else.
type view struct {
	ws      int64
	all     bool
	clients []int64
	staff   bool // sees internal notes
}

func (s *service) see(c *ctx) view {
	v := view{ws: c.WSID()}
	switch {
	case c.Key == nil:
		v.all = c.Can("editor")
	case c.Key.I("client_id") > 0:
		v.clients = []int64{c.Key.I("client_id")}
		return v
	default:
		v.all = c.Creator != "viewer" && c.Creator != ""
	}
	v.staff = v.all
	if !v.all {
		rs, _ := s.a.DB.All("SELECT client_id FROM client_people WHERE workspace_id=? AND email=?", v.ws, strings.ToLower(c.User.S("email")))
		for _, r := range rs {
			v.clients = append(v.clients, r.I("client_id"))
		}
	}
	return v
}

// may returns a condition on the given columns. The numbers come from the database, not from the request.
func (v view) may(wsCol, clientCol string) string {
	q := wsCol + "=" + strconv.FormatInt(v.ws, 10)
	if v.all {
		return q
	}
	ids := []string{"-1"}
	for _, c := range v.clients {
		ids = append(ids, strconv.FormatInt(c, 10))
	}
	return q + " AND " + clientCol + " IN (" + strings.Join(ids, ",") + ")"
}

func (v view) sites() string { return v.may("s.workspace_id", "s.client_id") }

const siteSQL = "SELECT s.*,COALESCE(cl.name,'') AS client, (SELECT COUNT(*) FROM maintenance m WHERE m.site_id=s.id AND m.starts<=unixepoch() AND m.ends>unixepoch()) AS maint, COALESCE((SELECT i.id FROM incidents i WHERE i.site_id=s.id AND i.status<>'resolved'),0) AS incident FROM sites s LEFT JOIN clients cl ON cl.id=s.client_id WHERE "

func (s *service) site(c *ctx) (Row, error) { return s.siteBy(s.see(c), c.ID("id")) }

func (s *service) siteBy(v view, id int64) (Row, error) {
	r, err := s.a.DB.One(siteSQL+"s.id=? AND "+v.sites(), id)
	if err == nil && r == nil {
		err = platform.ErrNotFound
	}
	return r, err
}

func (s *service) agency(ws int64) Row {
	r, _ := s.a.DB.One("SELECT * FROM agency WHERE workspace_id=?", ws)
	if r == nil {
		w, _ := s.a.DB.One("SELECT name FROM workspaces WHERE id=?", ws)
		n := w.S("name")
		r = Row{"workspace_id": ws, "name": n, "logo": n, "line": "", "timezone": "UTC"}
	}
	return r
}

func zone(ag Row) *time.Location {
	if l, err := time.LoadLocation(ag.S("timezone")); err == nil {
		return l
	}
	return time.UTC
}

// staff returns the people who can work on findings.
func (s *service) staff(ws int64) []Row {
	rs, _ := s.a.DB.All("SELECT u.id,u.name FROM members m JOIN users u ON u.id=m.user_id WHERE m.workspace_id=? AND m.role<>'viewer' AND u.status='active' ORDER BY u.name", ws)
	return rs
}

// tell puts a message into the app for the team and for the clients who may see the site.
func (s *service) tell(site Row, title, href string) {
	rs, _ := s.a.DB.All("SELECT m.user_id FROM members m JOIN users u ON u.id=m.user_id WHERE m.workspace_id=?1 AND (m.role<>'viewer' OR EXISTS(SELECT 1 FROM client_people p WHERE p.workspace_id=?1 AND p.client_id=?2 AND p.email=lower(u.email)))", site.I("workspace_id"), site.I("client_id"))
	for _, r := range rs {
		s.a.Notify(r.I("user_id"), title, href)
	}
}

// cleanAddress accepts the address of a website without a path to somewhere else.
func cleanAddress(in string) (string, string, error) {
	in = strings.TrimSpace(in)
	if in != "" && !strings.Contains(in, "://") {
		in = "https://" + in
	}
	u, err := url.Parse(in)
	bad := oops("Enter the address of a website, such as https://example.com.")
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || len(in) > 300 {
		return "", "", bad
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if !hostRe.MatchString(host) {
		return "", "", bad
	}
	if p := u.Port(); p != "" && !(p == "443" && u.Scheme == "https" || p == "80" && u.Scheme == "http") {
		return "", "", oops("Only the usual ports 80 and 443 are checked.")
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return u.Scheme + "://" + host + path, host, nil
}

var errGone = errors.New("the site was deleted")

func (s *service) panel(c *ctx, d Row) {
	v := s.see(c)
	d["Demo"] = s.world != nil
	d["OpenIncidents"] = s.a.DB.Int("SELECT COUNT(*) FROM incidents i JOIN sites s ON s.id=i.site_id WHERE i.status<>'resolved' AND " + v.sites())
}
