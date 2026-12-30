package demoweb

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/imranbru99/website-security-monitor-source-code/internal/probe"
)

func TestWorld(t *testing.T) {
	w, err := New(Sites())
	if err != nil {
		t.Fatal(err)
	}
	w.Quick(true)
	p := &probe.Prober{Dial: w.Dial, Roots: w.Roots(), DNS: w, RDAP: "https://rdap.test", Zones: []string{"blocklist.test"}, Agent: "test"}
	codes := func(host string) string {
		home := p.Home(context.Background(), "https://"+host+"/")
		if ok, why := home.Works(""); !ok {
			t.Fatal(host, why)
		}
		s := p.Inspect(context.Background(), "https://"+host+"/", "", home)
		out := []string{}
		for _, f := range s.Findings {
			out = append(out, f.Code)
		}
		if s.Domain != host || s.DomainEnds.IsZero() || len(s.Notes) > 0 {
			t.Errorf("%s: %+v", host, s)
		}
		slices.Sort(out)
		return strings.Join(slices.Compact(out), " ")
	}
	for host, want := range map[string]string{
		"oakandwire.test":    "",
		"fenwickrowe.test":   "exposed_file hdr_csp hdr_hsts hdr_nosniff no_redirect tls_old",
		"harbourdental.test": "caa_missing cert_expiring dmarc_missing hdr_csp hdr_referrer spf_missing",
		"kestrelcycles.test": "caa_missing cookie hdr_csp hdr_frame hdr_hsts hdr_nosniff hdr_referrer mixed_media software_old software_shown",
	} {
		if got := codes(host); got != want {
			t.Errorf("%s\n got %s\nwant %s", host, got, want)
		}
	}
	w.Change()
	if got := codes("tidewatercafe.test"); !strings.Contains(got, "blocklisted") {
		t.Error("the blocklist entry was not found:", got)
	}
	if ok, why := p.Home(context.Background(), "https://kestrelcycles.test/").Works(""); ok || !strings.Contains(why, "503") {
		t.Error("the outage is not seen:", why)
	}
	if pg := p.Home(context.Background(), "https://example.com/"); !errors.Is(pg.Err, ErrOutside) {
		t.Error("a real website was contacted", pg.Err)
	}
	w.Publish("petalandpost.test", "abc")
	if how, ok := p.Prove(context.Background(), "https://petalandpost.test/", "abc"); !ok || how != "file" {
		t.Error("proof file not found")
	}
}
