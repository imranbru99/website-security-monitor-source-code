package demoweb

import (
	"net/http"
	"time"
)

func mail(host, dmarc string, caa bool) map[string][]string {
	z := map[string][]string{host + " MX": {"10 mail." + host}, host + " TXT": {"v=spf1 mx -all"}}
	if dmarc != "" {
		z["_dmarc."+host+" TXT"] = []string{"v=DMARC1; p=" + dmarc + "; rua=mailto:post@" + host}
	}
	if caa {
		z[host+" CAA"] = []string{"issue demo-trust.test"}
	}
	return z
}

// Sites is the fictional neighbourhood of the demo.
func Sites() []Site {
	return []Site{
		{Host: "marlowbakery.test", Title: "Marlow Bakery", Safe: true, Base: 140 * time.Millisecond, CertDays: 64, DomainDays: 301, Zone: mail("marlowbakery.test", "none", false),
			Body: []string{"Sourdough, rye and morning buns from our wood oven.", "Open Tuesday to Sunday from 7:00. Order bread for collection by phone.", "Find us at 4 Mill Lane, Marlow Green."}},
		{Host: "kestrelcycles.test", Title: "Kestrel Cycles", Base: 420 * time.Millisecond, CertDays: 41, DomainDays: 188, Outage: 40 * time.Minute, Zone: mail("kestrelcycles.test", "quarantine", false),
			Head:    `<meta name="generator" content="WordPress 6.2.1"><script src="/js/jquery-1.12.4.min.js"></script>`,
			Header:  http.Header{"X-Powered-By": {"PHP/7.4.33"}},
			Cookies: []string{"cart_session=x; Path=/", "seen_banner=1; Path=/"},
			Body:    []string{"Used and new bikes, serviced in our own workshop.", "Book a service online or bring your bike before 10:00.", `Our workshop in pictures: <img src="http://kestrelcycles.test/img/workshop.jpg" alt="">`}},
		{Host: "harbourdental.test", Title: "Harbour Dental Practice", Base: 210 * time.Millisecond, CertDays: 5, DomainDays: 412,
			Header:    http.Header{"X-Content-Type-Options": {"nosniff"}, "X-Frame-Options": {"SAMEORIGIN"}, "Strict-Transport-Security": {"max-age=31536000"}},
			Zone:      map[string][]string{"harbourdental.test MX": {"10 mx1.harbourmail.test"}},
			LaterZone: map[string][]string{"harbourdental.test MX": {"5 in.parcel-post.test"}},
			Body:      []string{"Check-ups, hygiene and emergency appointments.", "New patients are welcome. Call us between 8:30 and 17:00.", "Parking is behind the building."}},
		{Host: "fenwickrowe.test", Title: "Fenwick and Rowe Solicitors", Base: 260 * time.Millisecond, CertDays: 77, DomainDays: 96, Plain: true, OldTLS: true, Files: []string{"/.env"}, Zone: mail("fenwickrowe.test", "reject", true),
			Header: http.Header{"X-Frame-Options": {"DENY"}, "Referrer-Policy": {"same-origin"}},
			Body:   []string{"Conveyancing, wills and employment law.", "The first conversation is free of charge.", "Office hours: Monday to Friday, 9:00 to 17:30."}},
		{Host: "lindgrenjoinery.test", Title: "Lindgren Joinery", Base: 180 * time.Millisecond, CertDays: 58, DomainDays: 23, Safe: true, LaterScript: "https://cdn-stat-loader.test/l.js", Zone: mail("lindgrenjoinery.test", "reject", true),
			Head: `<script src="https://maps.streetplan.test/embed.js"></script>`,
			Body: []string{"Staircases, kitchens and windows made to measure.", "Every piece is drawn, built and fitted by the same two people.", "Visit the workshop on the first Saturday of the month."}},
		{Host: "tidewatercafe.test", Title: "Tidewater Café", Base: 330 * time.Millisecond, CertDays: 33, DomainDays: 130, Listed: true, Zone: mail("tidewatercafe.test", "quarantine", false),
			Header: http.Header{"X-Content-Type-Options": {"nosniff"}, "Strict-Transport-Security": {"max-age=15552000"}, "X-Frame-Options": {"SAMEORIGIN"}},
			Body:   []string{"Breakfast until noon, soup and sandwiches after that.", "Dogs are welcome on the terrace.", "Private events from 12 to 40 guests. Ask at the counter."},
			Later:  []string{"Breakfast until noon, soup and sandwiches after that.", "Best online casino bonus without deposit, play now and win big.", "Cheap replica watches with free delivery.", "Online casino, betting, slots, fast loans without questions."}},
		{Host: "oakandwire.test", Title: "Oak and Wire Studio", Safe: true, Base: 95 * time.Millisecond, CertDays: 80, DomainDays: 344, Zone: mail("oakandwire.test", "reject", true),
			Body: []string{"We build and look after websites for small businesses.", "Care plans include updates, backups and monitoring.", "Write to studio@oakandwire.test."}},
		{Host: "petalandpost.test", Title: "Petal and Post", Base: 160 * time.Millisecond, CertDays: 49, DomainDays: 210, Zone: mail("petalandpost.test", "", false),
			Body: []string{"Letterbox flowers, picked the same morning.", "Order before 14:00 for delivery tomorrow."}},
		{Host: "northquayrooms.test", Title: "North Quay Rooms", Base: 240 * time.Millisecond, CertDays: 52, DomainDays: 275, Safe: true, Zone: mail("northquayrooms.test", "quarantine", true),
			Body: []string{"Six quiet rooms above the harbour.", "Breakfast is served from 7:30 to 10:30."}},
	}
}
