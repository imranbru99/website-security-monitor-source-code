package app

import (
	"encoding/json"
	"fmt"
	"html/template"
	"math"
	"strings"
	"time"
)

// Day is one bar of the uptime strip.
type Day struct {
	Day      string
	Up, Down int64
	Ms       int64 // average answer time
	Score    int64
}

// Class tells the state of a day.
func (d Day) Class() string {
	switch {
	case d.Up+d.Down == 0:
		return "none"
	case d.Down == 0:
		return "ok"
	case d.Down < 600:
		return "some"
	}
	return "bad"
}

// Text describes the day for the tooltip and for screen readers.
func (d Day) Text() string {
	t, _ := time.Parse("2006-01-02", d.Day)
	out := t.Format("2 January") + ": "
	switch d.Class() {
	case "none":
		return out + "not checked"
	case "ok":
		return out + "no interruption"
	}
	return out + "down for " + span(d.Down)
}

// Strip is the uptime of several days.
type Strip []Day

// Uptime returns the share of checked time in which the site worked.
func (s Strip) Uptime() string {
	up, down := int64(0), int64(0)
	for _, d := range s {
		up, down = up+d.Up, down+d.Down
	}
	return share(up, down)
}

func share(up, down int64) string {
	if up+down == 0 {
		return "–"
	}
	p := float64(up) / float64(up+down) * 100
	if down > 0 { // never round an outage away
		p = math.Min(math.Floor(p*100)/100, 99.99)
		return fmt.Sprintf("%.2f%%", p)
	}
	return "100%"
}

// Bars draws one bar per day.
func (s Strip) Bars() template.HTML {
	var b strings.Builder
	w := 10
	fmt.Fprintf(&b, `<svg class="strip" viewBox="0 0 %d 32" preserveAspectRatio="none" role="img" aria-label="Uptime of the last %d days: %s">`, len(s)*w, len(s), s.Uptime())
	for i, d := range s {
		y, h := 0, 32
		if d.Class() == "none" {
			y, h = 12, 8
		}
		fmt.Fprintf(&b, `<g><title>%s</title><rect class="hit" x="%d" y="0" width="%d" height="32"/><rect class="d-%s" x="%d" y="%d" width="%d" height="%d" rx="2"/></g>`, template.HTMLEscapeString(d.Text()), i*w, w, d.Class(), i*w+1, y, w-2, h)
	}
	b.WriteString("</svg>")
	return template.HTML(b.String())
}

func (s *service) strip(site int64, n int, until time.Time) Strip {
	from := until.AddDate(0, 0, 1-n).UTC().Format("2006-01-02")
	rs, _ := s.a.DB.All("SELECT * FROM days WHERE site_id=? AND day>=? AND day<=?", site, from, until.UTC().Format("2006-01-02"))
	by := map[string]Row{}
	for _, r := range rs {
		by[r.S("day")] = r
	}
	out := make(Strip, 0, n)
	for i := n - 1; i >= 0; i-- {
		k := until.AddDate(0, 0, -i).UTC().Format("2006-01-02")
		r := by[k]
		d := Day{Day: k, Up: r.I("up_s"), Down: r.I("down_s"), Score: -1}
		if r != nil {
			d.Score = r.I("score")
		}
		if r.I("n") > 0 {
			d.Ms = r.I("ms_sum") / r.I("n")
		}
		out = append(out, d)
	}
	return out
}

// Spot is one point of a line. V below zero marks a gap.
type Spot struct {
	At int64
	V  int64
}

// lineChart draws answer times. The points are also handed to the script that shows values on hover.
func lineChart(w float64, ps []Spot, from, to int64, label func(int64) string, name string) template.HTML {
	const h, left, right, top, bottom = 230.0, 58.0, 14.0, 12.0, 26.0
	mx := int64(1)
	for _, p := range ps {
		mx = max(mx, p.V)
	}
	step := int64(50)
	for _, c := range []int64{50, 100, 200, 250, 500, 1000, 2000, 5000, 10000} {
		if step = c; mx <= c*4 {
			break
		}
	}
	topV := (mx + step - 1) / step * step
	x := func(t int64) float64 { return left + float64(t-from)/float64(max(to-from, 1))*(w-left-right) }
	y := func(v int64) float64 { return top + (1-float64(v)/float64(topV))*(h-top-bottom) }
	var b strings.Builder
	type pt struct {
		X, Y float64
		T, V string
	}
	pts := []pt{}
	path, pen := "", false
	for _, p := range ps {
		if p.V < 0 {
			pen = false
			pts = append(pts, pt{math.Round(x(p.At)*10) / 10, y(0), label(p.At), "no answer"})
			continue
		}
		c := "L"
		if !pen {
			c = "M"
		}
		pen = true
		path += fmt.Sprintf("%s%.1f %.1f", c, x(p.At), y(p.V))
		pts = append(pts, pt{math.Round(x(p.At)*10) / 10, math.Round(y(p.V)*10) / 10, label(p.At), fmt.Sprintf("%d ms", p.V)})
	}
	js, _ := json.Marshal(pts)
	fmt.Fprintf(&b, `<div class="chart" data-chart="%s"><svg viewBox="0 0 %.0f %.0f" role="img" aria-label="%s">`, template.HTMLEscapeString(string(js)), w, h, template.HTMLEscapeString(name))
	for v := int64(0); v <= topV; v += step {
		fmt.Fprintf(&b, `<line class="grid" x1="%.0f" x2="%.0f" y1="%.1f" y2="%.1f"/><text x="%.0f" y="%.1f" text-anchor="end">%d ms</text>`, left, w-right, y(v), y(v), left-8, y(v)+4, v)
	}
	for i := range 5 {
		t := from + (to-from)*int64(i)/4
		anchor := "middle"
		if i == 0 {
			anchor = "start"
		} else if i == 4 {
			anchor = "end"
		}
		fmt.Fprintf(&b, `<text x="%.1f" y="%.0f" text-anchor="%s">%s</text>`, x(t), h-6, anchor, label(t))
	}
	fmt.Fprintf(&b, `<path class="line" d="%s"/><line class="cross" y1="%.0f" y2="%.0f" hidden/><circle class="spot" r="5" hidden/></svg><output hidden></output></div>`, path, top, h-bottom)
	return template.HTML(b.String())
}

// speed returns the answer times of a site: single checks for a day, hourly averages for a week, daily ones beyond that.
func (s *service) speed(site int64, span string, w float64) template.HTML {
	now := s.now().Unix()
	ps := []Spot{}
	switch span {
	case "90d":
		for _, d := range s.strip(site, 90, s.now()) {
			t, _ := time.Parse("2006-01-02", d.Day)
			if d.Ms > 0 {
				ps = append(ps, Spot{t.Unix(), d.Ms})
			}
		}
		return lineChart(w, ps, now-89*86400, now, func(t int64) string { return time.Unix(t, 0).UTC().Format("2 Jan") }, "Daily average answer time over 90 days")
	case "7d":
		rs, _ := s.a.DB.All("SELECT at/3600*3600 AS t, CAST(AVG(CASE WHEN ok=1 THEN ms END) AS INTEGER) AS v FROM pulses WHERE site_id=? AND at>? GROUP BY 1 ORDER BY 1", site, now-7*86400)
		ps = spots(rs)
		return lineChart(w, ps, now-7*86400, now, func(t int64) string { return time.Unix(t, 0).UTC().Format("Mon 15:04") }, "Hourly average answer time over 7 days")
	}
	rs, _ := s.a.DB.All("SELECT at/900*900 AS t, CAST(AVG(CASE WHEN ok=1 THEN ms END) AS INTEGER) AS v FROM pulses WHERE site_id=? AND at>? GROUP BY 1 ORDER BY 1", site, now-86400)
	return lineChart(w, spots(rs), now-86400, now, func(t int64) string { return time.Unix(t, 0).UTC().Format("15:04") }, "Answer time over 24 hours")
}

func spots(rs []Row) []Spot {
	out := []Spot{}
	for _, r := range rs {
		v := int64(-1)
		if r["v"] != nil {
			v = r.I("v")
		}
		out = append(out, Spot{r.I("t"), v})
	}
	return out
}
