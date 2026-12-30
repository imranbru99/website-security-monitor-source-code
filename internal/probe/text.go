package probe

import (
	"crypto/sha256"
	"encoding/hex"
	"html"
	"regexp"
	"strings"
)

var (
	dropRe  = regexp.MustCompile(`(?is)<(script|style|noscript|svg|template)\b.*?</(script|style|noscript|svg|template)>|<!--.*?-->`)
	blockRe = regexp.MustCompile(`(?i)</?(p|div|br|li|h[1-6]|tr|td|section|article|header|footer|nav|main|ul|ol|a|button|option)\b[^>]*>`)
	tagRe   = regexp.MustCompile(`<[^>]*>`)
	spaceRe = regexp.MustCompile(`[\s\x{00a0}]+`)
	numRe   = regexp.MustCompile(`\d+`)
)

// Title returns the title of a page.
func Title(body string) string {
	if m := titleRe.FindStringSubmatch(body); m != nil {
		return clip(strings.TrimSpace(spaceRe.ReplaceAllString(html.UnescapeString(m[1]), " ")), 200)
	}
	return ""
}

// Lines returns the visible text of a page, line by line.
func Lines(body string) []string {
	if i := strings.Index(strings.ToLower(body), "<body"); i >= 0 {
		body = body[i:]
	}
	body = tagRe.ReplaceAllString(blockRe.ReplaceAllString(dropRe.ReplaceAllString(body, " "), "\n"), "")
	out, size := []string{}, 0
	for _, l := range strings.Split(html.UnescapeString(body), "\n") {
		if l = clip(strings.TrimSpace(spaceRe.ReplaceAllString(l, " ")), 400); l == "" {
			continue
		}
		if size += len(l); size > 40000 || len(out) >= 800 {
			break
		}
		out = append(out, l)
	}
	return out
}

// normal makes lines comparable: counters, clocks and dates change without a person changing the page.
func normal(l string) string { return numRe.ReplaceAllString(strings.ToLower(l), "#") }

// Fingerprint is a hash of the normalised text.
func Fingerprint(title string, lines []string) string {
	h := sha256.New()
	h.Write([]byte(normal(title)))
	for _, l := range lines {
		h.Write([]byte("\n" + normal(l)))
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// Edit is one line of a comparison. Kind is "+", "-" or " ".
type Edit struct{ Kind, Text string }

// Diff compares two texts line by line and returns how much of the text is different, from 0 to 1.
func Diff(a, b []string) ([]Edit, float64) {
	n, m := len(a), len(b)
	l := make([][]int, n+1)
	for i := range l {
		l[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if normal(a[i]) == normal(b[j]) {
				l[i][j] = l[i+1][j+1] + 1
			} else {
				l[i][j] = max(l[i+1][j], l[i][j+1])
			}
		}
	}
	out, i, j, changed, all := []Edit{}, 0, 0, 0, 0
	add := func(k, s string) {
		out = append(out, Edit{k, s})
		n := len([]rune(s)) + 1
		all += n
		if k != " " {
			changed += n
		} else {
			all += n // unchanged text exists on both sides
		}
	}
	for i < n || j < m {
		switch {
		case i < n && j < m && normal(a[i]) == normal(b[j]):
			add(" ", b[j])
			i, j = i+1, j+1
		case j >= m || i < n && l[i+1][j] >= l[i][j+1]:
			add("-", a[i])
			i++
		default:
			add("+", b[j])
			j++
		}
	}
	if all == 0 {
		return out, 0
	}
	return out, float64(changed) / float64(all)
}

var defacedRe = regexp.MustCompile(`(?i)\b(hacked by|h4cked|defaced by|0wned by|owned by .{0,30} team|pwned)\b`)

// Defaced returns wording that vandals leave behind, or nothing.
func Defaced(title string, lines []string) string {
	return defacedRe.FindString(title + "\n" + strings.Join(lines, "\n"))
}
