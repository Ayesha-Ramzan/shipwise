package report

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// htmlCSS is the only style of the page. It is inline so the report is one file that works offline
// and in an email attachment. Keep it free of urls, imports and @font-face: nothing is fetched.
// (It also avoids width-percent rules: the wording rule bans "100%" in every output.)
const htmlCSS = `
:root{color-scheme:light dark;--bg:#fff;--fg:#1f2328;--muted:#59636e;--line:#d1d9e0;--panel:#f6f8fa;
--critical:#8250df;--high:#cf222e;--medium:#9a6700;--low:#0969da;--info:#59636e;--add:#1a7f37;--del:#cf222e}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;--line:#3d444d;--panel:#151b23;
--critical:#d2a8ff;--high:#ff7b72;--medium:#e3b341;--low:#79c0ff;--info:#9198a1;--add:#56d364;--del:#ff7b72}}
body{margin:0 auto;max-width:62rem;padding:1.5rem;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif}
h1{font-size:1.6rem;margin:0 0 .5rem}h2{font-size:1.25rem;margin:2rem 0 .75rem;border-bottom:1px solid var(--line);padding-bottom:.25rem}
h3{font-size:1.05rem;margin:0 0 .5rem}
.muted{color:var(--muted)}code,pre{font:.9rem/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
dl.meta{display:grid;grid-template-columns:max-content 1fr;gap:.15rem 1rem;margin:0}dl.meta dt{color:var(--muted)}dl.meta dd{margin:0}
table{border-collapse:collapse}th,td{text-align:left;padding:.3rem .9rem .3rem 0;vertical-align:middle}
th{color:var(--muted);font-weight:600;border-bottom:1px solid var(--line)}td.num{font-variant-numeric:tabular-nums;white-space:nowrap}
progress{width:8rem;height:.7rem}
article{border:1px solid var(--line);border-left-width:.35rem;border-radius:.4rem;background:var(--panel);padding:.75rem 1rem;margin:.75rem 0}
article.critical{border-left-color:var(--critical)}article.high{border-left-color:var(--high)}
article.medium{border-left-color:var(--medium)}article.low{border-left-color:var(--low)}article.info{border-left-color:var(--info)}
article dl{display:grid;grid-template-columns:6.5rem 1fr;gap:.2rem 1rem;margin:0}article dt{color:var(--muted)}article dd{margin:0;overflow-wrap:anywhere}
.sev{font-size:.75rem;font-weight:700;letter-spacing:.04em;padding:.1rem .4rem;border:1px solid currentColor;border-radius:.3rem;margin-right:.4rem}
.sev.critical{color:var(--critical)}.sev.high{color:var(--high)}.sev.medium{color:var(--medium)}.sev.low{color:var(--low)}.sev.info{color:var(--info)}
pre.diff{margin:.75rem 0 0;padding:.5rem .75rem;border:1px solid var(--line);border-radius:.3rem;overflow-x:auto;background:var(--bg)}
pre.diff .add{color:var(--add)}pre.diff .del{color:var(--del)}pre.diff .hunk,pre.diff .file{color:var(--muted)}
ul.plain{padding-left:1.2rem}footer{margin-top:2.5rem;color:var(--muted);font-size:.9rem}
@media print{body{max-width:none}article{break-inside:avoid}}
`

// htmlCSP forbids everything except this page's own style element, matched by hash. The page has no
// script, so even an unescaped finding field could not run code; this is the second wall behind
// html/template's escaping. A hash (not 'unsafe-inline') keeps the policy meaningful.
func htmlCSP() string {
	sum := sha256.Sum256([]byte(htmlCSS))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

const htmlTemplates = `
{{define "page"}}<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{{.CSP}}">
<title>{{.Heading}} — {{.Project.Root}}</title>
<style>{{.CSS}}</style>
</head>
<body>
<header>
<h1>{{.Heading}}</h1>
<dl class="meta">
<dt>Project</dt><dd>{{.Project.Root}}</dd>
<dt>Stack</dt><dd>languages {{list .Project.Languages}}; frameworks {{list .Project.Frameworks}}</dd>
<dt>Date</dt><dd>{{.Date}}</dd>
</dl>
</header>
<main>
<section>
<h2>Score — known checks passing</h2>
{{template "score" .Rows}}
</section>
{{if .GuardServers}}<section>
<h2>MCP servers ({{len .GuardServers}})</h2>
{{range .GuardServers}}<article>
<h3>{{.Name}} <span class="muted">({{.Config}})</span></h3>
<p>Grade {{.Grade}} · {{.Score.Pass}} of {{.Score.Total}} known checks pass</p>
{{if .NotChecked}}<ul class="plain">{{range .NotChecked}}<li>{{.Tool}} not checked: {{.Reason}}</li>{{end}}</ul>{{end}}
</article>{{end}}
</section>
{{end}}{{range .Sections}}<section>
<h2>{{.Title}} ({{len .Cards}})</h2>
{{if .Intro}}<p class="muted">{{.Intro}}</p>{{end}}{{if and (not .Cards) .Empty}}<p>{{.Empty}}</p>{{end}}
{{range .Cards}}{{template "finding" .}}{{end}}</section>
{{end}}{{if .NotConfirmed}}<section>
<h2>Not confirmed ({{len .NotConfirmed}})</h2>
<p class="muted">Gone from the report, but the check that found them did not run again, so they are not counted as fixed.</p>
<ul class="plain">{{range .NotConfirmed}}<li><code>{{.Location}}</code> {{.Title}} <span class="muted">({{.Tool}})</span></li>{{end}}</ul>
</section>
{{if .ShowManual}}<section>
<h2>Manual items ({{len .Manual}})</h2>
{{if not .Manual}}<p>none — every open finding has a suggested or applied fix</p>{{end}}<ul class="plain">{{range .Manual}}<li><span class="sev {{.Severity}}">{{upper .Severity}}</span> <code>{{.Location}}</code> {{.Title}}<br><span class="muted">{{orMissing .Solution "no solution described by the tool"}}</span></li>{{end}}</ul>
</section>
{{end}}<section>
<h2>Not checked ({{len .NotChecked}})</h2>
{{if .NoChecks}}<p>everything — no check ran (no scanner applies or none is installed)</p>{{else if not .NotChecked}}<p>none — every check that applies ran</p>{{end}}
<ul class="plain">{{range .NotChecked}}<li><strong>{{.Tool}}</strong>: {{.Reason}}</li>{{end}}</ul>
</section>
</main>
<footer>
{{range .Footer}}<div>{{.}}</div>
{{end}}<div>Score means the share of the checks Shipwise knows about that passed. A check that did not run counts as not passing.</div>
</body>
</html>
{{end}}

{{define "score"}}{{if not .HasScore}}<p>not available — no check ran, so nothing was checked</p>{{else}}<table>
<thead><tr><th>Area</th>{{if .HasBefore}}<th>Before{{end}}<th>{{if .HasBefore}}After{{else}}Score{{end}}</th><th></th><th>Checks</th></tr></thead>
<tbody>
{{range .Rows}}<tr><td>{{.Name}}</td>{{if $.HasBefore}}<td class="num">{{.Before}}</td>{{end}}<td class="num">{{.After}}</td><td>{{if .HasValue}}<progress max="100" value="{{.Value}}">{{.After}}</progress>{{end}}</td><td class="muted">{{.Counts}}</td></tr>
{{end}}</tbody>
</table>{{end}}{{end}}

{{define "finding"}}<article class="{{.F.Severity}}">
<h3><span class="sev {{.F.Severity}}">{{upper .F.Severity}}</span>{{orMissing .F.Title "untitled finding"}}</h3>
<dl>
<dt>Where</dt><dd><code>{{.F.Location}}</code> <span class="muted">({{.F.Tool}} {{.F.RuleID}})</span></dd>
<dt>Risk</dt><dd>{{orMissing .F.Risk "not described by the tool"}}</dd>
<dt>Solution</dt><dd>{{orMissing .F.Solution "not described by the tool"}}</dd>
<dt>Fix</dt><dd>{{fixText .F .Resolved}}</dd>
{{if offerAutoFix .F .Resolved}}<dt>Auto-fix</dt><dd><code>shipwise fix --finding {{shellQuote .F.ID}}</code>{{remedyNote .F.Remedy}}</dd>
{{end}}</dl>
{{if .F.Fix.Diff}}<pre class="diff" aria-label="Code diff">{{range diffLines .F.Fix.Diff}}<span class="{{.Class}}">{{.Text}}</span>
{{end}}</pre>{{end}}
</article>
{{end}}
`

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"list":         list,
	"upper":        strings.ToUpper,
	"orMissing":    orMissing,
	"shellQuote":   shellQuote,
	"diffLines":    diffLines,
	"offerAutoFix": offerAutoFix,
	"remedyNote":   remedySummary,
	"fixText": func(f Finding, resolved bool) string {
		s := fixLabel(f.Fix.Status, resolved)
		if f.Fix.Note != "" {
			s += " — " + f.Fix.Note
		}
		return s
	},
}).Parse(htmlTemplates))

// card is one finding box: the finding and how to word its fix status.
type card struct {
	F        Finding
	Resolved bool
}

type htmlSection struct {
	Title, Intro, Empty string
	Cards               []card
}

type htmlScoreRow struct {
	Name, Before, After, Counts string
	Value                       int
	HasValue                    bool
}

type htmlScore struct {
	HasScore, HasBefore bool
	Rows                []htmlScoreRow
}

type htmlPage struct {
	CSP, Heading, Date string
	CSS                template.CSS
	Project            engine.Project
	Rows               htmlScore
	Sections           []htmlSection
	NotConfirmed       []Finding
	Manual             []Finding
	ShowManual         bool
	NotChecked         []engine.Skipped
	NoChecks           bool
	GuardServers       []GuardServer
	Footer             []string
}

func scoreRows(s Score) htmlScore {
	out := htmlScore{HasScore: s.Overall.Percent != nil, HasBefore: s.Before != nil}
	row := func(name string, b *Tally, a Tally) {
		r := htmlScoreRow{
			Name: name, Before: scoreText(b), After: scoreText(&a),
			Counts: fmt.Sprintf("%d of %d known checks pass · %d fail · %d not checked", a.Pass, a.Total, a.Fail, a.NotChecked),
		}
		if a.Total == 0 {
			r.Counts = "not checked in this run"
		}
		if a.Percent != nil {
			r.Value, r.HasValue = *a.Percent, true
		}
		out.Rows = append(out.Rows, r)
	}
	row("overall", s.Before, s.Overall)
	for _, c := range s.Categories {
		row(string(c.Category), c.Before, c.Tally)
	}
	return out
}

func cards(fs []Finding, resolved bool) []card {
	out := make([]card, 0, len(fs))
	for _, f := range fs {
		out = append(out, card{F: f, Resolved: resolved})
	}
	return out
}

func renderHTML(w io.Writer, pg htmlPage) error {
	pg.CSP, pg.CSS = htmlCSP(), template.CSS(htmlCSS)
	return htmlTmpl.ExecuteTemplate(w, "page", pg)
}

// WriteHTML writes the scan as one self-contained HTML file: inline CSS, no script, no external
// asset, readable offline. Every finding field goes through html/template escaping.
func WriteHTML(w io.Writer, p engine.Project, results []engine.Result, card engine.Scorecard, opts Options) error {
	r := Build(p, results, card, opts)
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	pg := htmlPage{
		Heading: "Shipwise scan report", Date: now.Format("2006-01-02"), Project: r.Project,
		Rows: scoreRows(r.Score), NotChecked: r.NotChecked, NoChecks: r.Score.Overall.Total == 0, GuardServers: r.GuardServers,
		Footer: []string{fmt.Sprintf("Checks: %d ran · %d pass · %d fail · %d not checked", r.Summary.Ran, r.Summary.Pass, r.Summary.Fail, r.Summary.NotChecked)},
	}
	empty := "none reported by the checks that runs"
	if r.Summary.Ran == 0 {
		empty = "none reported — but no check ran, so this means nothing"
	}
	// One section per severity keeps the same worst-first grouping as the terminal report.
	for sev := engine.SeverityCritical; sev >= engine.SeverityInfo; sev-- {
		var group []Finding
		for _, f := range r.Findings {
			if f.rank() == sev {
				group = append(group, f)
			}
		}
		if len(group) > 0 {
			pg.Sections = append(pg.Sections, htmlSection{Title: strings.ToUpper(sev.String()), Cards: cards(group, false)})
		}
	}
	if len(r.Findings) == 0 {
		pg.Sections = []htmlSection{{Title: "Findings", Empty: empty}}
	}
	return renderHTML(w, pg)
}

// WriteCompareHTML writes the before → after report as one self-contained HTML file.
func WriteCompareHTML(w io.Writer, d Diff, _ Options) error {
	b, a := d.Before, d.After
	pg := htmlPage{
		Heading: "Shipwise before → after report", Date: dateOf(d.GeneratedAt), Project: d.Project,
		Rows: scoreRows(d.Score), NotChecked: d.NotChecked, NoChecks: d.Score.Overall.Total == 0,
		NotConfirmed: d.NotConfirmed, Manual: d.Manual, ShowManual: true,
		Sections: []htmlSection{
			{Title: "Fixed", Cards: cards(d.Fixed, true), Empty: "none"},
			{Title: "Still open", Cards: cards(d.StillOpen, false), Empty: "none"},
			{Title: "New", Cards: cards(d.New, false), Empty: "none"},
		},
		Footer: []string{
			fmt.Sprintf("Checks before: %d ran · %d pass · %d fail · %d not checked", b.Ran, b.Pass, b.Fail, b.NotChecked),
			fmt.Sprintf("Checks after: %d ran · %d pass · %d fail · %d not checked", a.Ran, a.Pass, a.Fail, a.NotChecked),
		},
	}
	return renderHTML(w, pg)
}

// dateOf keeps the YYYY-MM-DD part of an RFC 3339 timestamp.
func dateOf(ts string) string {
	if len(ts) >= 10 {
		return ts[:10]
	}
	return ts
}
