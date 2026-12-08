package report

import (
	"bytes"
	"html/template"
)

var htmlReportTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"shortHash": func(s string) string {
		if len(s) > 16 {
			return s[:16]
		}
		return s
	},
	"safeURI": SafeRelativeURI,
	"inc":     func(i int) int { return i + 1 },
}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none';">
<title>TaintLoom Report — {{.ModulePath}}</title>
<style>
:root { color-scheme: light dark; --bg: #ffffff; --fg: #111827; --muted: #4b5563; --card: #f9fafb; --border: #d1d5db; --complete-bg: #ecfdf5; --complete-fg: #065f46; --incomplete-bg: #fffbeb; --incomplete-fg: #92400e; --finding-bg: #fef2f2; --finding-fg: #991b1b; --focus: #1d4ed8; }
@media (prefers-color-scheme: dark) { :root { --bg: #0f172a; --fg: #f8fafc; --muted: #cbd5e1; --card: #1e293b; --border: #334155; --complete-bg: #064e3b; --complete-fg: #d1fae5; --incomplete-bg: #78350f; --incomplete-fg: #fef3c7; --finding-bg: #7f1d1d; --finding-fg: #fee2e2; --focus: #93c5fd; } }
body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; line-height: 1.5; margin: 0; background: var(--bg); color: var(--fg); }
.skip-link { position: absolute; left: -9999px; top: 0; background: var(--focus); color: #fff; padding: 0.5rem 1rem; }
.skip-link:focus { left: 0.5rem; top: 0.5rem; z-index: 100; }
a:focus-visible, summary:focus-visible { outline: 3px solid var(--focus); outline-offset: 2px; }
header, main, footer { max-width: 1080px; margin: 0 auto; padding: 1.25rem; }
header { border-bottom: 1px solid var(--border); }
nav ul { list-style: none; padding: 0; display: flex; gap: 1rem; flex-wrap: wrap; margin: 0.75rem 0 0; }
nav a { color: inherit; text-decoration: underline; font-weight: 600; }
.banner { padding: 1rem; border-radius: 6px; border: 2px solid var(--border); margin: 1rem 0; }
.banner-complete { background: var(--complete-bg); color: var(--complete-fg); border-color: var(--complete-fg); }
.banner-incomplete { background: var(--incomplete-bg); color: var(--incomplete-fg); border-color: var(--incomplete-fg); }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 0.75rem; margin: 1rem 0; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 6px; padding: 0.75rem 1rem; }
.card-label { font-size: 0.85rem; color: var(--muted); display: block; }
.card-value { font-size: 1.25rem; font-weight: 700; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.badge { display: inline-block; padding: 0.15rem 0.5rem; border-radius: 4px; font-weight: 700; font-size: 0.85rem; border: 1px solid currentColor; }
.badge-finding { background: var(--finding-bg); color: var(--finding-fg); }
.badge-incomplete { background: var(--incomplete-bg); color: var(--incomplete-fg); }
.badge-complete { background: var(--complete-bg); color: var(--complete-fg); }
details { border: 1px solid var(--border); border-radius: 6px; padding: 0.75rem 1rem; margin: 0.75rem 0; background: var(--card); }
summary { cursor: pointer; font-weight: 600; }
table { width: 100%; border-collapse: collapse; margin: 0.75rem 0; font-size: 0.92rem; }
th, td { border: 1px solid var(--border); padding: 0.45rem 0.6rem; text-align: left; vertical-align: top; }
th { background: var(--card); font-weight: 700; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-word; }
footer { border-top: 1px solid var(--border); font-size: 0.85rem; color: var(--muted); }
</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to main content</a>
<header>
  <h1>TaintLoom Information-Flow Analysis Report</h1>
  <p>Module: <code>{{.ModulePath}}</code> · Analyzer v<code>{{.AnalyzerVersion}}</code> · Schema v<code>{{.Version}}</code></p>
  <nav aria-label="Report sections">
    <ul>
      <li><a href="#coverage-section">Coverage</a></li>
      <li><a href="#findings-section">Findings ({{len .Findings}})</a></li>
      <li><a href="#diagnostics-section">Diagnostics ({{len .Diagnostics}})</a></li>
      <li><a href="#provenance-section">Provenance &amp; Limits</a></li>
    </ul>
  </nav>
</header>

<main id="main-content">
  <section id="coverage-section" aria-labelledby="coverage-heading">
    <h2 id="coverage-heading">Analysis Coverage</h2>
    <div class="banner {{if eq .Coverage "COMPLETE"}}banner-complete{{else}}banner-incomplete{{end}}" role="status">
      <p><strong>Coverage Status:</strong> <span class="badge {{if eq .Coverage "COMPLETE"}}badge-complete{{else}}badge-incomplete{{end}}">{{.Coverage}}</span></p>
      <p>{{.Disclaimer}}</p>
      {{if .Reasons}}
      <p><strong>Coverage Reasons:</strong> {{range $i, $r := .Reasons}}{{if $i}}, {{end}}<code>{{$r}}</code>{{end}}</p>
      {{end}}
    </div>

    <div class="grid">
      <div class="card"><span class="card-label">Findings</span><span class="card-value">{{len .Findings}}</span></div>
      <div class="card"><span class="card-label">Functions Analyzed</span><span class="card-value">{{.Stats.Functions}}</span></div>
      <div class="card"><span class="card-label">Summaries Reused</span><span class="card-value">{{.Stats.SummariesReused}}</span></div>
      <div class="card"><span class="card-label">Summaries Computed</span><span class="card-value">{{.Stats.SummariesComputed}}</span></div>
      <div class="card"><span class="card-label">Diagnostics</span><span class="card-value">{{len .Diagnostics}}</span></div>
      <div class="card"><span class="card-label">Work Units</span><span class="card-value">{{.Stats.Work}}</span></div>
    </div>
  </section>

  <section id="findings-section" aria-labelledby="findings-heading">
    <h2 id="findings-heading">Findings ({{len .Findings}})</h2>
    {{if not .Findings}}
    <p>No modelled source-to-sink flows reported. {{if ne .Coverage "COMPLETE"}}<strong>Warning: analysis is INCOMPLETE; zero findings does NOT indicate safety.</strong>{{else}}Complete relative only to declared snapshot and policy model.{{end}}</p>
    {{else}}
    {{range $i, $f := .Findings}}
    <details open>
      <summary>
        <span class="badge badge-finding">{{$f.Category}}</span>
        <code>{{$f.ID}}</code> — <code>{{$f.Source.Symbol}}</code> &rarr; <code>{{$f.Sink.Symbol}}</code>
      </summary>
      <p>
        <strong>Rule:</strong> <code>{{$f.RuleID}}</code> ·
        <strong>Source:</strong> <code>{{safeURI $f.Source.File}}:{{$f.Source.Line}}:{{$f.Source.Col}}</code> (<code>{{$f.Source.Function}}</code>) ·
        <strong>Sink:</strong> <code>{{safeURI $f.Sink.File}}:{{$f.Sink.Line}}:{{$f.Sink.Col}}</code> (<code>{{$f.Sink.Function}}</code>)
      </p>
      <p><em>Abstract possible-flow witness (path-insensitive; not proof of exploit feasibility):</em></p>
      <table>
        <thead>
          <tr>
            <th scope="col">#</th>
            <th scope="col">Kind</th>
            <th scope="col">Function</th>
            <th scope="col">Location</th>
            <th scope="col">Detail</th>
          </tr>
        </thead>
        <tbody>
          {{range $j, $w := $f.Witness}}
          <tr>
            <td>{{inc $j}}</td>
            <td><code>{{$w.Kind}}</code></td>
            <td><code>{{$w.Function}}</code></td>
            <td><code>{{safeURI $w.File}}:{{$w.Line}}:{{$w.Col}}</code></td>
            <td><code>{{$w.Detail}}</code></td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </details>
    {{end}}
    {{end}}
  </section>

  <section id="diagnostics-section" aria-labelledby="diagnostics-heading">
    <h2 id="diagnostics-heading">Coverage Diagnostics ({{len .Diagnostics}})</h2>
    {{if not .Diagnostics}}
    <p>No unsupported constructs or resource limits were triggered within the declared model and snapshot.</p>
    {{else}}
    <table>
      <thead>
        <tr>
          <th scope="col">Code</th>
          <th scope="col">Location</th>
          <th scope="col">Function</th>
          <th scope="col">Message</th>
        </tr>
      </thead>
      <tbody>
        {{range .Diagnostics}}
        <tr>
          <td><code>{{.Code}}</code></td>
          <td>{{if .File}}<code>{{safeURI .File}}{{if .Line}}:{{.Line}}{{if .Col}}:{{.Col}}{{end}}{{end}}</code>{{else}}—{{end}}</td>
          <td>{{if .Function}}<code>{{.Function}}</code>{{else}}—{{end}}</td>
          <td>{{.Message}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
    {{end}}
  </section>

  <section id="provenance-section" aria-labelledby="provenance-heading">
    <h2 id="provenance-heading">Provenance &amp; Enforced Limits</h2>
    <table>
      <thead>
        <tr>
          <th scope="col">Property</th>
          <th scope="col">Value</th>
        </tr>
      </thead>
      <tbody>
        <tr><td>Snapshot SHA-256</td><td><code>{{.SnapshotSHA256}}</code></td></tr>
        <tr><td>Policy SHA-256</td><td><code>{{.PolicySHA256}}</code></td></tr>
        <tr><td>Environment Identity</td><td><code>{{.EnvIdentity}}</code></td></tr>
        <tr><td>Go Toolchain</td><td><code>{{.Toolchain.GoVersion}}</code> ({{.Toolchain.GOOS}}/{{.Toolchain.GOARCH}})</td></tr>
        <tr><td>x/tools Pin</td><td><code>{{.Toolchain.XToolsVersion}}</code></td></tr>
        <tr><td>Loader Isolation</td><td><code>{{.Toolchain.Isolation}}</code></td></tr>
        <tr><td>Work / Output Caps</td><td><code>max_work={{.Limits.MaxWork}}</code>, <code>max_output_bytes={{.Limits.MaxOutputBytes}}</code></td></tr>
      </tbody>
    </table>
  </section>
</main>

<footer>
  <p>Generated offline by TaintLoom. Static HTML with strict CSP and no external scripts, fonts, or network dependencies.</p>
</footer>
</body>
</html>
`))

// RenderHTML renders rep as accessible, context-escaped static HTML with strict CSP
// and zero external dependencies, enforcing maxBytes (AC-018, AC-025, AC-027).
func RenderHTML(rep SourceReport, maxBytes int) ([]byte, SourceReport, error) {
	return renderCapped(rep, maxBytes, func(r SourceReport) ([]byte, error) {
		var buf bytes.Buffer
		if err := htmlReportTmpl.Execute(&buf, r); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	})
}
