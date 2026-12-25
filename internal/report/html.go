package report

import (
	"html/template"
	"io"
	"strconv"
)

// htmlTmpl renders the standalone HTML export. It is deliberately free of
// inline <style>/<script> so the file satisfies the app's CSP
// (default-src 'self') and renders safely in any browser offline.
var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"i64": func(n int64) string { return strconv.FormatInt(n, 10) },
}).Parse(htmlSrc))

const htmlSrc = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{{.Title}}</title>
</head>
<body>
<header>
<h1>{{.Title}}</h1>
<p>Generated: <time>{{.GeneratedAt}}</time></p>
{{if .Case}}
<h2>Case</h2>
<dl>
<dt>id</dt><dd>{{i64 .Case.ID}}</dd>
<dt>title</dt><dd>{{.Case.Title}}</dd>
<dt>status</dt><dd>{{.Case.Status}}</dd>
<dt>summary</dt><dd>{{.Case.Summary}}</dd>
<dt>opened_at</dt><dd>{{.Case.OpenedAt}}</dd>
</dl>
{{end}}
</header>
<main>
<section aria-labelledby="sec-redactions">
<h2 id="sec-redactions">Redactions applied</h2>
<p>{{.Redactions.Note}}</p>
<table>
<caption>Per-rule hit counts (redaction runs at export time only; stored originals are never modified)</caption>
<thead><tr><th scope="col">rule</th><th scope="col">count</th></tr></thead>
<tbody>
{{range .Redactions.Rules}}<tr><td>{{.Rule}}</td><td>{{.Count}}</td></tr>
{{else}}<tr><td colspan="2">no redactions applied</td></tr>
{{end}}
</tbody>
</table>
</section>
<section aria-labelledby="sec-events">
<h2 id="sec-events">Events</h2>
<table>
<caption>{{len .Events}} events (redacted at export time)</caption>
<thead><tr><th scope="col">id</th><th scope="col">occurred_at</th><th scope="col">precision</th><th scope="col">kind</th><th scope="col">actor</th><th scope="col">action</th><th scope="col">outcome</th><th scope="col">raw_text</th><th scope="col">locator</th><th scope="col">batch</th><th scope="col">content_hash</th></tr></thead>
<tbody>
{{range .Events}}<tr><td>{{i64 .ID}}</td><td>{{.OccurredAt}}</td><td>{{.Precision}}</td><td>{{.Kind}}</td><td>{{.Actor}}</td><td>{{.Action}}</td><td>{{.Outcome}}</td><td>{{.RawText}}</td><td>{{.Locator}}</td><td>{{i64 .BatchID}}</td><td>{{.ContentHash}}</td></tr>
{{else}}<tr><td colspan="11">no events</td></tr>
{{end}}
</tbody>
</table>
</section>
<section aria-labelledby="sec-findings">
<h2 id="sec-findings">Findings</h2>
<table>
<thead><tr><th scope="col">id</th><th scope="col">case</th><th scope="col">title</th><th scope="col">detail</th><th scope="col">confidence</th><th scope="col">created_at</th></tr></thead>
<tbody>
{{range .Findings}}<tr><td>{{i64 .ID}}</td><td>{{i64 .CaseID}}</td><td>{{.Title}}</td><td>{{.Detail}}</td><td>{{.Confidence}}</td><td>{{.CreatedAt}}</td></tr>
{{else}}<tr><td colspan="6">no findings</td></tr>
{{end}}
</tbody>
</table>
</section>
<section aria-labelledby="sec-entities">
<h2 id="sec-entities">Entities</h2>
<table>
<thead><tr><th scope="col">id</th><th scope="col">type</th><th scope="col">name</th><th scope="col">first_seen</th><th scope="col">last_seen</th><th scope="col">content_hash</th></tr></thead>
<tbody>
{{range .Entities}}<tr><td>{{i64 .ID}}</td><td>{{.Type}}</td><td>{{.Name}}</td><td>{{.FirstSeen}}</td><td>{{.LastSeen}}</td><td>{{.ContentHash}}</td></tr>
{{else}}<tr><td colspan="6">no entities</td></tr>
{{end}}
</tbody>
</table>
</section>
<section aria-labelledby="sec-evidence">
<h2 id="sec-evidence">Evidence appendix</h2>
<table>
<caption>Import batch provenance: batch ids, source sha256, record counts</caption>
<thead><tr><th scope="col">batch_id</th><th scope="col">format</th><th scope="col">source_sha256</th><th scope="col">status</th><th scope="col">bytes</th><th scope="col">record_count</th><th scope="col">event_count</th></tr></thead>
<tbody>
{{range .Evidence.Batches}}<tr><td>{{i64 .ID}}</td><td>{{.Format}}</td><td>{{.SourceSHA256}}</td><td>{{.Status}}</td><td>{{i64 .Bytes}}</td><td>{{i64 .RecordCount}}</td><td>{{i64 .EventCount}}</td></tr>
{{else}}<tr><td colspan="7">no import batches</td></tr>
{{end}}
</tbody>
</table>
</section>
<section aria-labelledby="sec-limitations">
<h2 id="sec-limitations">Limitations</h2>
<ol>
{{range .Limitations}}<li>{{.}}</li>
{{else}}<li>none recorded</li>
{{end}}
</ol>
</section>
</main>
</body>
</html>
`

// WriteHTML renders the standalone HTML export. All model values are escaped
// by html/template; no inline style or script is emitted (CSP-safe).
func WriteHTML(w io.Writer, r Report) error {
	r = withDefaultRedactions(r)
	return htmlTmpl.Execute(w, r)
}
