package output

import (
	"html/template"
	"io"

	"github.com/Sollama123/leakcheck/internal/scan"
)

type htmlData struct {
	Report      *scan.Report
	Sections    []viewSection
	ModeLabel   string
	SkippedNote string
}

var htmlTmpl = template.Must(template.New("report").Parse(htmlTemplate))

// RenderHTML writes one self-contained HTML file: inline CSS, no scripts, no
// images, no fonts, no requests. Revoke links are plain anchors the reader
// can choose to open.
func RenderHTML(w io.Writer, r *scan.Report) error {
	data := htmlData{
		Report:      r,
		Sections:    buildSections(r),
		ModeLabel:   modePhrase(r),
		SkippedNote: skippedPhrase(r),
	}
	return htmlTmpl.Execute(w, data)
}

const htmlTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>leakcheck report · {{.Report.ScannedPath}}</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { margin: 0; background: #f6f7f9; color: #1b1f24; font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  main { max-width: 880px; margin: 0 auto; padding: 40px 20px 56px; }
  header { margin-bottom: 28px; }
  .brand { margin: 0 0 6px; font-size: 13px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: #57606a; }
  h1 { margin: 0 0 10px; font-size: 28px; line-height: 1.2; }
  .verdict { margin: 0; padding: 12px 14px; border-radius: 8px; background: #fff1f0; border: 1px solid #ffccc7; font-weight: 600; }
  .verdict.good { background: #eefbf3; border-color: #b7ebc9; }
  .meta { margin: 14px 0 0; color: #57606a; font-size: 13px; }
  .meta code { color: #1b1f24; }
  .note { margin: 10px 0 0; font-size: 13px; color: #8a5a00; }
  h2 { margin: 30px 0 12px; font-size: 13px; letter-spacing: .08em; text-transform: uppercase; color: #57606a; }
  .count { display: inline-block; margin-left: 6px; padding: 0 8px; border-radius: 999px; background: #e4e7eb; color: #1b1f24; letter-spacing: 0; }
  .group { margin-bottom: 20px; }
  .group > h3 { margin: 0 0 8px; font-size: 14px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; word-break: break-all; }
  .finding { background: #fff; border: 1px solid #d8dee4; border-left: 4px solid #8b949e; border-radius: 8px; padding: 14px 16px; margin-bottom: 10px; }
  .sev-critical { border-left-color: #cf222e; }
  .sev-high { border-left-color: #d97706; }
  .sev-info { border-left-color: #0969da; }
  .sev-possible { border-left-color: #8250df; }
  .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: baseline; margin-bottom: 8px; }
  .badge { padding: 1px 8px; border-radius: 999px; font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: .04em; background: #e4e7eb; }
  .sev-critical .badge { background: #ffebe9; color: #a40e26; }
  .sev-high .badge { background: #fff4e0; color: #8a4b00; }
  .sev-info .badge { background: #ddf4ff; color: #0550ae; }
  .sev-possible .badge { background: #fbefff; color: #6639ba; }
  .title { font-weight: 600; }
  dl { margin: 0; display: grid; grid-template-columns: max-content 1fr; gap: 4px 14px; font-size: 13px; }
  dt { color: #57606a; }
  dd { margin: 0; min-width: 0; }
  code, .loc { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; word-break: break-all; }
  code { background: #f0f2f5; padding: 1px 5px; border-radius: 4px; }
  .ctx { display: inline-block; white-space: pre-wrap; }
  a { color: #0969da; word-break: break-all; }
  .advice { color: #57606a; margin-top: 2px; }
  footer { margin-top: 36px; padding-top: 14px; border-top: 1px solid #d8dee4; color: #57606a; font-size: 12px; }
  @media print {
    body { background: #fff; }
    main { max-width: none; padding: 0; }
    .finding { break-inside: avoid; box-shadow: none; }
    .verdict { background: #fff; }
    a { color: #000; }
  }
</style>
</head>
<body>
<main>
  <header>
    <p class="brand">leakcheck report</p>
    <h1>{{if .Report.Findings}}{{.Report.Summary.Keys}} leaked {{if eq .Report.Summary.Keys 1}}key{{else}}keys{{end}} found{{else}}No leaked keys found{{end}}</h1>
    <p class="verdict{{if not .Report.Findings}} good{{end}}">{{.Report.Summary.Verdict}}</p>
    <p class="meta">
      <code>{{.Report.ScannedPath}}</code> · {{.ModeLabel}} · {{.Report.GeneratedAt}}
      {{- if .Report.FilesScanned}} · {{.Report.FilesScanned}} files{{end}}
      {{- if .Report.CommitsScanned}} · {{.Report.CommitsScanned}} commits{{end}}
      {{- if .SkippedNote}} · {{.SkippedNote}}{{end}}
    </p>
    {{- if .Report.HistoryTruncated}}
    <p class="note">History scan hit its safety cap — older commits were NOT checked.</p>
    {{- end}}
  </header>
  {{- range .Sections}}
  <section>
    <h2>{{.Title}}<span class="count">{{.Count}}</span></h2>
    {{- range .Groups}}
    <div class="group">
      <h3>{{.Header}}</h3>
      {{- range .Findings}}
      <article class="finding sev-{{.Severity}}">
        <div class="row">
          <span class="badge">{{.Severity}}</span>
          <span class="title">{{.Description}}</span>
          <span class="loc">{{.Location}}</span>
        </div>
        <dl>
          <dt>Key</dt><dd><code>{{.Masked}}</code></dd>
          {{- if .Context}}
          <dt>Context</dt><dd><code class="ctx">{{.Context}}</code></dd>
          {{- end}}
          {{- if .RevokeURL}}
          <dt>Revoke</dt><dd><a href="{{.RevokeURL}}" rel="noopener noreferrer">{{.RevokeURL}}</a>{{if .Advice}}<div class="advice">{{.Advice}}</div>{{end}}</dd>
          {{- else if .Advice}}
          <dt>Revoke</dt><dd>{{.Advice}}</dd>
          {{- end}}
        </dl>
      </article>
      {{- end}}
    </div>
    {{- end}}
  </section>
  {{- end}}
  <footer>
    Generated locally by leakcheck {{.Report.ToolVersion}}. Nothing was uploaded: this report was produced with zero network requests and embeds its own styles. Revoke links open only if you click them.
  </footer>
</main>
</body>
</html>
`
