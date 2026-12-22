package output

import (
	"html/template"
	"io"

	"github.com/Sollama123/leakcheck/internal/scan"
)

type htmlPlace struct {
	Path  string
	Line  int
	Where string
}

type htmlKey struct {
	scan.Finding // what every location of the key shares
	Places       []htmlPlace
}

type htmlSection struct {
	ID, Title string
	Keys      []htmlKey
}

// htmlSections puts each key in one section, by the most current place it is
// in, so the section counts add up to the key count.
func htmlSections(r *scan.Report) []htmlSection {
	all := []htmlSection{{ID: "tree", Title: "Working tree"}, {ID: "staged", Title: "Staged changes"}, {ID: "history", Title: "Git history"}}
	for _, group := range byKey(r.Findings) {
		key, section := htmlKey{Finding: group[0]}, len(all)-1
		for _, f := range group {
			key.Places = append(key.Places, htmlPlace{clean(f.Path), f.Line, whereLabel(r, f)})
			for i := range all[:section] {
				if all[i].ID == f.Source {
					section = i
				}
			}
		}
		all[section].Keys = append(all[section].Keys, key)
	}
	var out []htmlSection
	for _, s := range all {
		if len(s.Keys) > 0 {
			out = append(out, s)
		}
	}
	return out
}

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{"plural": plural}).Parse(htmlTemplate))

// RenderHTML writes one self-contained HTML file: inline CSS, no scripts, no
// images, no fonts, no requests. Revoke links are plain anchors.
func RenderHTML(w io.Writer, r *scan.Report) error {
	return htmlTmpl.Execute(w, struct {
		*scan.Report
		Path, ModeLabel, FalseAlarm string
		Notes, Steps                []string
		Sections                    []htmlSection
	}{r, clean(r.ScannedPath), modePhrase(r), falseAlarm, notes(r), nextSteps(r), htmlSections(r)})
}

const htmlTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>leakcheck report · {{.Path}}</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { margin: 0; background: #f6f7f9; color: #24292f; font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  main { max-width: 880px; margin: 0 auto; padding: 40px 20px 56px; }
  .brand { display: flex; justify-content: space-between; gap: 10px; margin: 0 0 6px; font-size: 13px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: #57606a; }
  .brand span { font-weight: 400; letter-spacing: 0; text-transform: none; }
  h1 { margin: 0 0 10px; font-size: 28px; line-height: 1.2; color: #1b1f24; }
  .verdict { margin: 0; padding: 12px 14px; border: 1px solid #cf222e; border-radius: 8px; background: #ffebe9; color: #a40e26; font-weight: 600; }
  .verdict.good { border-color: #116329; background: #dafbe1; color: #116329; }
  .meta { margin: 14px 0 0; color: #57606a; font-size: 13px; }
  .note { margin: 10px 0 0; padding: 6px 12px; border-left: 4px solid #d97706; background: #fff4e0; color: #8a4b00; font-size: 13px; }
  .stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 20px 0 0; padding: 0; list-style: none; }
  .stats li { padding: 10px 14px; border: 1px solid #d8dee4; border-radius: 8px; background: #fff; color: #57606a; font-size: 13px; }
  .stats b { display: block; color: #1b1f24; font-size: 26px; line-height: 1.2; }
  .jump { display: flex; flex-wrap: wrap; gap: 4px 18px; margin: 16px 0 0; font-size: 13px; }
  h2 { margin: 30px 0 12px; font-size: 13px; letter-spacing: .08em; text-transform: uppercase; color: #57606a; }
  .count { display: inline-block; margin-left: 6px; padding: 0 8px; border-radius: 999px; background: #e4e7eb; color: #1b1f24; letter-spacing: 0; }
  .finding { margin-bottom: 10px; padding: 14px 16px; border: 1px solid #d8dee4; border-left: 4px solid #57606a; border-radius: 8px; background: #fff; }
  .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: baseline; margin-bottom: 8px; }
  h3 { margin: 0; font-size: 15px; font-weight: 600; color: #1b1f24; }
  .badge { padding: 1px 8px; border: 1px solid transparent; border-radius: 999px; font-size: 12px; font-weight: 700; letter-spacing: .04em; text-transform: uppercase; }
  .sev-critical { border-left-color: #cf222e; }
  .sev-high { border-left-color: #d97706; }
  .sev-info { border-left-color: #0969da; }
  .sev-possible { border-left-color: #8250df; }
  .sev-critical .badge { background: #ffebe9; color: #a40e26; }
  .sev-high .badge { background: #fff4e0; color: #8a4b00; }
  .sev-info .badge { background: #ddf4ff; color: #0550ae; }
  .sev-possible .badge { background: #fbefff; color: #6639ba; }
  dl { display: grid; grid-template-columns: 52px 1fr; gap: 4px 14px; margin: 0; font-size: 13px; }
  dt { grid-column: 1; color: #57606a; }
  dd { grid-column: 2; margin: 0; min-width: 0; }
  dd span { color: #57606a; }
  code { padding: 1px 5px; border-radius: 4px; background: #f0f2f5; color: #1b1f24; font: 12.5px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; overflow-wrap: anywhere; }
  a { color: #0969da; text-decoration: none; overflow-wrap: anywhere; }
  a:hover { text-decoration: underline; }
  a:focus-visible { outline: 2px solid #0969da; outline-offset: 2px; }
  ol { margin: 0; padding-left: 20px; }
  .alarm { margin: 10px 0 0; color: #57606a; font-size: 13px; }
  footer { margin-top: 36px; padding-top: 14px; border-top: 1px solid #d8dee4; color: #57606a; font-size: 12px; }
  @media (max-width: 640px) {
    main { padding-top: 24px; }
    .stats { grid-template-columns: repeat(2, 1fr); }
    dl { display: block; }
    dd { margin-bottom: 6px; }
  }
  @media print {
    body, .verdict, .verdict.good, .note { background: #fff; }
    main { max-width: none; padding: 0; }
    .jump { display: none; }
    .stats li, .finding { break-inside: avoid; }
    h2 { break-after: avoid; }
    .badge { border-color: currentColor; }
    a { color: #000; }
  }
</style>
</head>
<body>
<main>
  <header>
    <p class="brand">leakcheck report <span>{{.ToolVersion}}</span></p>
    <h1>{{if .Findings}}{{.Summary.Keys}} leaked {{plural "key" "keys" .Summary.Keys}} found{{else}}No leaked keys found{{end}}</h1>
    <p class="verdict{{if not .Findings}} good{{end}}">{{.Summary.Verdict}}</p>
    <p class="meta"><code>{{.Path}}</code> · {{.ModeLabel}} · <time>{{.GeneratedAt}}</time></p>
    {{- range .Notes}}
    <p class="note">{{.}}</p>
    {{- end}}
    <ul class="stats">
      <li><b>{{.Summary.Keys}}</b> {{plural "key" "keys" .Summary.Keys}}</li>
      <li><b>{{.Summary.Files}}</b> {{plural "file" "files" .Summary.Files}} with keys</li>
      <li><b>{{.CommitsScanned}}</b> {{plural "commit" "commits" .CommitsScanned}} scanned{{if .Shallow}} (history truncated){{end}}</li>
      <li><b>{{.FilesScanned}}</b> {{plural "file" "files" .FilesScanned}} scanned</li>
    </ul>
    {{- if .Sections}}
    <nav class="jump" aria-label="Jump to sections">
      {{- range .Sections}}
      <a href="#{{.ID}}">{{.Title}} ({{len .Keys}})</a>
      {{- end}}
      <a href="#next">What to do next</a>
    </nav>
    {{- end}}
  </header>
  {{- range .Sections}}
  <section id="{{.ID}}" aria-labelledby="{{.ID}}-h">
    <h2 id="{{.ID}}-h">{{.Title}} <span class="count">{{len .Keys}}</span></h2>
    {{- range .Keys}}
    <article class="finding sev-{{.Severity}}">
      <div class="row"><span class="badge">{{.Severity}}</span><h3>{{.Description}}</h3></div>
      <dl>
        <dt>Key</dt><dd><code>{{.Masked}}</code></dd>
        <dt>Where</dt>
        {{- range .Places}}
        <dd><code>{{.Path}}:{{.Line}}</code>{{with .Where}} <span>{{.}}</span>{{end}}</dd>
        {{- end}}
        {{- with .RevokeURL}}
        <dt>Revoke</dt><dd><a href="{{.}}" rel="noopener noreferrer">{{.}}</a></dd>
        {{- end}}
        {{- with .Advice}}
        <dt>How</dt><dd>{{.}}</dd>
        {{- end}}
      </dl>
    </article>
    {{- end}}
  </section>
  {{- end}}
  {{- if .Sections}}
  <section id="next" aria-labelledby="next-h">
    <h2 id="next-h">What to do next</h2>
    <ol>
      {{- range .Steps}}
      <li>{{.}}</li>
      {{- end}}
    </ol>
    <p class="alarm">{{.FalseAlarm}}</p>
  </section>
  {{- end}}
  <footer>
    Generated locally by leakcheck {{.ToolVersion}}. Nothing was uploaded: this report was produced with zero network requests and embeds its own styles. Revoke links open only if you click them.
  </footer>
</main>
</body>
</html>
`
