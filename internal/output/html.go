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
	URL   string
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
	if r.Mode == "github" {
		all[0].Title = "Default branch"
		all[2].Title = "History and other branches"
	}
	for _, group := range byKey(r.Findings) {
		key, section := htmlKey{Finding: group[0]}, len(all)-1
		for _, f := range group {
			key.Places = append(key.Places, htmlPlace{clean(f.Path), f.Line, whereLabel(r, f), f.URL})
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
// images, no fonts, no requests. Revoke and GitHub links are plain anchors.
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
  :root {
    color-scheme: light;
    --bg: #f6f7f9; --card: #fff; --text: #24292f; --ink: #1b1f24; --muted: #57606a; --line: #d8dee4;
    --chip: #e4e7eb; --code: #f0f2f5; --link: #0969da; --bad-bg: #ffebe9; --bad: #a40e26; --bad-line: #cf222e;
    --good-bg: #dafbe1; --good: #116329; --warn-bg: #fff4e0; --warn: #8a4b00; --warn-line: #d97706; --info-bg: #ddf4ff;
    --info: #0550ae; --maybe-bg: #fbefff; --maybe: #6639ba; --maybe-line: #8250df;
  }
  @media screen and (prefers-color-scheme: dark) {
    :root {
      color-scheme: dark;
      --bg: #0d1117; --card: #161b22; --text: #d1d7e0; --ink: #f0f6fc; --muted: #9ba5b0; --line: #30363d;
      --chip: #30363d; --code: #262c36; --link: #6cb6ff; --bad-bg: #3c1418; --bad: #ffb3ad; --bad-line: #f85149;
      --good-bg: #12331e; --good: #7ee2a0; --warn-bg: #3a2a0c; --warn: #f2cc60; --warn-line: #d29922; --info-bg: #10294a;
      --info: #a5d0ff; --maybe-bg: #2c1f4a; --maybe: #d6bfff; --maybe-line: #a371f7;
    }
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text); font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  main { max-width: 880px; margin: 0 auto; padding: 40px 20px 56px; }
  .brand { display: flex; justify-content: space-between; gap: 10px; margin: 0 0 6px; font-size: 13px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: var(--muted); }
  .brand span { font-weight: 400; letter-spacing: 0; text-transform: none; }
  h1 { margin: 0 0 10px; font-size: 28px; line-height: 1.2; color: var(--ink); }
  .verdict { margin: 0; padding: 12px 14px; border: 1px solid var(--bad-line); border-radius: 8px; background: var(--bad-bg); color: var(--bad); font-weight: 600; }
  .verdict.good { border-color: var(--good); background: var(--good-bg); color: var(--good); }
  .meta { margin: 14px 0 0; color: var(--muted); font-size: 13px; }
  .note { margin: 10px 0 0; padding: 6px 12px; border-left: 4px solid var(--warn-line); background: var(--warn-bg); color: var(--warn); font-size: 13px; }
  .stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 20px 0 0; padding: 0; list-style: none; }
  .stats li { padding: 10px 14px; border: 1px solid var(--line); border-radius: 8px; background: var(--card); color: var(--muted); font-size: 13px; }
  .stats b { display: block; color: var(--ink); font-size: 26px; line-height: 1.2; }
  .jump { display: flex; flex-wrap: wrap; gap: 4px 18px; margin: 16px 0 0; font-size: 13px; }
  h2 { margin: 30px 0 12px; font-size: 13px; letter-spacing: .08em; text-transform: uppercase; color: var(--muted); }
  .count { display: inline-block; margin-left: 6px; padding: 0 8px; border-radius: 999px; background: var(--chip); color: var(--ink); letter-spacing: 0; }
  .finding { margin-bottom: 10px; padding: 14px 16px; border: 1px solid var(--line); border-left: 4px solid var(--muted); border-radius: 8px; background: var(--card); }
  .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: baseline; margin-bottom: 8px; }
  h3 { margin: 0; font-size: 15px; font-weight: 600; color: var(--ink); }
  .badge { padding: 1px 8px; border: 1px solid transparent; border-radius: 999px; font-size: 12px; font-weight: 700; letter-spacing: .04em; text-transform: uppercase; }
  .sev-critical { border-left-color: var(--bad-line); }
  .sev-high { border-left-color: var(--warn-line); }
  .sev-info { border-left-color: var(--link); }
  .sev-possible { border-left-color: var(--maybe-line); }
  .sev-critical .badge { background: var(--bad-bg); color: var(--bad); }
  .sev-high .badge { background: var(--warn-bg); color: var(--warn); }
  .sev-info .badge { background: var(--info-bg); color: var(--info); }
  .sev-possible .badge { background: var(--maybe-bg); color: var(--maybe); }
  dl { display: grid; grid-template-columns: 52px 1fr; gap: 4px 14px; margin: 0; font-size: 13px; }
  dt { grid-column: 1; color: var(--muted); }
  dd { grid-column: 2; margin: 0; min-width: 0; }
  dd span { color: var(--muted); }
  code { padding: 1px 5px; border-radius: 4px; background: var(--code); color: var(--ink); font: 12.5px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; overflow-wrap: anywhere; }
  a { color: var(--link); text-decoration: none; overflow-wrap: anywhere; }
  a code { color: inherit; }
  a:hover { text-decoration: underline; }
  a:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }
  ol { margin: 0; padding-left: 20px; }
  .alarm { margin: 10px 0 0; color: var(--muted); font-size: 13px; }
  footer { margin-top: 36px; padding-top: 14px; border-top: 1px solid var(--line); color: var(--muted); font-size: 12px; }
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
    <h1>{{if .Findings}}{{.Summary.Keys}} leaked {{plural "key" "keys" .Summary.Keys}} found{{else}}No leaked keys found{{if .RepoErrors}} in what was scanned{{end}}{{end}}</h1>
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
        <dd>{{if .URL}}<a href="{{.URL}}" rel="noopener noreferrer"><code>{{.Path}}:{{.Line}}</code></a>{{else}}<code>{{.Path}}:{{.Line}}</code>{{end}}{{with .Where}} <span>{{.}}</span>{{end}}</dd>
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
    Generated locally by leakcheck {{.ToolVersion}}. Nothing was uploaded. This file loads nothing from the network. Links open only if you click them.
  </footer>
</main>
</body>
</html>
`
