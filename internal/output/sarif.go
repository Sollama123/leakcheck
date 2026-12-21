package output

import (
	"encoding/json"
	"io"
	"net/url"

	"github.com/Sollama123/leakcheck/internal/patterns"
	"github.com/Sollama123/leakcheck/internal/scan"
)

type obj = map[string]any

// RenderSARIF writes SARIF 2.1.0 for code-scanning dashboards.
func RenderSARIF(w io.Writer, r *scan.Report) error {
	rules := []obj{}
	for _, p := range patterns.Table {
		rule := obj{"id": p.ID, "shortDescription": obj{"text": p.Description}}
		if p.RevokeURL != "" {
			rule["helpUri"] = p.RevokeURL
		}
		rules = append(rules, rule)
	}
	results := []obj{}
	for _, f := range r.Findings {
		level := map[string]string{"critical": "error", "high": "error", "possible": "warning"}[f.Severity]
		if level == "" {
			level = "note"
		}
		msg := f.Description + " " + f.Masked + ". Revoke it, then remove it."
		if f.Commit != "" {
			msg += " In git history since commit " + f.Commit + "."
		}
		results = append(results, obj{
			"ruleId":  f.Pattern,
			"level":   level,
			"message": obj{"text": msg},
			"locations": []obj{{"physicalLocation": obj{
				"artifactLocation": obj{"uri": (&url.URL{Path: f.Path}).EscapedPath()},
				"region":           obj{"startLine": f.Line},
			}}},
			"partialFingerprints": obj{"leakcheck/v1": f.Fingerprint},
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(obj{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []obj{{
			"tool": obj{"driver": obj{
				"name": "leakcheck", "version": r.ToolVersion,
				"informationUri": "https://github.com/Sollama123/leakcheck", "rules": rules,
			}},
			"results": results,
		}},
	})
}
