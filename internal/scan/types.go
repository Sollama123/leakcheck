// Package scan finds secrets in a working tree, staged changes and git history.
package scan

// Version is the leakcheck release version, stamped into every report.
const Version = "0.1.0"

// SchemaVersion identifies the JSON report shape. Bump it only for breaking changes.
const SchemaVersion = 1

const (
	defaultMaxFileBytes      = 2 << 20   // files larger than 2 MB are skipped
	defaultMaxHistoryCommits = 10000     // older commits are not walked past this cap
	defaultMaxHistoryBytes   = 256 << 20 // or past this much git log output
	binaryProbeBytes         = 8 << 10   // a NUL byte in the first 8 KB means binary
)

// Options controls one scan. Zero values select the defaults.
type Options struct {
	Path              string
	Staged            bool
	NoHistory         bool
	MaxFileBytes      int64
	MaxHistoryCommits int
	MaxHistoryBytes   int64
}

// Report is the stable, machine-readable result of a scan. It never contains
// an unmasked secret.
type Report struct {
	SchemaVersion    int       `json:"schema_version"`
	Tool             string    `json:"tool"`
	ToolVersion      string    `json:"tool_version"`
	ScannedPath      string    `json:"scanned_path"`
	Mode             string    `json:"mode"` // "tree", "tree+history" or "staged"
	Repository       bool      `json:"repository"`
	GeneratedAt      string    `json:"generated_at"`
	FilesScanned     int       `json:"files_scanned"`
	CommitsScanned   int       `json:"commits_scanned"`
	HistoryTruncated bool      `json:"history_truncated"`
	Skipped          Skipped   `json:"skipped"`
	Findings         []Finding `json:"findings"`
	Summary          Summary   `json:"summary"`
}

// Skipped counts files the tree scan did not read.
type Skipped struct {
	Binary     int `json:"binary"`
	Large      int `json:"large"`
	Unreadable int `json:"unreadable"`
}

// Summary is the one-line verdict plus its two numbers.
type Summary struct {
	Keys    int    `json:"keys"`
	Files   int    `json:"files"`
	Verdict string `json:"verdict"`
}

// Finding is one leaked secret. Masked is the only form of the secret shown.
type Finding struct {
	Pattern     string `json:"pattern"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	Masked      string `json:"masked"`
	Source      string `json:"source"` // "tree", "staged" or "history"
	Path        string `json:"path"`
	Line        int    `json:"line"`
	Commit      string `json:"commit,omitempty"`
	Date        string `json:"date,omitempty"`
	Context     string `json:"context"`
	RevokeURL   string `json:"revoke_url"`
	Advice      string `json:"advice,omitempty"`
}
