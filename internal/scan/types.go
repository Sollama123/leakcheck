// Package scan finds secrets in a working tree, staged changes and git history.
package scan

// Version is the leakcheck release version; release builds stamp the tag over it.
var Version = "0.2.0"

// SchemaVersion identifies the JSON report shape. Bump it only for breaking changes.
const SchemaVersion = 2

const (
	defaultMaxFileBytes = 10 << 20 // larger files are skipped and counted
	binaryProbeBytes    = 8 << 10  // a NUL byte in the first 8 KB means binary
)

// Options controls one scan. Zero values select the defaults.
type Options struct {
	Path         string
	Staged       bool
	NoHistory    bool
	Since        string // only commits on HEAD that this revision does not have
	Baseline     string // a saved JSON report; its findings are not reported again
	MaxFileBytes int64
}

// Report is the stable, machine-readable result of a scan. It never contains
// an unmasked secret.
type Report struct {
	SchemaVersion  int       `json:"schema_version"`
	Tool           string    `json:"tool"`
	ToolVersion    string    `json:"tool_version"`
	ScannedPath    string    `json:"scanned_path"`
	Mode           string    `json:"mode"` // "tree", "tree+history", "staged", "since", "github" or "text"
	Since          string    `json:"since,omitempty"`
	Repository     bool      `json:"repository"`
	Repositories   []string  `json:"repositories,omitempty"`      // scanned with GitHub
	RepoErrors     []string  `json:"repository_errors,omitempty"` // and what could not be
	Shallow        bool      `json:"shallow_clone"`               // older history is not there to scan
	GeneratedAt    string    `json:"generated_at"`
	FilesScanned   int       `json:"files_scanned"`
	CommitsScanned int       `json:"commits_scanned"`
	Skipped        Skipped   `json:"skipped"`
	Baselined      int       `json:"baselined"`
	Findings       []Finding `json:"findings"`
	Summary        Summary   `json:"summary"`

	large map[string]bool // paths behind Skipped.Large
}

// skipLarge counts a file once, however many scans or commits skip it.
func (r *Report) skipLarge(path string) {
	if r.large == nil {
		r.large = map[string]bool{}
	}
	r.large[path] = true
	r.Skipped.Large = len(r.large)
}

// Skipped counts what was not read.
type Skipped struct {
	Binary     int `json:"binary"`
	Large      int `json:"large"`
	Unreadable int `json:"unreadable"`
	Submodules int `json:"submodules"` // nested repositories: scan them separately
}

// Summary is the one-line verdict plus its two numbers.
type Summary struct {
	Keys    int    `json:"keys"` // distinct secrets
	Files   int    `json:"files"`
	Verdict string `json:"verdict"`
}

// Finding is one secret in one file. Masked is the only form of it shown.
type Finding struct {
	Pattern     string `json:"pattern"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	Masked      string `json:"masked"`
	Fingerprint string `json:"fingerprint"` // identifies secret+file, for baselines
	Source      string `json:"source"`      // where it is now: "tree", "staged" or only in "history"
	Path        string `json:"path"`
	Line        int    `json:"line"`
	Commit      string `json:"commit,omitempty"` // oldest commit that added it
	Date        string `json:"date,omitempty"`
	URL         string `json:"url,omitempty"` // the line on GitHub
	RevokeURL   string `json:"revoke_url"`
	Advice      string `json:"advice,omitempty"`

	secret string // never serialised
}
