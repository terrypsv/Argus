// Package model defines the core data structures shared across Argus:
// findings produced by checks, severity levels, and the final report.
package model

import (
	"strings"
	"time"
)

// Axis separates the two independent questions a host audit answers.
//
//	AxisHardening - is this host configured to resist an attack?
//	AxisIntegrity - is there evidence it has already been tampered with?
//
// Collapsing both into a single number is misleading: a clean but unhardened
// machine and a hardened but compromised one are not the same situation, and
// they do not call for the same response.
type Axis int

const (
	AxisHardening Axis = iota
	AxisIntegrity
)

func (a Axis) String() string {
	if a == AxisIntegrity {
		return "integrity"
	}
	return "hardening"
}

// integrityPrefixes lists the finding-ID prefixes that answer the compromise
// question. Anything not listed is treated as configuration posture.
// KRN- is deliberately absent: kernel sysctls are hardening, while kernel
// taint and preload hooks (listed explicitly) are tampering evidence.
var integrityPrefixes = []string{
	"PROC-", "INTEG-", "RUN-", "TASK-", "CRON-", "SVC-", "LA-",
	"ACC-", "SUID-", "KEXT-", "PKG-",
	"KRN-TAINT", "KRN-LDPRELOAD", "KRN-ENVPRELOAD",
}

// AxisOf classifies a finding into one of the two axes.
func AxisOf(f Finding) Axis {
	for _, p := range integrityPrefixes {
		if strings.HasPrefix(f.ID, p) {
			return AxisIntegrity
		}
	}
	return AxisHardening
}

// AxisScore is the outcome for a single axis.
type AxisScore struct {
	Score    int    `json:"score"`     // 0..100, excluding knowingly accepted findings
	Grade    string `json:"grade"`     // A..F derived from Score
	Issues   int    `json:"issues"`    // penalising findings on this axis
	RawScore int    `json:"raw_score"` // what the score would be with no exceptions
	RawGrade string `json:"raw_grade"`
	Accepted int    `json:"accepted"` // findings neutralised by an exception
	// Controls and Evaluated give the coverage behind the score: how many checks
	// speak for this axis, and how many could be carried out in full. A report
	// older than these fields has Controls at zero.
	Controls  int `json:"controls"`
	Evaluated int `json:"evaluated"`
}

// Severity ranks how serious a failed finding is.
type Severity int

const (
	SevInfo Severity = iota // purely informational, never penalises the score
	SevLow
	SevMedium
	SevHigh
	SevCritical
)

// String returns the upper-case label used in reports.
func (s Severity) String() string {
	switch s {
	case SevCritical:
		return "CRITICAL"
	case SevHigh:
		return "HIGH"
	case SevMedium:
		return "MEDIUM"
	case SevLow:
		return "LOW"
	default:
		return "INFO"
	}
}

// Abbrev is a fixed four-character tag for aligned columns. Reporters used to
// slice String()[:4], which panics on "LOW" (three characters); this makes the
// short form a property of the type instead of a fragile assumption at the call
// site.
func (s Severity) Abbrev() string {
	switch s {
	case SevCritical:
		return "CRIT"
	case SevHigh:
		return "HIGH"
	case SevMedium:
		return "MED "
	case SevLow:
		return "LOW "
	default:
		return "INFO"
	}
}

// Weight is the number of points a single failed finding of this severity
// removes from the base score of 100.
func (s Severity) Weight() float64 {
	switch s {
	case SevCritical:
		return 35
	case SevHigh:
		return 18
	case SevMedium:
		return 7
	case SevLow:
		return 2
	default:
		return 0
	}
}

// SeverityFromString parses a label back into a Severity (used by config /
// baseline files). Unknown values map to SevInfo.
func SeverityFromString(s string) Severity {
	switch s {
	case "CRITICAL":
		return SevCritical
	case "HIGH":
		return SevHigh
	case "MEDIUM":
		return SevMedium
	case "LOW":
		return SevLow
	default:
		return SevInfo
	}
}

// Finding is the atomic result unit. A check emits zero or more of these.
// Passed == true  -> the control is satisfied (good).
// Passed == false -> a problem was found; Severity drives the score penalty.
type Finding struct {
	ID          string   `json:"id"`                    // stable identifier, e.g. "LNX-SSH-ROOT"
	Category    string   `json:"category"`              // grouping, e.g. "kernel", "disk", "network"
	Title       string   `json:"title"`                 // one-line human summary
	Severity    Severity `json:"-"`                     // numeric severity
	SeverityStr string   `json:"severity"`              // serialised label (set by Normalise)
	Passed      bool     `json:"passed"`                // true = secure, false = issue
	State       State    `json:"state,omitempty"`       // what the check established, see Status
	Detail      string   `json:"detail,omitempty"`      // what was observed
	Remediation string   `json:"remediation,omitempty"` // how to fix it
	Evidence    []string `json:"evidence,omitempty"`    // raw supporting lines (paths, config, etc.)
	Err         string   `json:"error,omitempty"`       // set if the check could not run reliably
	Accepted    string   `json:"accepted,omitempty"`    // reason this finding was knowingly accepted
	// Superseded names the finding that already charged for this exposure.
	// The finding stays visible with its real severity; it simply is not
	// counted twice, because one decision should cost points once.
	Superseded string `json:"superseded,omitempty"`
	// Uncovered liste les preuves qu'une dérogation existante ne couvre pas, et
	// qui laissent donc le constat ouvert.
	Uncovered  []string    `json:"uncovered,omitempty"`
	References []Reference `json:"references,omitempty"` // published controls this finding maps to
}

// Normalise fills serialisation-only fields. Call before marshalling.
func (f *Finding) Normalise() {
	f.SeverityStr = f.Severity.String()
	f.State = f.Status()
	if len(f.References) == 0 {
		f.References = ReferencesFor(f.ID)
	}
}

// HostInfo captures the environment the scan ran in.
type HostInfo struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`       // runtime.GOOS
	Arch     string `json:"arch"`     // runtime.GOARCH
	Kernel   string `json:"kernel"`   // uname / os version string
	Platform string `json:"platform"` // friendly OS name + version when available
	NumCPU   int    `json:"num_cpu"`
}

// Report is the full output of a scan.
type Report struct {
	Tool       string    `json:"tool"`
	Version    string    `json:"version"`
	Author     string    `json:"author,omitempty"`
	Repository string    `json:"repository,omitempty"`
	Host       HostInfo  `json:"host"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	DurationMS int64     `json:"duration_ms"`
	Score      int       `json:"score"` // overall = the lower of the two axes
	Grade      string    `json:"grade"` // A..F, derived from Score
	Hardening  AxisScore `json:"hardening"`
	Integrity  AxisScore `json:"integrity"`
	Verdict    string    `json:"verdict"`
	Profile    string    `json:"profile,omitempty"`    // class of machine, deciding built-in waivers
	Suppressed int       `json:"suppressed,omitempty"` // findings neutralised by an accepted exception
	// Warnings dit ce que l'analyse n'a pas pris en compte, ou à tort peut-être.
	Warnings []string `json:"warnings,omitempty"`
	// Weights publishes the penalty attached to each severity, so a reader of
	// the JSON can recompute the score instead of trusting it.
	Weights  map[string]float64 `json:"weights"`
	Counts   map[string]int     `json:"counts"`
	Findings []Finding          `json:"findings"`
}
