package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The rules in this file and in resolution.go are docs/finding-resolution.md.

const (
	coverageVersion    = 1
	maxCoverageEntries = 5000
	maxNameLength      = 200
)

var (
	// ErrInvalidCoverage means the coverage breaks a rule of the contract.
	ErrInvalidCoverage = errors.New("invalid report coverage")
	// ErrCoverageVersion means the coverage has a version this SDK does not know.
	ErrCoverageVersion = errors.New("unknown report coverage version")
	// ErrCoverageScan means nobody has confirmed the coordinated scan that the
	// coverage names. The receiver of a report does that and removes scan_id.
	ErrCoverageScan = errors.New("unconfirmed scan in report coverage")
)

var revisionPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Coverage says which checks of a report came back clean.
type Coverage struct {
	Version     int             `json:"version"`
	StartedAt   time.Time       `json:"started_at"`
	CompletedAt time.Time       `json:"completed_at"`
	SentAt      time.Time       `json:"sent_at"`
	CleanChecks []CleanCheck    `json:"clean_checks"`
	Legacy      *LegacyCoverage `json:"legacy,omitempty"`
}

// CheckRef names what decided about a finding. It is also metadata.check.
type CheckRef struct {
	ID       string `json:"id"`
	Revision string `json:"revision"`
	Context  string `json:"context"`
}

// CleanCheck is a check that stated the safe result on one endpoint.
type CleanCheck struct {
	CheckRef
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

// LegacyCoverage lists finding IDs for which every possible check was clean.
type LegacyCoverage struct {
	AgentID  string   `json:"agent_id,omitempty"`
	Findings []string `json:"findings"`
}

// CoverageResult says what the store did with the coverage of a report.
type CoverageResult struct {
	Status string `json:"status"`           // applied, ignored or absent
	Reason string `json:"reason,omitempty"` // invalid, version, scan or clock
}

// DecodeCoverage reads and validates coverage. Missing coverage is nil. Times
// are returned in UTC and whole microseconds, as the database keeps them.
func DecodeCoverage(raw json.RawMessage) (*Coverage, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var header struct {
		Version *int `json:"version"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCoverage, err)
	}
	if header.Version == nil {
		return nil, fmt.Errorf("%w: version is required", ErrInvalidCoverage)
	}
	if *header.Version != coverageVersion {
		return nil, fmt.Errorf("%w: %d", ErrCoverageVersion, *header.Version)
	}
	// Any scan_id, even an unusable one: the store cannot know whether that scan
	// was cancelled or failed.
	var scan struct {
		ID optionalJSON `json:"scan_id"`
	}
	if err := json.Unmarshal(raw, &scan); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCoverage, err)
	}
	if scan.ID {
		return nil, ErrCoverageScan
	}
	// Pointers tell a missing field from its zero value: a clean check without a
	// port must not pass for a statement about the host itself.
	var body struct {
		StartedAt   *time.Time `json:"started_at"`
		CompletedAt *time.Time `json:"completed_at"`
		SentAt      *time.Time `json:"sent_at"`
		CleanChecks *[]struct {
			CheckRef
			Port     *int    `json:"port"`
			Protocol *string `json:"protocol"`
		} `json:"clean_checks"`
		Legacy *struct {
			AgentID  *string   `json:"agent_id"`
			Findings *[]string `json:"findings"`
		} `json:"legacy"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCoverage, err)
	}
	if body.StartedAt == nil || body.CompletedAt == nil || body.SentAt == nil || body.CleanChecks == nil {
		return nil, fmt.Errorf("%w: started_at, completed_at, sent_at and clean_checks are required", ErrInvalidCoverage)
	}
	coverage := &Coverage{Version: coverageVersion, StartedAt: storedTime(*body.StartedAt),
		CompletedAt: storedTime(*body.CompletedAt), SentAt: storedTime(*body.SentAt)}
	if coverage.CompletedAt.Before(coverage.StartedAt) || coverage.SentAt.Before(coverage.CompletedAt) {
		return nil, fmt.Errorf("%w: started_at, completed_at and sent_at are out of order", ErrInvalidCoverage)
	}
	if len(*body.CleanChecks) > maxCoverageEntries {
		return nil, fmt.Errorf("%w: more than %d clean_checks", ErrInvalidCoverage, maxCoverageEntries)
	}
	coverage.CleanChecks = make([]CleanCheck, 0, len(*body.CleanChecks))
	for i, check := range *body.CleanChecks {
		if !check.valid() || check.Port == nil || check.Protocol == nil || !validEndpoint(*check.Port, *check.Protocol) {
			return nil, fmt.Errorf("%w: clean_checks[%d]", ErrInvalidCoverage, i)
		}
		coverage.CleanChecks = append(coverage.CleanChecks, CleanCheck{CheckRef: check.CheckRef, Port: *check.Port, Protocol: *check.Protocol})
	}
	if body.Legacy != nil {
		coverage.Legacy = &LegacyCoverage{}
		if agentID := body.Legacy.AgentID; agentID != nil {
			if !validName(*agentID) {
				return nil, fmt.Errorf("%w: legacy.agent_id", ErrInvalidCoverage)
			}
			coverage.Legacy.AgentID = *agentID
		}
		if body.Legacy.Findings == nil || len(*body.Legacy.Findings) > maxCoverageEntries {
			return nil, fmt.Errorf("%w: legacy.findings needs 0 to %d entries", ErrInvalidCoverage, maxCoverageEntries)
		}
		for i, vid := range *body.Legacy.Findings {
			if !validName(vid) {
				return nil, fmt.Errorf("%w: legacy.findings[%d]", ErrInvalidCoverage, i)
			}
		}
		coverage.Legacy.Findings = *body.Legacy.Findings
	}
	return coverage, nil
}

// optionalJSON is true if the field is there, whatever its value.
type optionalJSON bool

func (o *optionalJSON) UnmarshalJSON([]byte) error {
	*o = true
	return nil
}

// acceptCoverage returns the coverage the store may use, or nil and the reason.
func acceptCoverage(raw json.RawMessage, now time.Time) (*Coverage, CoverageResult) {
	coverage, err := DecodeCoverage(raw)
	switch {
	case errors.Is(err, ErrCoverageVersion):
		return nil, CoverageResult{Status: "ignored", Reason: "version"}
	case errors.Is(err, ErrCoverageScan):
		return nil, CoverageResult{Status: "ignored", Reason: "scan"}
	case err != nil:
		return nil, CoverageResult{Status: "ignored", Reason: "invalid"}
	case coverage == nil:
		return nil, CoverageResult{Status: "absent"}
	case now.Sub(coverage.SentAt).Abs() > clockTolerance:
		return nil, CoverageResult{Status: "ignored", Reason: "clock"}
	}
	return coverage, CoverageResult{Status: "applied"}
}

func (c CheckRef) valid() bool {
	return validName(c.ID) && validName(c.Context) && revisionPattern.MatchString(c.Revision)
}

func validName(name string) bool {
	return name != "" && utf8.RuneCountInString(name) <= maxNameLength && strings.TrimSpace(name) == name &&
		!strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) })
}

func validEndpoint(port int, protocol string) bool {
	switch protocol {
	case "":
		return port == 0
	case "tcp", "udp", "sctp":
		return port >= 1 && port <= 65535
	}
	return false
}
