package host

import (
	"database/sql/driver"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/SiriusScan/go-api/sirius"
)

const (
	// clockTolerance is how far an accepted clock may be from the server's.
	clockTolerance = 5 * time.Minute
	// sameClock is how far the clock offsets of two reports may differ when
	// their times are compared directly.
	sameClock = 5 * time.Second
	// maxAssertions limits the entries of one observation, without the
	// unattributed one.
	maxAssertions = 32

	kindLegacy       = "legacy"
	kindUnattributed = "unattributed"

	statusActive        = "active"
	statusResolved      = "resolved"
	statusFalsePositive = "false_positive"
)

// serverClock is replaced in tests.
var serverClock = time.Now

// storedTime is t as PostgreSQL keeps it, so stored times compare equal.
func storedTime(t time.Time) time.Time {
	return t.UTC().Truncate(time.Microsecond)
}

// assertion is one check saying that a finding is present.
type assertion struct {
	CheckRef
	Kind       string    `json:"kind"`
	Standing   bool      `json:"standing"`
	DetectedAt time.Time `json:"detected_at"`
	ClearAfter time.Time `json:"clear_after"`
	// ClockOffset is the server's time minus sent_at of the report that set
	// ClearAfter. Without it ClearAfter is a server time that has a margin.
	ClockOffset *time.Duration `json:"clock_offset,omitempty"`
}

func (a assertion) sameCheck(b assertion) bool {
	return a.Kind == b.Kind && a.ID == b.ID && a.Context == b.Context
}

// checkState is the check_state column. LastSeen is the row's last_seen when
// the state was written; another value there means an unknown writer.
type checkState struct {
	LastSeen *time.Time  `json:"last_seen"`
	Checks   []assertion `json:"checks"`
}

func (s checkState) Value() (driver.Value, error) {
	encoded, err := json.Marshal(s)
	return string(encoded), err
}

// readCheckState returns the state of a stored row. Without a state that
// belongs to this row nobody knows who found it, so an entry that no clean
// check can clear is added.
func readCheckState(raw []byte, lastSeen *time.Time, now time.Time) checkState {
	var state checkState
	if len(raw) == 0 || json.Unmarshal(raw, &state) != nil {
		state = checkState{}
	}
	written, seen := state.LastSeen, now
	state.LastSeen = nil
	if lastSeen != nil {
		seen = storedTime(*lastSeen)
		state.LastSeen = &seen
	}
	sameWriter := written == nil && lastSeen == nil || written != nil && lastSeen != nil && written.Equal(seen)
	if sameWriter && len(state.Checks) > 0 {
		return state
	}
	state, _ = state.withFinding(assertion{Kind: kindUnattributed}, seen, nil)
	return state
}

// findingCheck names the check behind a finding. hid is the host ID in the report.
func findingCheck(metadata map[string]interface{}, hid string) assertion {
	if raw, ok := metadata["check"]; ok {
		var check CheckRef
		if encoded, err := json.Marshal(raw); err == nil && json.Unmarshal(encoded, &check) == nil && check.valid() && check.belongsTo(hid) {
			return assertion{CheckRef: check}
		}
		return assertion{Kind: kindUnattributed}
	}
	if id, ok := metadata["template_id"].(string); ok && id != "" && validName("template:"+id) && validName(hid) {
		return assertion{Kind: kindLegacy, CheckRef: CheckRef{ID: "template:" + id, Context: "agent:" + hid}}
	}
	return assertion{Kind: kindUnattributed}
}

func (c CheckRef) belongsTo(hid string) bool {
	if !strings.HasPrefix(c.ID, "template:") {
		return true
	}
	agent, _, ok := strings.Cut(c.Context, ";")
	return validName(hid) && ok && agent == "agent:"+hid
}

// withFinding records that a check found the finding. coverage is nil unless it
// was accepted. An ignored finding must not change the row at all.
func (s checkState) withFinding(found assertion, now time.Time, coverage *Coverage) (next checkState, ignored bool) {
	limit := now.Add(clockTolerance)
	found.Standing, found.DetectedAt, found.ClearAfter = true, now, limit
	if coverage != nil {
		offset := now.Sub(coverage.SentAt)
		found.DetectedAt, found.ClearAfter, found.ClockOffset = coverage.CompletedAt, coverage.CompletedAt, &offset
	}
	checks := slices.Clone(s.Checks)
	at := slices.IndexFunc(checks, found.sameCheck)
	if at < 0 {
		if found.Kind != kindUnattributed && attributed(checks) >= maxAssertions {
			at = oldestCleared(checks)
			if at < 0 {
				return s.withFinding(assertion{Kind: kindUnattributed}, now, coverage)
			}
			checks = slices.Delete(checks, at, at+1)
		}
		return checkState{LastSeen: s.LastSeen, Checks: append(checks, found)}, false
	}

	old := checks[at]
	if old.Standing && old.Revision != found.Revision &&
		(coverage == nil || old.ClearAfter.After(limit) || old.DetectedAt.After(limit) ||
			(!found.DetectedAt.After(old.clearBound(*found.ClockOffset)) && !old.covers(found))) {
		// Neither revision is known to supersede the other. Neither clean
		// result, on its own, can then be trusted to clear this observation.
		return s.withFinding(assertion{Kind: kindUnattributed}, now, coverage)
	}
	switch {
	case old.DetectedAt.After(limit) || old.ClearAfter.After(limit):
		// A clock was wrong when this was written, so its times prove nothing.
		found.DetectedAt, found.ClearAfter, found.ClockOffset = now, limit, nil
	case coverage == nil:
	case found.Kind != kindUnattributed && old.covers(found):
		// Different unattributed findings share one entry, so none is a retry.
		return s, true
	case !found.DetectedAt.After(old.clearBound(*found.ClockOffset)):
		// The order of the two is unknown, but both happened before now.
		found.ClearAfter, found.ClockOffset = limit, nil
	}
	checks[at] = found
	return checkState{LastSeen: s.LastSeen, Checks: checks}, false
}

// covers says whether found, from a report with accepted coverage, is a retry or
// a late report that is older than what a already says. In doubt the answer is
// no, and the finding counts.
func (a assertion) covers(found assertion) bool {
	last := a.DetectedAt
	if !a.Standing {
		if a.Revision != found.Revision {
			return false // The clean run never checked this revision.
		}
		last = a.ClearAfter
	}
	if last.Sub(found.DetectedAt) > 2*clockTolerance {
		return true
	}
	sameRevision := a.Revision == found.Revision
	if sameRevision && found.DetectedAt.Equal(a.DetectedAt) {
		return true
	}
	if !a.sameClock(*found.ClockOffset) {
		return false
	}
	if a.Standing {
		return found.DetectedAt.Before(a.DetectedAt)
	}
	return sameRevision && found.DetectedAt.Before(a.ClearAfter)
}

// sameClock says whether ClearAfter can be compared directly with the times of a
// report that has this clock offset.
func (a assertion) sameClock(offset time.Duration) bool {
	return a.ClockOffset != nil && (*a.ClockOffset-offset).Abs() <= sameClock
}

// clearBound is the time by the clock with this offset after which a run has
// certainly started later than ClearAfter. Two accepted clocks can be twice the
// tolerance apart.
func (a assertion) clearBound(offset time.Duration) time.Time {
	if a.ClockOffset == nil || a.sameClock(offset) {
		return a.ClearAfter
	}
	return a.ClearAfter.Add(2 * clockTolerance)
}

func attributed(checks []assertion) int {
	n := 0
	for _, check := range checks {
		if check.Kind != kindUnattributed {
			n++
		}
	}
	return n
}

func oldestCleared(checks []assertion) int {
	oldest := -1
	for i, check := range checks {
		if !check.Standing && (oldest < 0 || check.ClearAfter.Before(checks[oldest].ClearAfter)) {
			oldest = i
		}
	}
	return oldest
}

// uncontradicted returns the clean checks that no finding of the same report
// names. A check can report several findings, so its clean result would
// otherwise clear one while it reports another. IDs are read without validation:
// a finding that names its check badly still contradicts it.
func uncontradicted(checks []CleanCheck, findings []sirius.Vulnerability) []CleanCheck {
	found := map[string][]int{}
	for _, finding := range findings {
		port := 0
		if p, _ := extractFindingPortService(finding.Metadata); p != nil {
			port = *p
		}
		var check struct {
			ID string `json:"id"`
		}
		if encoded, err := json.Marshal(finding.Metadata["check"]); err == nil && json.Unmarshal(encoded, &check) == nil {
			found[check.ID] = append(found[check.ID], port)
		}
		if id, ok := finding.Metadata["template_id"].(string); ok {
			found["template:"+id] = append(found["template:"+id], port)
		}
		if script, ok := finding.Metadata["script"].(string); ok {
			found["nse:"+script] = append(found["nse:"+script], port)
		}
	}
	return slices.DeleteFunc(slices.Clone(checks), func(check CleanCheck) bool {
		return slices.ContainsFunc(found[check.ID], func(port int) bool {
			return port == check.Port || port == 0 || check.Port == 0
		})
	})
}

// cleanRun is accepted coverage prepared for lookups.
type cleanRun struct {
	startedAt      time.Time
	clockOffset    time.Duration
	checks         map[CleanCheck]bool
	legacyContext  string
	legacyChecks   map[CleanCheck]bool // of that agent; only ID and endpoint are set
	legacyFindings map[string]bool
}

// newCleanRun needs a report with accepted coverage.
func newCleanRun(report reportContext) cleanRun {
	coverage := report.coverage
	run := cleanRun{startedAt: coverage.StartedAt, clockOffset: report.now.Sub(coverage.SentAt),
		checks: map[CleanCheck]bool{}, legacyChecks: map[CleanCheck]bool{}, legacyFindings: map[string]bool{}}
	for _, check := range coverage.CleanChecks {
		if check.belongsTo(report.hid) {
			run.checks[check] = true
		}
	}
	// Report, legacy list and clean check must all name the same agent.
	if coverage.Legacy == nil || coverage.Legacy.AgentID == "" || coverage.Legacy.AgentID != report.hid {
		return run
	}
	run.legacyContext = "agent:" + report.hid
	for _, check := range coverage.CleanChecks {
		if agent, _, ok := strings.Cut(check.Context, ";"); ok && agent == run.legacyContext {
			run.legacyChecks[CleanCheck{CheckRef: CheckRef{ID: check.ID}, Port: check.Port, Protocol: check.Protocol}] = true
		}
	}
	for _, vid := range coverage.Legacy.Findings {
		run.legacyFindings[vid] = true
	}
	return run
}

func (r cleanRun) clears(check assertion, vid string, endpoint FindingEndpoint) bool {
	if !r.startedAt.After(check.DetectedAt) || !r.startedAt.After(check.clearBound(r.clockOffset)) {
		return false
	}
	switch check.Kind {
	case "":
		return r.checks[CleanCheck{CheckRef: check.CheckRef, Port: endpoint.Port, Protocol: endpoint.Protocol}]
	case kindLegacy:
		return r.legacyFindings[vid] && r.legacyContext == check.Context &&
			r.legacyChecks[CleanCheck{CheckRef: CheckRef{ID: check.ID}, Port: endpoint.Port, Protocol: endpoint.Protocol}]
	}
	return false
}

// withClean applies clean checks to one observation. changed is false when they
// say nothing about it. resolved means that no check stands any more.
func (s checkState) withClean(run cleanRun, vid string, endpoint FindingEndpoint) (next checkState, changed, resolved bool) {
	checks := slices.Clone(s.Checks)
	for i := range checks {
		if run.clears(checks[i], vid, endpoint) {
			checks[i].Standing, checks[i].ClearAfter, checks[i].ClockOffset = false, run.startedAt, &run.clockOffset
			changed = true
		}
	}
	standing := slices.ContainsFunc(checks, func(check assertion) bool { return check.Standing })
	return checkState{LastSeen: s.LastSeen, Checks: checks}, changed, changed && !standing
}
