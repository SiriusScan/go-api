package host

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SiriusScan/go-api/sirius"
	"github.com/SiriusScan/go-api/sirius/migrate"
	"github.com/SiriusScan/go-api/sirius/postgres/models"
	"github.com/SiriusScan/go-api/sirius/scope"
)

const (
	resolutionIP  = "192.0.2.50"
	resolutionVID = "CWE-TEST-1"
)

var resolutionStart = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

// minute is a point in time of a test, in minutes after resolutionStart.
func minute(n int) time.Time { return resolutionStart.Add(time.Duration(n) * time.Minute) }

func check(id string) CheckRef {
	return CheckRef{ID: "template:" + id, Revision: testRevision, Context: "agent:web-01;uid:0;env:1"}
}

func clean(refs ...CheckRef) []CleanCheck {
	checks := []CleanCheck{}
	for _, ref := range refs {
		checks = append(checks, CleanCheck{CheckRef: ref})
	}
	return checks
}

func cleanOn(port int, refs ...CheckRef) []CleanCheck {
	checks := clean(refs...)
	for i := range checks {
		checks[i].Port, checks[i].Protocol = port, "tcp"
	}
	return checks
}

// foundBy is the finding under test on the host itself, or on a TCP port.
func foundBy(check CheckRef, port ...int) sirius.Vulnerability {
	metadata := map[string]interface{}{"check": check}
	if len(port) > 0 {
		metadata["port"], metadata["protocol"] = port[0], "tcp"
	}
	return foundWith(metadata)
}

func foundWith(metadata map[string]interface{}) sirius.Vulnerability {
	return sirius.Vulnerability{VID: resolutionVID, Title: "finding", Confidence: .9, Metadata: metadata}
}

// step is one report, or SQL that stands for somebody else's change.
type step struct {
	start, done int // reporter's clock
	server      int // server's clock; done if zero
	sent        int // done or server, whichever is later, if zero
	found       []sirius.Vulnerability
	clean       []CleanCheck
	legacy      *LegacyCoverage
	noCoverage  bool // cancelled, timed out, or an older reporter
	ip, source  string
	hid         string // web-01 for the host under test
	scope       scope.ResourceScope
	sql         string
	want        string // statuses of the observations under test, if not empty
}

func (s step) report() Report {
	ip, source := s.ip, s.source
	if ip == "" {
		ip = resolutionIP
	}
	if source == "" {
		source = "sirius-agent"
	}
	report := Report{Host: sirius.Host{IP: ip, HID: "web-01", Vulnerabilities: s.found}, Source: models.ScanSource{Name: source}}
	if ip != resolutionIP {
		report.Host.HID = "web-02"
	} else if !s.scope.IsGlobal() {
		report.Host.HID = "web-03"
	}
	if s.hid != "" {
		report.Host.HID = s.hid
	}
	if !s.noCoverage {
		sent := s.sent
		if sent == 0 {
			sent = max(s.done, s.server)
		}
		report.Coverage, _ = json.Marshal(Coverage{Version: 1, StartedAt: minute(s.start), CompletedAt: minute(s.done), SentAt: minute(sent),
			CleanChecks: append([]CleanCheck{}, s.clean...), Legacy: s.legacy})
	}
	return report
}

func setServerClock(t *testing.T, now time.Time) {
	t.Helper()
	serverClock = func() time.Time { return now }
	t.Cleanup(func() { serverClock = time.Now })
}

func (s step) run(t *testing.T, repo *HostRepository) ReportResult {
	t.Helper()
	if s.sql != "" {
		if err := repo.db.Exec(s.sql).Error; err != nil {
			t.Fatal(err)
		}
		return ReportResult{}
	}
	server := s.server
	if server == 0 {
		server = s.done
	}
	setServerClock(t, minute(server))
	result, err := repo.addReportWithResult(s.scope, s.report())
	if err != nil {
		t.Fatal(err)
	}
	return result
}

type resolutionRow struct {
	EndpointPort int
	Status       string
	FirstSeen    time.Time
	LastSeen     time.Time
	ResolvedAt   *time.Time
	ReopenedAt   *time.Time
	Whole        string
}

// resolutionRows are the agent's observations of the finding under test on the
// global test host.
func resolutionRows(t *testing.T, repo *HostRepository) []resolutionRow {
	t.Helper()
	var rows []resolutionRow
	if err := repo.db.Raw(`SELECT hv.*, to_jsonb(hv)::text AS whole FROM host_vulnerabilities hv JOIN hosts h ON h.id = hv.host_id
		JOIN vulnerabilities v ON v.id = hv.vulnerability_id AND v.v_id = ?
		WHERE h.ip = ? AND h.owner_subject_id = '' AND hv.source = 'sirius-agent' ORDER BY hv.endpoint_port`, resolutionVID, resolutionIP).Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	return rows
}

func runSteps(t *testing.T, repo *HostRepository, steps []step) {
	t.Helper()
	for i, step := range steps {
		step.run(t, repo)
		if step.want == "" {
			continue
		}
		statuses := []string{}
		for _, row := range resolutionRows(t, repo) {
			statuses = append(statuses, row.Status)
		}
		if got := strings.Join(statuses, " "); got != step.want {
			t.Fatalf("after step %d: %q, want %q", i+1, got, step.want)
		}
	}
}

func resetResolution(t *testing.T, repo *HostRepository) {
	t.Helper()
	if err := repo.db.Exec("TRUNCATE hosts, vulnerabilities, host_vulnerabilities, scan_history_entries CASCADE").Error; err != nil {
		t.Fatal(err)
	}
}

func finding(all ...sirius.Vulnerability) []sirius.Vulnerability { return all }

func TestIssue242(t *testing.T) {
	repo, _ := journalPostgresFixture(t)
	a, b := check("A"), check("B")
	found := step{start: 0, done: 1, found: finding(foundBy(a)), want: "active"}
	for name, steps := range map[string][]step{
		"1 reported in consecutive scans":      {found, {start: 10, done: 11, found: finding(foundBy(a)), want: "active"}},
		"2 absent from a later clean report":   {found, {start: 10, done: 11, clean: clean(a), want: "resolved"}},
		"2 absent without its check":           {found, {start: 10, done: 11, clean: clean(b), want: "active"}},
		"3 other sources are not affected":     {found, {start: 10, done: 11, clean: clean(a), source: "nmap", want: "active"}},
		"4 other hosts are not affected":       {found, {start: 10, done: 11, clean: clean(a), ip: "192.0.2.51", want: "active"}},
		"5 empty report resolves clean checks": {{start: 0, done: 1, found: finding(foundBy(a, 443), foundBy(b, 8443))}, {start: 10, done: 11, clean: cleanOn(443, a), want: "resolved active"}},
		"5 empty report without clean checks":  {found, {start: 10, done: 11, want: "active"}},
		"6 detected again":                     {found, {start: 10, done: 11, clean: clean(a), want: "resolved"}, {start: 20, done: 21, found: finding(foundBy(a)), want: "active"}},
		"8 partial report":                     {found, {start: 10, done: 11, clean: clean(a), noCoverage: true, want: "active"}},
		"9 scoped report":                      {found, {start: 10, done: 11, clean: clean(a), scope: scope.ForSubject("tenant-b"), want: "active"}},
	} {
		t.Run(name, func(t *testing.T) {
			resetResolution(t, repo)
			runSteps(t, repo, steps)
		})
	}
	t.Run("7 failed transaction", func(t *testing.T) {
		resetResolution(t, repo)
		runSteps(t, repo, []step{found})
		before := reportState(t, repo)
		if err := repo.db.Exec(`ALTER TABLE scan_history_entries ADD CONSTRAINT injected_failure CHECK (scan_time IS NULL) NOT VALID`).Error; err != nil {
			t.Fatal(err)
		}
		setServerClock(t, minute(11))
		result, err := repo.addReportWithResult(scope.Global(), step{start: 10, done: 11, clean: clean(a)}.report())
		if err == nil || result != (ReportResult{}) {
			t.Fatalf("expected the injected failure, got %+v", result)
		}
		if after := reportState(t, repo); !reflect.DeepEqual(before, after) {
			t.Fatalf("failed report changed state:\nbefore=%v\nafter=%v", before, after)
		}
		if err := repo.db.Exec("ALTER TABLE scan_history_entries DROP CONSTRAINT injected_failure").Error; err != nil {
			t.Fatal(err)
		}
		runSteps(t, repo, []step{{start: 10, done: 11, clean: clean(a), want: "resolved"}})
	})
}

func TestResolutionRules(t *testing.T) {
	repo, _ := journalPostgresFixture(t)
	a, b := check("A"), check("B")
	otherRevision, otherContext := a, a
	otherRevision.Revision = "sha256:" + strings.Repeat("0", 64)
	otherContext.Context = "agent:web-01;uid:501;env:1"
	found := step{start: 0, done: 1, found: finding(foundBy(a)), want: "active"}
	cleared := step{start: 20, done: 21, clean: clean(a), want: "resolved"}
	setStatus := func(status string) step {
		return step{sql: "UPDATE host_vulnerabilities SET status = '" + status + "'", want: status}
	}
	other := func(metadata map[string]interface{}) []sirius.Vulnerability {
		return finding(sirius.Vulnerability{VID: "CWE-TEST-2", Metadata: metadata})
	}
	on443 := map[string]interface{}{"check": a, "port": 443, "protocol": "tcp"}
	on443OtherRevision := map[string]interface{}{"check": otherRevision, "port": 443, "protocol": "tcp"}
	foundOn443 := step{start: 0, done: 1, found: finding(foundBy(a, 443)), want: "active"}
	legacyFound := step{done: 1, noCoverage: true, found: finding(foundWith(map[string]interface{}{"template_id": "A"})), want: "active"}
	legacyWeb01 := &LegacyCoverage{AgentID: "web-01", Findings: []string{resolutionVID}}
	withContext := func(context string) CheckRef { return CheckRef{ID: a.ID, Revision: a.Revision, Context: context} }
	// Same check and context by two clocks: one is four minutes fast, the other
	// four minutes slow. The finding is newer, although its time is older.
	fastClean := step{start: 9, done: 10, sent: 10, server: 6, clean: clean(a)}
	slowFinding := step{start: 5, done: 6, sent: 6, server: 10, found: finding(foundBy(a)), want: "active"}
	for name, steps := range map[string][]step{
		"wrong revision":        {found, {start: 20, done: 21, clean: clean(otherRevision), want: "active"}},
		"wrong reporting agent": {found, {start: 20, done: 21, hid: "web-09", clean: clean(a), want: "active"}},
		"delayed other revision, uncertain clock": {{start: 5, done: 6, found: finding(foundBy(a))},
			{start: 0, done: 1, sent: 7, server: 8, found: finding(foundBy(otherRevision))},
			{start: 30, done: 31, clean: clean(otherRevision), want: "active"}},
		"other revision without coverage": {found, {done: 8, noCoverage: true, found: finding(foundBy(otherRevision))},
			{start: 30, done: 31, clean: clean(otherRevision), want: "active"}},
		"wrong context":  {found, {start: 20, done: 21, clean: clean(otherContext), want: "active"}},
		"wrong endpoint": {found, {start: 20, done: 21, clean: cleanOn(443, a), want: "active"}},
		"new revision replaces the old one": {found, {start: 5, done: 6, found: finding(foundBy(otherRevision))},
			{start: 20, done: 21, clean: clean(a), want: "active"}, {start: 30, done: 31, clean: clean(otherRevision), want: "resolved"}},
		"clean run started at the detection": {found, {start: 1, done: 2, clean: clean(a), want: "active"}},
		"late older clean report":            {{start: 9, done: 10, found: finding(foundBy(a))}, {start: 5, done: 6, server: 11, clean: clean(a), want: "active"}},
		"check both clean and in a finding":  {found, {start: 20, done: 21, found: finding(foundBy(a)), clean: clean(a), want: "active"}},
		"retry just after the resolution": {found, {start: 3, done: 4, clean: clean(a), want: "resolved"},
			{start: 0, done: 1, server: 5, found: finding(foundBy(a)), want: "resolved"},
			{start: 0, done: 1, sent: 5, server: 7, found: finding(foundBy(a)), want: "resolved"}, // the clock moved
			{start: 8, done: 9, found: finding(foundBy(a)), want: "active"}},
		"late older finding by the same clock":        {found, cleared, {start: 18, done: 19, server: 22, found: finding(foundBy(a)), want: "resolved"}},
		"late finding of the first report":            {{start: 0, done: 1, found: finding(foundBy(a))}, {start: 2, done: 3, found: finding(foundBy(a))}, {start: 5, done: 6, clean: clean(a), want: "resolved"}, {start: 0, done: 1, server: 7, found: finding(foundBy(a)), want: "resolved"}},
		"finding that ended as the clean run started": {found, cleared, {start: 19, done: 20, server: 22, found: finding(foundBy(a)), want: "active"}},
		"late finding of another revision":            {found, cleared, {start: 18, done: 19, server: 22, found: finding(foundBy(otherRevision)), want: "active"}},
		"late finding of another context":             {found, cleared, {start: 18, done: 19, server: 22, found: finding(foundBy(otherContext)), want: "active"}},
		"new finding after the clock moved back":      {found, cleared, {start: 18, done: 19, sent: 19, server: 23, found: finding(foundBy(a)), want: "active"}},
		"retry without coverage counts":               {found, cleared, {done: 1, server: 22, noCoverage: true, found: finding(foundBy(a)), want: "active"}},
		"late older finding up to ten minutes": {found, cleared, {start: 9, done: 10, sent: 21, server: 22, found: finding(foundBy(a)), want: "active"},
			{start: 27, done: 28, clean: clean(a), want: "active"}, {start: 28, done: 29, clean: clean(a), want: "resolved"}},
		"late older finding beyond ten minutes":  {found, cleared, {start: 8, done: 9, server: 22, found: finding(foundBy(a)), want: "resolved"}},
		"late other revision beyond ten minutes": {found, cleared, {start: 8, done: 9, server: 22, found: finding(foundBy(otherRevision)), want: "active"}},
		"conflicting revisions at one instant": {{start: 0, done: 1, found: finding(foundBy(a), foundBy(otherRevision))},
			{start: 20, done: 21, clean: clean(a), want: "active"}, {start: 40, done: 41, clean: clean(otherRevision), want: "active"}},
		"two clocks, clean report first": {{start: -20, done: -19, found: finding(foundBy(a))}, fastClean, slowFinding,
			{start: 15, done: 16, clean: clean(a), want: "active"}, {start: 16, done: 17, clean: clean(a), want: "resolved"}},
		"two clocks, finding first": {slowFinding, {start: 9, done: 10, sent: 10, server: 11, clean: clean(a), want: "active"},
			{start: 16, done: 17, clean: clean(a), want: "active"}, {start: 17, done: 18, clean: clean(a), want: "resolved"}},
		"two clocks, both detections count": {{start: 9, done: 10, sent: 10, server: 6, found: finding(foundBy(a))}, slowFinding,
			{start: 11, done: 12, sent: 12, server: 16, clean: clean(a), want: "active"}},
		"check reports another finding":                   {found, {start: 20, done: 21, found: other(map[string]interface{}{"check": a}), clean: clean(a), want: "active"}},
		"check reports another finding elsewhere":         {found, {start: 20, done: 21, found: other(on443), clean: clean(a), want: "active"}},
		"check reports another finding on the host":       {foundOn443, {start: 20, done: 21, found: other(map[string]interface{}{"check": a}), clean: cleanOn(443, a), want: "active"}},
		"check reports another finding on another port":   {{start: 0, done: 1, found: finding(foundBy(a, 8443))}, {start: 20, done: 21, found: other(on443), clean: cleanOn(8443, a), want: "resolved"}},
		"check reports another finding, another revision": {foundOn443, {start: 20, done: 21, found: other(on443OtherRevision), clean: cleanOn(443, a), want: "active"}},
		"check reports another finding with a bad name":   {found, {start: 20, done: 21, found: other(map[string]interface{}{"check": map[string]interface{}{"id": a.ID, "revision": 7}}), clean: clean(a), want: "active"}},
		"template reports another finding":                {found, {start: 20, done: 21, found: other(map[string]interface{}{"template_id": "A"}), clean: clean(a), want: "active"}},
		"legacy, check reports another finding":           {legacyFound, {start: 20, done: 21, found: other(map[string]interface{}{"check": a}), clean: clean(a), legacy: legacyWeb01, want: "active"}},
		"another check reports another finding":           {found, {start: 20, done: 21, found: other(map[string]interface{}{"check": b}), clean: clean(a), want: "resolved"}},
		"legacy, report of another host ID":               {legacyFound, {start: 20, done: 21, hid: "web-09", clean: clean(a), legacy: legacyWeb01, want: "active"}},
		"legacy, clean check of another agent":            {legacyFound, {start: 20, done: 21, clean: clean(withContext("agent:web-010;uid:0;env:1")), legacy: legacyWeb01, want: "active"}},
		"legacy, clean check without a full context":      {legacyFound, {start: 20, done: 21, clean: clean(withContext("agent:web-01")), legacy: legacyWeb01, want: "active"}},
		"legacy, agent that is not the clean check's": {
			{done: 1, noCoverage: true, hid: "web-09", found: finding(foundWith(map[string]interface{}{"template_id": "A"}))},
			{start: 20, done: 21, hid: "web-09", clean: clean(a), legacy: &LegacyCoverage{AgentID: "web-09", Findings: []string{resolutionVID}}, want: "active"},
			{start: 30, done: 31, hid: "web-09", clean: clean(withContext("agent:web-09;uid:0;env:1")), legacy: &LegacyCoverage{AgentID: "web-09", Findings: []string{resolutionVID}}, want: "resolved"}},
		"old finding without coverage counts": {found, cleared, {done: 9, server: 22, noCoverage: true, found: finding(foundBy(a)), want: "active"}},
		"stored time in the future": {found, {start: 60, done: 61, clean: clean(a), want: "resolved"},
			{start: 2, done: 3, found: finding(foundBy(a)), want: "active"}, {start: 9, done: 10, clean: clean(a), want: "resolved"}},
		"finding without coverage needs five minutes": {{done: 1, noCoverage: true, found: finding(foundBy(a))},
			{start: 6, done: 7, clean: clean(a), want: "active"}, {start: 7, done: 8, clean: clean(a), want: "resolved"}},
		"two checks on one finding": {{start: 0, done: 1, found: finding(foundBy(a), foundBy(b))},
			{start: 20, done: 21, clean: clean(a), want: "active"}, {start: 30, done: 31, clean: clean(b), want: "resolved"}},
		"two endpoints of one finding": {{start: 0, done: 1, found: finding(foundBy(a, 443), foundBy(a, 8443))},
			{start: 20, done: 21, clean: cleanOn(8443, a), want: "active resolved"}},
		"false positive": {found, setStatus("false_positive"), {start: 5, done: 6, found: finding(foundBy(a)), want: "false_positive"},
			{done: 7, noCoverage: true, found: finding(foundBy(a)), want: "false_positive"},
			{start: 20, done: 21, clean: clean(a), want: "false_positive"},
			// Everything is clean underneath, so the next clean run resolves it.
			setStatus("active"), {start: 20, done: 21, clean: clean(a), want: "active"}, {start: 30, done: 31, clean: clean(a), want: "resolved"}},
		"unattributed finding is never cleared": {{start: 0, done: 1, found: finding(foundWith(nil))},
			{start: 5, done: 6, found: finding(foundBy(a))}, {start: 20, done: 21, clean: clean(a), legacy: &LegacyCoverage{Findings: []string{resolutionVID}}, want: "active"}},
		"unknown writer": {found, {sql: "UPDATE host_vulnerabilities SET last_seen = last_seen + interval '1 microsecond'"}, {start: 20, done: 21, clean: clean(a), want: "active"},
			{start: 30, done: 31, clean: clean(a), want: "active"}},
		"unreadable state":            {found, {sql: `UPDATE host_vulnerabilities SET check_state = '{"last_seen": 1}'`}, {start: 20, done: 21, clean: clean(a), want: "active"}},
		"row from before the upgrade": {found, {sql: "UPDATE host_vulnerabilities SET check_state = NULL"}, {start: 5, done: 6, found: finding(foundBy(a))}, {start: 20, done: 21, clean: clean(a), want: "active"}},
		"clean check with a slow clock": {found, {start: 20, done: 21, sent: 21, server: 27, clean: clean(a), want: "active"},
			{start: 20, done: 21, sent: 21, server: 26, clean: clean(a), want: "resolved"}},
		"clean check with a fast clock":            {found, {start: 20, done: 21, sent: 21, server: 15, clean: clean(a), want: "active"}},
		"finding with a slow clock":                {found, cleared, {start: 5, done: 6, sent: 6, server: 40, found: finding(foundBy(a)), want: "active"}},
		"finding with a fast clock":                {found, cleared, {start: 60, done: 61, sent: 61, server: 40, found: finding(foundBy(a)), want: "active"}, {start: 46, done: 47, clean: clean(a), want: "resolved"}},
		"legacy template cleared when listed":      legacyTemplate(&LegacyCoverage{AgentID: "web-01", Findings: []string{resolutionVID}}, "resolved"),
		"legacy template not listed":               legacyTemplate(&LegacyCoverage{AgentID: "web-01", Findings: []string{"CWE-TEST-2"}}, "active"),
		"legacy template without legacy coverage":  legacyTemplate(nil, "active"),
		"legacy template of another agent":         legacyTemplate(&LegacyCoverage{AgentID: "web-02", Findings: []string{resolutionVID}}, "active"),
		"legacy template and coverage of no agent": legacyTemplate(&LegacyCoverage{Findings: []string{resolutionVID}}, "active"),
	} {
		t.Run(name, func(t *testing.T) {
			resetResolution(t, repo)
			runSteps(t, repo, steps)
		})
	}
}

func legacyTemplate(legacy *LegacyCoverage, want string) []step {
	return []step{
		{done: 1, noCoverage: true, found: finding(foundWith(map[string]interface{}{"template_id": "A"}))},
		{start: 6, done: 7, clean: clean(check("A")), legacy: legacy, want: "active"}, // within five minutes
		{start: 20, done: 21, clean: clean(check("A")), legacy: legacy, want: want},
	}
}

func TestResolutionOfBackfilledRows(t *testing.T) {
	repo, _ := journalPostgresFixture(t)
	steps := migrate.Migrations()
	backfill := steps[len(steps)-1]
	if backfill.Version != "014_finding_resolution" {
		t.Fatal("014 must be the last migration")
	}
	smb := CheckRef{ID: "nse:smb2-security-mode", Revision: testRevision, Context: "smb:445"}
	for name, tc := range map[string]struct {
		source, metadata string
		check            CheckRef
		legacy           LegacyCoverage
		want             string
	}{
		"listed template":     {"sirius-agent", `{"template_id":"A"}`, check("A"), LegacyCoverage{AgentID: "web-01", Findings: []string{resolutionVID}}, "resolved"},
		"unlisted template":   {"sirius-agent", `{"template_id":"A"}`, check("A"), LegacyCoverage{AgentID: "web-01", Findings: []string{}}, "active"},
		"another agent":       {"sirius-agent", `{"template_id":"A"}`, check("A"), LegacyCoverage{AgentID: "web-02", Findings: []string{resolutionVID}}, "active"},
		"SMB signing":         {"nmap", `{"script":"smb2-security-mode"}`, smb, LegacyCoverage{Findings: []string{resolutionVID}}, "active"},
		"nothing to identify": {"sirius-agent", `{}`, check("A"), LegacyCoverage{AgentID: "web-01", Findings: []string{resolutionVID}}, "active"},
	} {
		t.Run(name, func(t *testing.T) {
			resetResolution(t, repo)
			for _, sql := range []string{
				`INSERT INTO hosts (id,h_id,ip) VALUES (1,'web-01','` + resolutionIP + `')`,
				`INSERT INTO vulnerabilities (id,v_id) VALUES (1,'` + resolutionVID + `')`,
				`INSERT INTO host_vulnerabilities (host_id,vulnerability_id,source,first_seen,last_seen,status,finding) VALUES
				 (1,1,'` + tc.source + `','2025-01-01','2026-12-24T10:00:00.123456Z','active','{"vid":"` + resolutionVID + `","metadata":` + tc.metadata + `}')`,
			} {
				if err := repo.db.Exec(sql).Error; err != nil {
					t.Fatal(err)
				}
			}
			if err := backfill.Apply(repo.db); err != nil {
				t.Fatal(err)
			}
			step{start: 6, done: 7, source: tc.source, clean: clean(tc.check), legacy: &tc.legacy}.run(t, repo)
			var status string
			if err := repo.db.Raw("SELECT status FROM host_vulnerabilities").Scan(&status).Error; err != nil {
				t.Fatal(err)
			}
			if status != tc.want {
				t.Fatalf("status %q, want %q", status, tc.want)
			}
		})
	}
}

func TestConcurrentResolutionAndDetection(t *testing.T) {
	repo, _ := journalPostgresFixture(t)
	a := check("A")
	step{start: 0, done: 1, found: finding(foundBy(a))}.run(t, repo)
	first := resolutionRows(t, repo)[0].FirstSeen
	setServerClock(t, minute(30))
	// Every ordering of duplicate deliveries must leave the latest detection active.
	start := make(chan struct{})
	results := make(chan error, 12)
	for i := 0; i < cap(results); i++ {
		s := step{start: 10, done: 11, sent: 30, clean: clean(a)}
		if i%2 == 0 {
			s = step{start: 20, done: 21, sent: 30, found: finding(foundBy(a))}
		}
		go func(report Report) {
			<-start
			_, err := repo.addReportWithResult(scope.Global(), report)
			results <- err
		}(s.report())
	}
	close(start)
	for i := 0; i < cap(results); i++ {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	rows := resolutionRows(t, repo)
	if len(rows) != 1 || rows[0].Status != "active" || !rows[0].FirstSeen.Equal(first) {
		t.Fatalf("expected one active observation with its original first_seen: %+v", rows)
	}
}

func TestResolutionTimesAndResult(t *testing.T) {
	repo, _ := journalPostgresFixture(t)
	a := check("A")
	row := func() resolutionRow {
		t.Helper()
		rows := resolutionRows(t, repo)
		if len(rows) != 1 {
			t.Fatalf("rows=%+v", rows)
		}
		return rows[0]
	}
	first := step{start: 0, done: 1, found: finding(foundBy(a))}
	if result := first.run(t, repo); result != (ReportResult{Coverage: CoverageResult{Status: "applied"}}) {
		t.Fatalf("first report: %+v", result)
	}
	found := row()
	first.server = 3
	first.run(t, repo)
	if got := row(); got.Whole != found.Whole {
		t.Fatalf("retried finding changed the row:\n%s\n%s", found.Whole, got.Whole)
	}

	safe := step{start: 10, done: 11, server: 12, clean: clean(a)}
	if result := safe.run(t, repo); result.Resolved != 1 || result.Reopened != 0 {
		t.Fatalf("clean report: %+v", result)
	}
	resolved := row()
	if resolved.Status != "resolved" || resolved.ResolvedAt == nil || !resolved.ResolvedAt.Equal(minute(12)) || !resolved.LastSeen.Equal(minute(1)) {
		t.Fatalf("resolved row: %+v", resolved)
	}
	safe.server = 14
	if result := safe.run(t, repo); result.Resolved != 0 || row().Whole != resolved.Whole {
		t.Fatalf("retried clean report changed the row: %+v", result)
	}

	if result := (step{start: 20, done: 21, found: finding(foundBy(a))}).run(t, repo); result.Resolved != 0 || result.Reopened != 1 {
		t.Fatalf("detected again: %+v", result)
	}
	reopened := row()
	if reopened.Status != "active" || !reopened.FirstSeen.Equal(minute(1)) || !reopened.LastSeen.Equal(minute(21)) ||
		reopened.ResolvedAt == nil || !reopened.ResolvedAt.Equal(minute(12)) || reopened.ReopenedAt == nil || !reopened.ReopenedAt.Equal(minute(21)) {
		t.Fatalf("reopened row: %+v", reopened)
	}
	sources, err := repo.getVulnerabilitySources(hostIDFor(t, repo, "", resolutionIP))
	if err != nil || len(sources) != 1 || sources[0].ResolvedAt == nil || sources[0].ReopenedAt == nil {
		t.Fatalf("sources %+v: %v", sources, err)
	}
}

// Findings are stored whatever the coverage looks like.
func TestUnusableCoverageKeepsTheReport(t *testing.T) {
	repo, _ := journalPostgresFixture(t)
	good := string(step{start: 1, done: 2, sent: 2}.report().Coverage)
	for name, tc := range map[string]struct {
		coverage string
		server   int
		want     CoverageResult
	}{
		"absent":  {"", 2, CoverageResult{Status: "absent"}},
		"invalid": {`{"version":1}`, 2, CoverageResult{Status: "ignored", Reason: "invalid"}},
		"broken":  {`{"version":`, 2, CoverageResult{Status: "ignored", Reason: "invalid"}},
		"version": {`{"version":2}`, 2, CoverageResult{Status: "ignored", Reason: "version"}},
		"clock":   {good, 8, CoverageResult{Status: "ignored", Reason: "clock"}},
		"applied": {good, 7, CoverageResult{Status: "applied"}},
	} {
		t.Run(name, func(t *testing.T) {
			resetResolution(t, repo)
			setServerClock(t, minute(tc.server))
			report := step{noCoverage: true, found: finding(foundBy(check("A")))}.report()
			report.Coverage = json.RawMessage(tc.coverage)
			result, err := repo.addReportWithResult(scope.Global(), report)
			if err != nil || result.Coverage != tc.want {
				t.Fatalf("got %+v %v, want %+v", result.Coverage, err, tc.want)
			}
			if rows := resolutionRows(t, repo); len(rows) != 1 || rows[0].Status != "active" {
				t.Fatalf("finding not stored: %+v", rows)
			}
		})
	}
}

func TestLinkHostVulnerabilityStaysUnattributed(t *testing.T) {
	repo, _ := journalPostgresFixture(t)
	a := check("A")
	runSteps(t, repo, []step{{start: 0, done: 1, found: finding(foundBy(a, 443), foundBy(a, 8443))},
		{start: 10, done: 11, clean: cleanOn(443, a), want: "resolved active"},
		{sql: "UPDATE host_vulnerabilities SET status = 'false_positive' WHERE endpoint_port = 8443"}})
	var vulnID uint
	if err := repo.db.Raw("SELECT id FROM vulnerabilities").Scan(&vulnID).Error; err != nil {
		t.Fatal(err)
	}
	setServerClock(t, minute(15))
	if err := repo.LinkHostVulnerability(hostIDFor(t, repo, "", resolutionIP), vulnID, models.ScanSource{Name: "sirius-agent"}); err != nil {
		t.Fatal(err)
	}
	if rows := resolutionRows(t, repo); rows[0].ReopenedAt == nil || !rows[0].ReopenedAt.Equal(minute(15)) {
		t.Fatalf("linked rows: %+v", rows)
	}
	runSteps(t, repo, []step{{start: 30, done: 31, clean: append(cleanOn(443, a), cleanOn(8443, a)...), want: "active false_positive"}})
}

// A host-level row without a snapshot moves to the endpoint with its state.
func TestAdoptedRowStaysUnattributed(t *testing.T) {
	repo, _ := journalPostgresFixture(t)
	a := check("A")
	runSteps(t, repo, []step{{start: 0, done: 1, found: finding(foundBy(a))},
		{sql: "UPDATE host_vulnerabilities SET finding = NULL, check_state = NULL"},
		{start: 5, done: 6, found: finding(foundBy(a, 443)), want: "active"},
		{start: 20, done: 21, clean: cleanOn(443, a), want: "active"}})
	if rows := resolutionRows(t, repo); rows[0].EndpointPort != 443 || !rows[0].FirstSeen.Equal(minute(1)) {
		t.Fatalf("row was not adopted: %+v", rows)
	}
}

func TestResolutionReads(t *testing.T) {
	repo, _ := journalPostgresFixture(t)
	a := check("A")
	runSteps(t, repo, []step{{start: 0, done: 1, found: finding(foundBy(a, 443), foundBy(a, 8443))},
		{start: 0, done: 1, ip: "192.0.2.51", found: finding(foundBy(a))},
		{start: 0, done: 1, scope: scope.ForSubject("tenant-b"), found: finding(foundBy(a))},
		{start: 10, done: 11, clean: cleanOn(8443, a), want: "active resolved"},
		// The resolved endpoint is the newer one.
		{sql: "UPDATE host_vulnerabilities SET last_seen = last_seen + interval '1 hour' WHERE status = 'resolved'"}})

	// The UI sends IDs in upper case, whatever case they are stored in.
	var hosts []VulnerabilityHost
	if err := vulnerabilityHostsQuery(repo.db, "cwe-Test-1").Scan(&hosts).Error; err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, host := range hosts {
		got = append(got, fmt.Sprintf("%s %s %s/%d %s %t", host.IP, host.Source, host.EndpointProtocol, host.EndpointPort, host.Status, host.ResolvedAt != nil))
	}
	want := []string{"192.0.2.50 sirius-agent tcp/443 active false", "192.0.2.50 sirius-agent tcp/8443 resolved true", "192.0.2.51 sirius-agent /0 active false"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("vulnerability hosts:\n got %q\nwant %q", got, want)
	}

	collapsed := func(want string) {
		t.Helper()
		var status string
		if err := repo.db.Raw("SELECT status FROM "+sourceObservationsSQL(false)+" AS hv WHERE host_id = ?", hostIDFor(t, repo, "", resolutionIP)).Scan(&status).Error; err != nil {
			t.Fatal(err)
		}
		if status != want {
			t.Fatalf("collapsed status %q, want %q", status, want)
		}
	}
	collapsed("active")
	runSteps(t, repo, []step{{sql: "UPDATE host_vulnerabilities SET status = 'false_positive' WHERE status = 'active'", want: "false_positive resolved"}})
	collapsed("false_positive")
	runSteps(t, repo, []step{{sql: "UPDATE vulnerabilities SET v_id = lower(v_id)"}})
	hosts = nil
	if err := vulnerabilityHostsQuery(repo.db, resolutionVID).Scan(&hosts).Error; err != nil || len(hosts) != 3 {
		t.Fatalf("lower-case ID: %+v %v", hosts, err)
	}

	if err := repo.db.Exec("UPDATE hosts SET deleted_at = now() WHERE ip = '192.0.2.51'").Error; err != nil {
		t.Fatal(err)
	}
	hosts = nil
	if err := vulnerabilityHostsQuery(repo.db, resolutionVID).Scan(&hosts).Error; err != nil || len(hosts) != 2 {
		t.Fatalf("deleted host listed: %+v %v", hosts, err)
	}
}

func TestCheckStateEntryLimit(t *testing.T) {
	covered := func(done int) *Coverage {
		return &Coverage{StartedAt: minute(done - 1), CompletedAt: minute(done), SentAt: minute(done)}
	}
	run := func(start int, ids ...string) cleanRun {
		refs := []CheckRef{}
		for _, id := range ids {
			refs = append(refs, check(id))
		}
		return newCleanRun(reportContext{hid: "web-01", now: minute(start), coverage: &Coverage{StartedAt: minute(start), SentAt: minute(start), CleanChecks: clean(refs...)}})
	}
	var full checkState
	for i := 0; i < maxAssertions; i++ {
		full, _ = full.withFinding(assertion{CheckRef: check(fmt.Sprint(i))}, minute(1), covered(1))
	}
	has := func(s checkState, id string) bool {
		for _, entry := range s.Checks {
			if entry.CheckRef == check(id) {
				return true
			}
		}
		return false
	}

	// The oldest entry that does not stand makes room.
	state, _, _ := full.withClean(run(11, "7"), resolutionVID, FindingEndpoint{})
	state, _, _ = state.withClean(run(10, "9"), resolutionVID, FindingEndpoint{})
	state, _ = state.withFinding(assertion{CheckRef: check("new")}, minute(12), covered(12))
	if len(state.Checks) != maxAssertions || has(state, "9") || !has(state, "7") || !has(state, "new") {
		t.Fatalf("entries after making room: %d", len(state.Checks))
	}

	// If all stand, new checks share the one unattributed entry.
	for _, id := range []string{"new", "newer"} {
		full, _ = full.withFinding(assertion{CheckRef: check(id)}, minute(2), covered(2))
	}
	if len(full.Checks) != maxAssertions+1 || full.Checks[maxAssertions].Kind != kindUnattributed || has(full, "new") {
		t.Fatalf("entries in a full row: %d", len(full.Checks))
	}
	ids := []string{"new", "newer"}
	for i := 0; i < maxAssertions; i++ {
		ids = append(ids, fmt.Sprint(i))
	}
	state, changed, resolved := full.withClean(run(20, ids...), resolutionVID, FindingEndpoint{})
	if !changed || resolved {
		t.Fatalf("changed=%t resolved=%t with an unattributed entry", changed, resolved)
	}
	state, _ = state.withFinding(assertion{CheckRef: check("new")}, minute(30), covered(30))
	if len(state.Checks) != maxAssertions+1 || !has(state, "new") {
		t.Fatal("the unattributed entry was removed or counted")
	}
}
