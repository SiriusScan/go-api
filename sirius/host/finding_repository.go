package host

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/SiriusScan/go-api/sirius"
	"github.com/SiriusScan/go-api/sirius/postgres/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// UpsertHostVulnerability stores a complete observation on the host/source
// junction, not in the shared vulnerability catalog. Catalog fields remain for
// legacy consumers; changing another host's catalog cannot change this snapshot.
func (r *HostRepository) UpsertHostVulnerability(hostID uint, finding sirius.Vulnerability, source models.ScanSource) error {
	_, err := r.upsertHostVulnerability(hostID, finding, source, true, reportContext{now: storedTime(serverClock())})
	return err
}

// reportContext is what the resolution rules need to know about a report.
type reportContext struct {
	now      time.Time // server time, the same for the whole report
	hid      string    // host ID named by the report
	coverage *Coverage // nil unless accepted
}

// upsertHostVulnerability stores private observations on the host junction.
// Scoped reports must not publish their contents into the shared catalog.
// reopened is true when the observation was resolved before.
func (r *HostRepository) upsertHostVulnerability(hostID uint, finding sirius.Vulnerability, source models.ScanSource, updateCatalog bool, report reportContext) (reopened bool, err error) {
	if r.db == nil {
		return false, fmt.Errorf("database connection not available")
	}
	if strings.TrimSpace(finding.VID) == "" {
		return false, fmt.Errorf("vulnerability VID is required")
	}
	if math.IsNaN(finding.Confidence) || math.IsInf(finding.Confidence, 0) || finding.Confidence < 0 || finding.Confidence > 1 {
		return false, fmt.Errorf("vulnerability confidence must be between 0 and 1")
	}
	encoded, err := json.Marshal(finding)
	if err != nil {
		return false, fmt.Errorf("encode vulnerability finding: %w", err)
	}
	snapshot := models.FindingJSON(encoded)
	err = r.db.Transaction(func(tx *gorm.DB) error {
		// The catalog's existing unique VID index remains authoritative. Serialize
		// cooperating writers for this VID before the legacy lookup/create path.
		// A failure in either write rolls back both catalog and observation.
		if err := tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", "sirius-finding:"+finding.VID).Error; err != nil {
			return err
		}
		tr := &HostRepository{db: tx}
		var owner string
		if err := tx.Model(&models.Host{}).Select("owner_subject_id").Where("id = ?", hostID).Scan(&owner).Error; err != nil {
			return fmt.Errorf("lookup finding host scope: %w", err)
		}
		if owner != "" {
			updateCatalog = false
		}
		port, serviceInfo := extractFindingPortService(finding.Metadata)
		endpoint := findingEndpoint(port, finding.Metadata)
		// Decide before any write, because an ignored finding writes nothing. The
		// host-level row is the one adoptLegacyObservation would move.
		rows, err := tr.lockObservations(hostID, source, `v.v_id = ? AND ((hv.endpoint_port = ? AND hv.endpoint_protocol = ?)
			OR (hv.endpoint_port = 0 AND hv.endpoint_protocol = '' AND hv.finding IS NULL))`, finding.VID, endpoint.Port, endpoint.Protocol)
		if err != nil {
			return err
		}
		var old storedObservation
		var state checkState
		if len(rows) > 0 {
			// An existing row of the endpoint sorts after the host-level one.
			old = rows[len(rows)-1]
			state = readCheckState(old.CheckState, old.LastSeen, report.now)
		}
		state, ignored := state.withFinding(findingCheck(finding.Metadata, report.hid), report.now, report.coverage)
		if ignored {
			return nil
		}
		title, description, score := finding.Title, finding.Description, finding.RiskScore
		if !updateCatalog {
			title, description, score = "", "", 0
		}
		id, err := tr.UpsertVulnerability(finding.VID, title, description, score)
		if err != nil {
			return err
		}
		if err := tr.adoptLegacyObservation(hostID, id, source, endpoint); err != nil {
			return err
		}
		reopened = old.Status == statusResolved
		return tr.writeVulnerabilityObservation(hostID, id, source, endpoint, snapshot, finding.Confidence, port, serviceInfo, old, state, report.now)
	})
	return reopened, err
}

// storedObservation is the part of a stored row the resolution rules need. The
// zero value stands for a new row.
type storedObservation struct {
	VulnerabilityID  uint
	VID              string `gorm:"column:v_id"`
	EndpointPort     int
	EndpointProtocol string
	Status           string
	LastSeen         *time.Time
	CheckState       []byte
}

// lockObservations locks and reads rows of one host and source, always in the
// same order.
func (r *HostRepository) lockObservations(hostID uint, source models.ScanSource, condition string, args ...interface{}) ([]storedObservation, error) {
	var rows []storedObservation
	err := r.db.Raw(`SELECT hv.vulnerability_id, v.v_id, hv.endpoint_port, hv.endpoint_protocol, COALESCE(hv.status,'') AS status, hv.last_seen, hv.check_state
		FROM host_vulnerabilities hv JOIN vulnerabilities v ON v.id = hv.vulnerability_id
		WHERE hv.host_id = ? AND hv.source = ? AND `+condition+`
		ORDER BY v.v_id, hv.endpoint_port, hv.endpoint_protocol FOR UPDATE OF hv`,
		append([]interface{}{hostID, sourceName(source)}, args...)...).Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("lock vulnerability observations: %w", err)
	}
	return rows, nil
}

func (r *HostRepository) updateObservation(hostID uint, source models.ScanSource, row storedObservation, values map[string]interface{}) error {
	return r.db.Table("host_vulnerabilities").
		Where("host_id = ? AND vulnerability_id = ? AND source = ? AND endpoint_port = ? AND endpoint_protocol = ?",
			hostID, row.VulnerabilityID, sourceName(source), row.EndpointPort, row.EndpointProtocol).
		Updates(values).Error
}

// seenAgain returns the columns every new detection changes.
func (o storedObservation) seenAgain(state checkState, now time.Time) map[string]interface{} {
	state.LastSeen = &now
	values := map[string]interface{}{"last_seen": now, "status": statusActive, "check_state": state}
	switch o.Status {
	case statusFalsePositive:
		values["status"] = statusFalsePositive
	case statusResolved:
		values["reopened_at"] = now
	}
	return values
}

// resolveClean applies the clean checks of accepted coverage to every
// observation of this host and source. It returns how many became resolved.
func (r *HostRepository) resolveClean(hostID uint, source models.ScanSource, report reportContext) (int, error) {
	if report.coverage == nil || len(report.coverage.CleanChecks) == 0 {
		return 0, nil
	}
	rows, err := r.lockObservations(hostID, source, "TRUE")
	if err != nil {
		return 0, err
	}
	run, count := newCleanRun(report), 0
	for _, row := range rows {
		state, changed, resolved := readCheckState(row.CheckState, row.LastSeen, report.now).
			withClean(run, row.VID, FindingEndpoint{Protocol: row.EndpointProtocol, Port: row.EndpointPort})
		if !changed {
			continue
		}
		values := map[string]interface{}{"check_state": state}
		if resolved && row.Status == statusActive {
			values["status"], values["resolved_at"] = statusResolved, report.now
			count++
		}
		if err := r.updateObservation(hostID, source, row, values); err != nil {
			return 0, fmt.Errorf("apply clean checks to %s: %w", row.VID, err)
		}
	}
	return count, nil
}

// FindingEndpoint is the observation key within one host and source. The zero
// value is a host-level observation. It is derived only from the port and
// protocol the scanner put in the finding metadata; SNI, virtual host and
// application path are not part of it because no scanner reports them there.
type FindingEndpoint struct {
	Protocol string
	Port     int
}

// findingEndpoint mirrors migration 013's backfill. An unrecognized protocol
// is kept as unknown ("") rather than guessed; a protocol without a port is
// host-level.
func findingEndpoint(port *int, metadata map[string]interface{}) FindingEndpoint {
	if port == nil {
		return FindingEndpoint{}
	}
	endpoint := FindingEndpoint{Port: *port}
	if raw, ok := metadata["protocol"].(string); ok {
		switch protocol := strings.ToLower(strings.TrimSpace(raw)); protocol {
		case "tcp", "udp", "sctp":
			endpoint.Protocol = protocol
		}
	}
	return endpoint
}

// adoptLegacyObservation moves a historical host-level row of the same source
// without a snapshot onto the first endpoint that source reports. Before
// migration 013 a modern report overwrote that row in place; keying it to the
// endpoint keeps its first_seen and stops it from outranking the snapshot in
// canonical views with its legacy default confidence.
func (r *HostRepository) adoptLegacyObservation(hostID, vulnID uint, source models.ScanSource, endpoint FindingEndpoint) error {
	if endpoint == (FindingEndpoint{}) {
		return nil
	}
	name := sourceName(source)
	return r.db.Exec(`UPDATE host_vulnerabilities SET endpoint_port = ?, endpoint_protocol = ?
		WHERE host_id = ? AND vulnerability_id = ? AND source = ? AND endpoint_port = 0 AND endpoint_protocol = '' AND finding IS NULL
		AND NOT EXISTS (SELECT 1 FROM host_vulnerabilities e WHERE e.host_id = ? AND e.vulnerability_id = ? AND e.source = ?
			AND e.endpoint_port = ? AND e.endpoint_protocol = ?)`,
		endpoint.Port, endpoint.Protocol, hostID, vulnID, name, hostID, vulnID, name, endpoint.Port, endpoint.Protocol).Error
}

func sourceName(source models.ScanSource) string {
	if strings.TrimSpace(source.Name) == "" {
		return "unknown"
	}
	return source.Name
}

func extractFindingPortService(metadata map[string]interface{}) (*int, string) {
	if len(metadata) == 0 {
		return nil, ""
	}
	var portPtr *int
	if raw, ok := metadata["port"]; ok && raw != nil {
		var p int
		switch v := raw.(type) {
		case int:
			p = v
		case int64:
			p = int(v)
		case float64:
			if v == math.Trunc(v) {
				p = int(v)
			}
		case json.Number:
			if parsed, err := v.Int64(); err == nil {
				p = int(parsed)
			}
		}
		if p > 0 && p <= 65535 {
			portPtr = &p
		}
	}
	var serviceInfo string
	for _, key := range []string{"service_info", "service"} {
		if raw, ok := metadata[key]; ok {
			if s, ok := raw.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					serviceInfo = trimmed
					break
				}
			}
		}
	}
	return portPtr, serviceInfo
}

// LinkHostVulnerability is the compatibility API for callers without a complete
// finding. It must not erase evidence/confidence from an existing modern report.
// It refreshes every existing endpoint observation of this source, or creates a
// host-level one, because the caller does not say which endpoint it confirms.
func (r *HostRepository) LinkHostVulnerability(hostID, vulnID uint, source models.ScanSource) error {
	if r.db == nil {
		return fmt.Errorf("database connection not available")
	}
	return r.db.Transaction(func(tx *gorm.DB) error {
		var vid string
		if err := tx.Table("vulnerabilities").Select("v_id").Where("id = ?", vulnID).Scan(&vid).Error; err != nil {
			return fmt.Errorf("lookup linked vulnerability: %w", err)
		}
		// Serialize with modern writers of the same VID, which may adopt or add
		// endpoint rows for this source concurrently.
		if vid != "" {
			if err := tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", "sirius-finding:"+vid).Error; err != nil {
				return err
			}
		}
		tr := &HostRepository{db: tx}
		now := storedTime(serverClock())
		rows, err := tr.lockObservations(hostID, source, "hv.vulnerability_id = ?", vulnID)
		if err != nil {
			return err
		}
		for _, row := range rows {
			// Nothing says which check found it, so no clean check may clear it.
			state, _ := readCheckState(row.CheckState, row.LastSeen, now).withFinding(assertion{Kind: kindUnattributed}, now, nil)
			values := row.seenAgain(state, now)
			values["source_version"], values["notes"] = source.Version, source.Config
			if err := tr.updateObservation(hostID, source, row, values); err != nil {
				return err
			}
		}
		if len(rows) > 0 {
			return nil
		}
		state, _ := checkState{}.withFinding(assertion{Kind: kindUnattributed}, now, nil)
		return tr.writeVulnerabilityObservation(hostID, vulnID, source, FindingEndpoint{}, nil, 1, nil, "", storedObservation{}, state, now)
	})
}

func (r *HostRepository) writeVulnerabilityObservation(hostID, vulnID uint, source models.ScanSource, endpoint FindingEndpoint, finding models.FindingJSON, confidence float64, port *int, serviceInfo string, old storedObservation, state checkState, now time.Time) error {
	if r.db == nil {
		return fmt.Errorf("database connection not available")
	}
	source.Name = sourceName(source)
	// A map bypasses GORM's default:1.0 substitution for a valid zero confidence.
	row := old.seenAgain(state, now)
	columns := []string{"source_version", "last_seen", "status", "notes", "check_state"}
	if old.Status == statusResolved {
		columns = append(columns, "reopened_at")
	}
	for column, value := range map[string]interface{}{
		"host_id": hostID, "vulnerability_id": vulnID, "source": source.Name,
		"endpoint_port": endpoint.Port, "endpoint_protocol": endpoint.Protocol,
		"source_version": source.Version, "first_seen": now, "notes": source.Config, "confidence": confidence,
	} {
		row[column] = value
	}
	if finding != nil {
		row["finding"] = finding
		columns = append(columns, "finding", "confidence")
	}
	if port != nil {
		row["port"] = *port
		columns = append(columns, "port")
	}
	if serviceInfo != "" {
		row["service_info"] = serviceInfo
		columns = append(columns, "service_info")
	}
	return r.db.Table("host_vulnerabilities").Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "host_id"}, {Name: "vulnerability_id"}, {Name: "source"},
			{Name: "endpoint_port"}, {Name: "endpoint_protocol"}},
		DoUpdates: clause.AssignmentColumns(columns),
	}).Create(row).Error
}

func vulnerabilityFromRelation(vr VulnerabilityRelation) sirius.Vulnerability {
	if vr.Finding != nil {
		return *vr.Finding
	}
	return sirius.Vulnerability{
		VID: vr.Vulnerability.VID, Title: vr.Vulnerability.Title,
		Description: vr.Vulnerability.Description, RiskScore: vr.Vulnerability.RiskScore,
		Confidence: vr.Confidence,
	}
}

// All evidence remains available through the source-aware endpoint. The legacy
// canonical list selects one complete observation, never mixed source fields.
func (r *HostRepository) getVulnerabilityRelations(hostID uint) ([]VulnerabilityRelation, error) {
	observations, err := r.getVulnerabilityObservations(hostID, true)
	if err != nil {
		return nil, err
	}
	byID := make(map[uint]VulnerabilityRelation)
	for _, vr := range observations {
		old, ok := byID[vr.Vulnerability.ID]
		if !ok || preferVulnerabilityObservation(vr, old) {
			byID[vr.Vulnerability.ID] = vr
		}
	}
	result := make([]VulnerabilityRelation, 0, len(byID))
	for _, vr := range byID {
		result = append(result, vr)
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := vulnerabilityFromRelation(result[i]), vulnerabilityFromRelation(result[j])
		if a.RiskScore != b.RiskScore {
			return a.RiskScore > b.RiskScore
		}
		if a.VID != b.VID {
			return a.VID < b.VID
		}
		return result[i].Vulnerability.ID < result[j].Vulnerability.ID
	})
	return result, nil
}

func preferVulnerabilityObservation(a, b VulnerabilityRelation) bool {
	if a.Confidence != b.Confidence {
		return a.Confidence > b.Confidence
	}
	if !a.LastSeen.Equal(b.LastSeen) {
		return a.LastSeen.After(b.LastSeen)
	}
	if a.Source != b.Source {
		return a.Source < b.Source
	}
	if a.EndpointPort != b.EndpointPort {
		return a.EndpointPort < b.EndpointPort
	}
	return a.EndpointProtocol < b.EndpointProtocol
}

func (r *HostRepository) getVulnerabilitySources(hostID uint) ([]models.VulnerabilityWithSource, error) {
	observations, err := r.getVulnerabilityObservations(hostID, false)
	if err != nil {
		return nil, err
	}
	result := make([]models.VulnerabilityWithSource, 0, len(observations))
	for _, vr := range observations {
		result = append(result, models.VulnerabilityWithSource{
			Vulnerability: vr.Vulnerability,
			SourceAttribution: models.SourceAttribution{Source: vr.Source, SourceVersion: vr.SourceVersion,
				FirstSeen: vr.FirstSeen, LastSeen: vr.LastSeen, Status: vr.Status, ResolvedAt: vr.ResolvedAt, ReopenedAt: vr.ReopenedAt,
				Confidence: vr.Confidence, Notes: vr.Notes},
			EndpointProtocol: vr.EndpointProtocol, EndpointPort: vr.EndpointPort,
			Port: vr.Port, ServiceInfo: vr.ServiceInfo, Finding: vr.Finding,
		})
	}
	return result, nil
}

func (r *HostRepository) getVulnerabilityObservations(hostID uint, activeOnly bool) ([]VulnerabilityRelation, error) {
	query := `SELECT v.id, v.v_id, COALESCE(v.title,''), COALESCE(v.description,''), COALESCE(v.risk_score,0),
        v.created_at, v.updated_at, v.deleted_at,
        COALESCE(hv.source,''), COALESCE(hv.source_version,''), hv.first_seen, hv.last_seen,
        COALESCE(hv.status,''), COALESCE(hv.confidence,0), hv.port, COALESCE(hv.service_info,''), COALESCE(hv.notes,''), hv.finding,
        hv.endpoint_protocol, hv.endpoint_port, hv.resolved_at, hv.reopened_at
        FROM host_vulnerabilities hv JOIN vulnerabilities v ON hv.vulnerability_id = v.id
        WHERE hv.host_id = ? AND v.deleted_at IS NULL`
	if activeOnly {
		query += " AND hv.status = 'active'"
	}
	query += " ORDER BY v.v_id, hv.source, hv.endpoint_port, hv.endpoint_protocol"
	rows, err := r.db.Raw(query, hostID).Rows()
	if err != nil {
		return nil, fmt.Errorf("query vulnerability observations: %w", err)
	}
	defer rows.Close()
	result := []VulnerabilityRelation{}
	for rows.Next() {
		var vr VulnerabilityRelation
		v := &vr.Vulnerability
		var created, updated, first, last *time.Time
		var snapshot models.FindingJSON
		if err := rows.Scan(&v.ID, &v.VID, &v.Title, &v.Description, &v.RiskScore,
			&created, &updated, &v.DeletedAt, &vr.Source, &vr.SourceVersion, &first, &last,
			&vr.Status, &vr.Confidence, &vr.Port, &vr.ServiceInfo, &vr.Notes, &snapshot,
			&vr.EndpointProtocol, &vr.EndpointPort, &vr.ResolvedAt, &vr.ReopenedAt); err != nil {
			return nil, fmt.Errorf("read vulnerability observation: %w", err)
		}
		if created != nil {
			v.CreatedAt = *created
		}
		if updated != nil {
			v.UpdatedAt = *updated
		}
		if first != nil {
			vr.FirstSeen = *first
		}
		if last != nil {
			vr.LastSeen = *last
		}
		if len(snapshot) != 0 {
			var finding sirius.Vulnerability
			decoder := json.NewDecoder(bytes.NewReader(snapshot))
			decoder.UseNumber()
			if err := decoder.Decode(&finding); err != nil {
				return nil, fmt.Errorf("decode vulnerability finding: %w", err)
			}
			if finding.VID != v.VID {
				return nil, fmt.Errorf("vulnerability finding identity mismatch")
			}
			// The attribution column is authoritative for confidence and analytics.
			finding.Confidence = vr.Confidence
			vr.Finding = &finding
			// Keep the existing basic-field projections source-specific too.
			v.Title, v.Description, v.RiskScore = finding.Title, finding.Description, finding.RiskScore
		}
		result = append(result, vr)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read vulnerability observations: %w", err)
	}
	return result, nil
}
