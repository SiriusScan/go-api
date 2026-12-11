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
	return r.upsertHostVulnerability(hostID, finding, source, true)
}

// upsertHostVulnerability stores private observations on the host junction.
// Scoped reports must not publish their contents into the shared catalog.
func (r *HostRepository) upsertHostVulnerability(hostID uint, finding sirius.Vulnerability, source models.ScanSource, updateCatalog bool) error {
	if r.db == nil {
		return fmt.Errorf("database connection not available")
	}
	if strings.TrimSpace(finding.VID) == "" {
		return fmt.Errorf("vulnerability VID is required")
	}
	if math.IsNaN(finding.Confidence) || math.IsInf(finding.Confidence, 0) || finding.Confidence < 0 || finding.Confidence > 1 {
		return fmt.Errorf("vulnerability confidence must be between 0 and 1")
	}
	encoded, err := json.Marshal(finding)
	if err != nil {
		return fmt.Errorf("encode vulnerability finding: %w", err)
	}
	snapshot := models.FindingJSON(encoded)
	return r.db.Transaction(func(tx *gorm.DB) error {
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
		title, description, score := finding.Title, finding.Description, finding.RiskScore
		if !updateCatalog {
			title, description, score = "", "", 0
		}
		id, err := tr.UpsertVulnerability(finding.VID, title, description, score)
		if err != nil {
			return err
		}
		port, serviceInfo := extractFindingPortService(finding.Metadata)
		endpoint := findingEndpoint(port, finding.Metadata)
		if err := tr.adoptLegacyObservation(hostID, id, source, endpoint); err != nil {
			return err
		}
		return tr.writeVulnerabilityObservation(hostID, id, source, endpoint, snapshot, finding.Confidence, port, serviceInfo)
	})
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
		refreshed := tx.Table("host_vulnerabilities").
			Where("host_id = ? AND vulnerability_id = ? AND source = ?", hostID, vulnID, sourceName(source)).
			Updates(map[string]interface{}{"source_version": source.Version, "last_seen": time.Now(), "status": "active", "notes": source.Config})
		if refreshed.Error != nil || refreshed.RowsAffected > 0 {
			return refreshed.Error
		}
		return (&HostRepository{db: tx}).writeVulnerabilityObservation(hostID, vulnID, source, FindingEndpoint{}, nil, 1, nil, "")
	})
}

func (r *HostRepository) writeVulnerabilityObservation(hostID, vulnID uint, source models.ScanSource, endpoint FindingEndpoint, finding models.FindingJSON, confidence float64, port *int, serviceInfo string) error {
	if r.db == nil {
		return fmt.Errorf("database connection not available")
	}
	source.Name = sourceName(source)
	now := time.Now()
	// A map bypasses GORM's default:1.0 substitution for a valid zero confidence.
	row := map[string]interface{}{
		"host_id": hostID, "vulnerability_id": vulnID, "source": source.Name,
		"endpoint_port": endpoint.Port, "endpoint_protocol": endpoint.Protocol,
		"source_version": source.Version, "first_seen": now, "last_seen": now,
		"status": "active", "notes": source.Config, "confidence": confidence,
	}
	columns := []string{"source_version", "last_seen", "status", "notes"}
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
				FirstSeen: vr.FirstSeen, LastSeen: vr.LastSeen, Status: vr.Status, Confidence: vr.Confidence, Notes: vr.Notes},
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
        hv.endpoint_protocol, hv.endpoint_port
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
			&vr.EndpointProtocol, &vr.EndpointPort); err != nil {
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
