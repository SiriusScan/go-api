package host

import (
	"fmt"
	"time"

	"github.com/SiriusScan/go-api/sirius"
	"github.com/SiriusScan/go-api/sirius/postgres"
	"github.com/SiriusScan/go-api/sirius/postgres/models"
	"gorm.io/gorm"
)

// AddHostWithSource atomically persists one source-attributed report.
func AddHostWithSource(host sirius.Host, source models.ScanSource) error {
	return AddReport(Report{Host: host, Source: source})
}

// REMOVED: UpdateVulnerabilitiesWithSource and UpdatePortsWithSource
// These functions have been replaced by repository pattern methods:
// - HostRepository.UpsertVulnerability() and LinkHostVulnerability()
// - HostRepository.UpsertHostPort()

// GetHostWithSources retrieves a host with all source-attributed data
func GetHostWithSources(ip string) (models.HostWithSources, error) {
	db := postgres.GetDB()
	var result models.HostWithSources
	if db == nil {
		return result, fmt.Errorf("database connection not initialized")
	}

	// Get the host
	err := db.Where("ip = ? AND owner_subject_id = ?", ip, "").First(&result.Host).Error
	if err != nil {
		return result, fmt.Errorf("host %s not found: %w", ip, err)
	}

	// Get vulnerabilities with source attribution
	vulnSources, err := (&HostRepository{db: db}).getVulnerabilitySources(result.Host.ID)
	if err != nil {
		return result, fmt.Errorf("error retrieving vulnerability sources: %w", err)
	}
	result.VulnerabilitySources = vulnSources

	// Get ports with source attribution
	portSources, err := (&HostRepository{db: db}).getPortSources(result.Host.ID)
	if err != nil {
		return result, fmt.Errorf("error retrieving port sources: %w", err)
	}
	result.PortSources = portSources

	// Get list of all sources that have scanned this host
	var sources []string
	db.Table("host_vulnerabilities").
		Select("DISTINCT source").
		Where("host_id = ?", result.Host.ID).
		Pluck("source", &sources)

	var portSourcesList []string
	db.Table("host_ports").
		Select("DISTINCT source").
		Where("host_id = ?", result.Host.ID).
		Pluck("source", &portSourcesList)

	// Merge and deduplicate sources
	sourceMap := make(map[string]bool)
	for _, s := range sources {
		sourceMap[s] = true
	}
	for _, s := range portSourcesList {
		sourceMap[s] = true
	}

	result.Sources = make([]string, 0, len(sourceMap))
	for source := range sourceMap {
		result.Sources = append(result.Sources, source)
	}

	return result, nil
}

// sourceObservationsSQL collapses endpoint observations (migration 013) to one
// row per (host, vulnerability, source), the identity these source summaries
// had before. The most recently confirmed endpoint supplies the attribution,
// as the last overwrite did; first_seen stays the earliest across endpoints.
// Status filtering happens first. Without it active goes before false_positive
// and that before resolved: a source is active while any endpoint is.
func sourceObservationsSQL(activeOnly bool) string {
	where := ""
	if activeOnly {
		where = "WHERE status = 'active'"
	}
	return `(SELECT DISTINCT ON (host_id, vulnerability_id, source) host_id, vulnerability_id, source,
		source_version, last_seen, status, resolved_at, reopened_at, confidence, notes,
		MIN(first_seen) OVER (PARTITION BY host_id, vulnerability_id, source) AS first_seen
		FROM host_vulnerabilities ` + where + `
		ORDER BY host_id, vulnerability_id, source,
			CASE status WHEN 'active' THEN 0 WHEN 'false_positive' THEN 1 WHEN 'resolved' THEN 2 ELSE 3 END,
			last_seen DESC NULLS LAST, endpoint_port, endpoint_protocol COLLATE "C")`
}

// GetVulnerabilityHistory gets the source history for a specific vulnerability on a host
func GetVulnerabilityHistory(hostID uint, vulnID uint) ([]models.SourceAttribution, error) {
	db := postgres.GetDB()
	if db == nil {
		return nil, fmt.Errorf("database connection not initialized")
	}
	var history []models.SourceAttribution

	err := db.Table(sourceObservationsSQL(false)+" AS hv").
		Select("hv.source, hv.source_version, hv.first_seen, hv.last_seen, hv.status, hv.resolved_at, hv.reopened_at, hv.confidence, hv.notes").
		Joins("JOIN hosts h ON h.id = hv.host_id").
		Where("hv.host_id = ? AND hv.vulnerability_id = ? AND h.owner_subject_id = ? AND h.deleted_at IS NULL", hostID, vulnID, "").
		Order("first_seen ASC, hv.source").
		Scan(&history).Error

	return history, err
}

// GetSourceCoverageStats gets statistics about scan source coverage
func GetSourceCoverageStats() ([]models.SourceCoverageStats, error) {
	db := postgres.GetDB()
	if db == nil {
		return nil, fmt.Errorf("database connection not initialized")
	}
	var stats []models.SourceCoverageStats

	err := db.Raw(`
		SELECT 
			source,
			COUNT(DISTINCT host_id) as hosts_scanned,
			COUNT(DISTINCT vulnerability_id) as vulns_found,
			MAX(last_seen) as last_scan_time,
			AVG(confidence) as average_confidence
		FROM ` + sourceObservationsSQL(true) + ` AS hv
		WHERE host_id IN (SELECT id FROM hosts WHERE owner_subject_id = '' AND deleted_at IS NULL)
		GROUP BY source
		UNION ALL
		SELECT 
			source,
			COUNT(DISTINCT host_id) as hosts_scanned,
			0 as vulns_found,
			MAX(last_seen) as last_scan_time,
			1.0 as average_confidence
		FROM host_ports 
		WHERE status = 'active' AND host_id IN (SELECT id FROM hosts WHERE owner_subject_id = '' AND deleted_at IS NULL) AND source NOT IN (
			SELECT DISTINCT source FROM host_vulnerabilities WHERE status = 'active' AND host_id IN (SELECT id FROM hosts WHERE owner_subject_id = '' AND deleted_at IS NULL)
		)
		GROUP BY source
	`).Scan(&stats).Error

	return stats, err
}

// GetVulnerabilitySources gets all sources that have reported a specific vulnerability
func GetVulnerabilitySources(vulnID string) ([]models.VulnerabilitySourceInfo, error) {
	db := postgres.GetDB()
	if db == nil {
		return nil, fmt.Errorf("database connection not initialized")
	}
	var sources []models.VulnerabilitySourceInfo

	err := db.Table(sourceObservationsSQL(true)+" AS hv").
		Select(`hv.source, hv.source_version, 
				COUNT(DISTINCT hv.host_id) as affected_hosts,
				MIN(hv.first_seen) as first_detected,
				MAX(hv.last_seen) as last_confirmed,
				AVG(hv.confidence) as average_confidence,
				COUNT(*) as total_reports`).
		Joins("JOIN vulnerabilities v ON hv.vulnerability_id = v.id").
		Joins("JOIN hosts h ON hv.host_id = h.id AND h.deleted_at IS NULL AND h.owner_subject_id = ''").
		Where("v.v_id = ?", vulnID).
		Group("hv.source, hv.source_version").
		Order("first_detected ASC").
		Scan(&sources).Error

	return sources, err
}

// VulnerabilityHost is one stored observation of a vulnerability on a host.
type VulnerabilityHost struct {
	IP               string     `json:"ip"`
	Hostname         string     `json:"hostname"`
	OS               string     `json:"os"`
	Source           string     `json:"source"`
	SourceVersion    string     `json:"source_version"`
	Status           string     `json:"status"`
	Confidence       float64    `json:"confidence"`
	FirstSeen        time.Time  `json:"first_seen"`
	LastSeen         time.Time  `json:"last_seen"`
	ResolvedAt       *time.Time `json:"resolved_at,omitempty"`
	ReopenedAt       *time.Time `json:"reopened_at,omitempty"`
	EndpointPort     int        `json:"endpoint_port"`
	EndpointProtocol string     `json:"endpoint_protocol"`
}

// GetVulnerabilityHosts lists every observation of a vulnerability on global
// hosts, whatever its status.
func GetVulnerabilityHosts(vid string) ([]VulnerabilityHost, error) {
	db := postgres.GetDB()
	if db == nil {
		return nil, fmt.Errorf("database connection not initialized")
	}
	hosts := []VulnerabilityHost{}
	err := vulnerabilityHostsQuery(db, vid).Scan(&hosts).Error
	return hosts, err
}

// vulnerabilityHostsQuery has the filters of currentVulnerabilityFindings
// except for the status.
func vulnerabilityHostsQuery(db *gorm.DB, vid string) *gorm.DB {
	return db.Table("host_vulnerabilities AS hv").
		Select(`hosts.ip, hosts.hostname, hosts.os, hv.source, hv.source_version, hv.status, hv.confidence, hv.first_seen,
			hv.last_seen, hv.resolved_at, hv.reopened_at, hv.endpoint_port, hv.endpoint_protocol`).
		Joins("JOIN hosts ON hosts.id = hv.host_id").
		Joins("JOIN vulnerabilities ON vulnerabilities.id = hv.vulnerability_id").
		Where("UPPER(vulnerabilities.v_id) = UPPER(?) AND hosts.deleted_at IS NULL AND hosts.owner_subject_id = '' AND vulnerabilities.deleted_at IS NULL", vid).
		Order(`hosts.ip COLLATE "C", hv.source COLLATE "C", hv.endpoint_port, hv.endpoint_protocol COLLATE "C", hosts.id`)
}

// DetermineSourceFromContext attempts to determine scan source from various context clues
func DetermineSourceFromContext(userAgent, referer, ipAddress string) models.ScanSource {
	// Default fallback source
	source := models.ScanSource{
		Name:    "unknown",
		Version: "unknown",
		Config:  "",
	}

	// Try to determine source from various context clues
	if userAgent != "" {
		if contains(userAgent, "nmap") {
			source.Name = "nmap"
			source.Version = extractVersion(userAgent, "nmap")
		} else if contains(userAgent, "rustscan") {
			source.Name = "rustscan"
			source.Version = extractVersion(userAgent, "rustscan")
		} else if contains(userAgent, "agent") {
			source.Name = "agent"
			source.Version = extractVersion(userAgent, "agent")
		}
	}

	// Add context information
	if referer != "" {
		source.Config += fmt.Sprintf("referer:%s", referer)
	}
	if ipAddress != "" {
		source.Config += fmt.Sprintf(" ip:%s", ipAddress)
	}

	return source
}

// Helper functions
func contains(s, substr string) bool {
	return len(s) >= len(substr) && s[:len(substr)] == substr
}

func extractVersion(userAgent, tool string) string {
	// Simple version extraction - can be enhanced
	if userAgent == "" {
		return "unknown"
	}
	// For now, return a placeholder
	return "detected"
}

// AddHostWithSourceAndJSONB atomically persists the report and enhanced inventory.
func AddHostWithSourceAndJSONB(host sirius.Host, source models.ScanSource,
	softwareInventory, systemFingerprint, agentMetadata map[string]interface{}) error {
	return AddReport(Report{Host: host, Source: source,
		SoftwareInventory: softwareInventory, SystemFingerprint: systemFingerprint, AgentMetadata: agentMetadata})
}
