package snapshot

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/SiriusScan/go-api/sirius/postgres"
	"github.com/SiriusScan/go-api/sirius/store"
	"gorm.io/gorm"
)

// selectedFindingRiskSQL matches sirius/host/aggregation.go: a present finding
// snapshot supplies its own riskScore (omitted encodes zero), while legacy rows
// without a snapshot fall back to the shared vulnerability catalog risk_score.
const selectedFindingRiskSQL = "COALESCE(CASE WHEN findings.finding IS NOT NULL THEN COALESCE((findings.finding->>'riskScore')::double precision, 0) ELSE vulnerabilities.risk_score END, 0)"

// currentVulnerabilityFindings returns one row per active (host, vulnerability)
// across non-deleted global hosts and non-deleted vulnerabilities, matching
// sirius/host/aggregation.go semantics.
func currentVulnerabilityFindings(db *gorm.DB) *gorm.DB {
	findings := db.Session(&gorm.Session{NewDB: true}).
		Table("host_vulnerabilities").
		Select("DISTINCT ON (host_id, vulnerability_id) host_id, vulnerability_id, finding").
		Where("status = ?", "active").
		Order("host_id, vulnerability_id, COALESCE(confidence, 0) DESC, last_seen DESC NULLS LAST, source COLLATE \"C\" ASC, endpoint_port ASC, endpoint_protocol COLLATE \"C\" ASC")

	return db.Session(&gorm.Session{NewDB: true}).
		Table("hosts").
		Joins("JOIN (?) AS findings ON findings.host_id = hosts.id", findings).
		Joins("JOIN vulnerabilities ON vulnerabilities.id = findings.vulnerability_id").
		Where("hosts.deleted_at IS NULL AND hosts.owner_subject_id = '' AND vulnerabilities.deleted_at IS NULL")
}

func globalVulnerabilityCountsQuery(db *gorm.DB) *gorm.DB {
	return currentVulnerabilityFindings(db).
		Select(`
			COUNT(*) as total,
			COALESCE(SUM(CASE WHEN ` + selectedFindingRiskSQL + ` >= 9 THEN 1 ELSE 0 END), 0) as critical,
			COALESCE(SUM(CASE WHEN ` + selectedFindingRiskSQL + ` >= 7 AND ` + selectedFindingRiskSQL + ` < 9 THEN 1 ELSE 0 END), 0) as high,
			COALESCE(SUM(CASE WHEN ` + selectedFindingRiskSQL + ` >= 4 AND ` + selectedFindingRiskSQL + ` < 7 THEN 1 ELSE 0 END), 0) as medium,
			COALESCE(SUM(CASE WHEN ` + selectedFindingRiskSQL + ` > 0 AND ` + selectedFindingRiskSQL + ` < 4 THEN 1 ELSE 0 END), 0) as low,
			COALESCE(SUM(CASE WHEN ` + selectedFindingRiskSQL + ` = 0 THEN 1 ELSE 0 END), 0) as informational
		`)
}

func perHostVulnerabilityStatsQuery(db *gorm.DB) *gorm.DB {
	return currentVulnerabilityFindings(db).
		Select(`
			hosts.ip as host_ip,
			hosts.hostname,
			COUNT(*) as total,
			COALESCE(SUM(CASE WHEN ` + selectedFindingRiskSQL + ` >= 9 THEN 1 ELSE 0 END), 0) as critical,
			COALESCE(SUM(CASE WHEN ` + selectedFindingRiskSQL + ` >= 7 AND ` + selectedFindingRiskSQL + ` < 9 THEN 1 ELSE 0 END), 0) as high,
			COALESCE(SUM(CASE WHEN ` + selectedFindingRiskSQL + ` >= 4 AND ` + selectedFindingRiskSQL + ` < 7 THEN 1 ELSE 0 END), 0) as medium,
			COALESCE(SUM(CASE WHEN ` + selectedFindingRiskSQL + ` > 0 AND ` + selectedFindingRiskSQL + ` < 4 THEN 1 ELSE 0 END), 0) as low,
			COALESCE(SUM(CASE WHEN ` + selectedFindingRiskSQL + ` = 0 THEN 1 ELSE 0 END), 0) as informational
		`).
		Group("hosts.id, hosts.ip, hosts.hostname").
		Having("COUNT(*) > 0")
}

func totalHostsQuery(db *gorm.DB) *gorm.DB {
	return db.Session(&gorm.Session{NewDB: true}).
		Table("hosts").
		Where("hosts.deleted_at IS NULL AND hosts.owner_subject_id = ''")
}

func hostsWithVulnerabilitiesQuery(db *gorm.DB) *gorm.DB {
	return currentVulnerabilityFindings(db).
		Select("COUNT(DISTINCT hosts.id)")
}

// SnapshotCalculator handles the calculation and storage of vulnerability snapshots
type SnapshotCalculator struct {
	kvStore store.KVStore
}

// NewSnapshotCalculator creates a new SnapshotCalculator instance
func NewSnapshotCalculator(kvStore store.KVStore) *SnapshotCalculator {
	return &SnapshotCalculator{kvStore: kvStore}
}

// CalculateSnapshot queries PostgreSQL and generates snapshot
// snapshotID can be empty (will auto-generate timestamp-based ID) or a specific ID
func (sc *SnapshotCalculator) CalculateSnapshot(snapshotID string) (*store.VulnerabilitySnapshot, error) {
	db := postgres.GetDB()
	if db == nil {
		return nil, fmt.Errorf("database connection not available")
	}

	startTime := time.Now()
	now := time.Now().UTC()

	// Generate timestamp-based snapshot ID if not provided
	if snapshotID == "" {
		// Format: YYYY-MM-DD-HHMMSS (e.g., 2025-11-03-143025)
		snapshotID = now.Format("2006-01-02-150405")
	}

	snapshot := &store.VulnerabilitySnapshot{
		SnapshotID: snapshotID,
		Timestamp:  now,
	}

	// Query 1: Global vulnerability counts by severity (deduplicated per host+vulnerability)
	if err := globalVulnerabilityCountsQuery(db).Scan(&snapshot.Counts).Error; err != nil {
		return nil, fmt.Errorf("failed to calculate global counts: %w", err)
	}

	// Query 2: Per-host vulnerability breakdown (deduplicated per host+vulnerability)
	type hostStat struct {
		HostIP        string
		Hostname      string
		Total         int
		Critical      int
		High          int
		Medium        int
		Low           int
		Informational int
	}

	var hostStats []hostStat
	if err := perHostVulnerabilityStatsQuery(db).Scan(&hostStats).Error; err != nil {
		return nil, fmt.Errorf("failed to calculate per-host stats: %w", err)
	}

	// Convert to snapshot format
	snapshot.ByHost = make([]store.HostVulnerabilityStat, len(hostStats))
	for i, hs := range hostStats {
		snapshot.ByHost[i] = store.HostVulnerabilityStat{
			HostIP:        hs.HostIP,
			Hostname:      hs.Hostname,
			Total:         hs.Total,
			Critical:      hs.Critical,
			High:          hs.High,
			Medium:        hs.Medium,
			Low:           hs.Low,
			Informational: hs.Informational,
		}
	}

	// Query 3: Metadata
	var totalHosts, hostsWithVulns int64
	if err := totalHostsQuery(db).Count(&totalHosts).Error; err != nil {
		return nil, fmt.Errorf("failed to count total hosts: %w", err)
	}
	if err := hostsWithVulnerabilitiesQuery(db).Scan(&hostsWithVulns).Error; err != nil {
		return nil, fmt.Errorf("failed to count hosts with vulnerabilities: %w", err)
	}

	var scanCoveragePercent float64
	if totalHosts > 0 {
		scanCoveragePercent = float64(hostsWithVulns) / float64(totalHosts) * 100
	}

	snapshot.Metadata = store.SnapshotMetadata{
		TotalHosts:               int(totalHosts),
		HostsWithVulnerabilities: int(hostsWithVulns),
		ScanCoveragePercent:      scanCoveragePercent,
		SnapshotDurationMs:       time.Since(startTime).Milliseconds(),
	}

	return snapshot, nil
}

// SaveSnapshot stores snapshot in Valkey
func (sc *SnapshotCalculator) SaveSnapshot(ctx context.Context, snapshot *store.VulnerabilitySnapshot) error {
	key := fmt.Sprintf("vuln:snapshot:%s", snapshot.SnapshotID)

	data, err := json.Marshal(snapshot)
	if err != nil {
		return fmt.Errorf("failed to marshal snapshot: %w", err)
	}

	return sc.kvStore.SetValue(ctx, key, string(data))
}
