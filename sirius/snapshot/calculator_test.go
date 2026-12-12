package snapshot

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/SiriusScan/go-api/sirius/store"
	pgdriver "gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestVulnerabilitySnapshotSerialization(t *testing.T) {
	t.Log("\n🔍 Testing VulnerabilitySnapshot serialization...")

	snapshot := &store.VulnerabilitySnapshot{
		SnapshotID: "2025-01-03",
		Counts: store.VulnerabilityCounts{
			Total:         100,
			Critical:      10,
			High:          20,
			Medium:        30,
			Low:           35,
			Informational: 5,
		},
		ByHost: []store.HostVulnerabilityStat{
			{
				HostIP:        "192.168.1.1",
				Hostname:      "test-host",
				Total:         5,
				Critical:      1,
				High:          2,
				Medium:        1,
				Low:           1,
				Informational: 0,
			},
		},
		Metadata: store.SnapshotMetadata{
			TotalHosts:               10,
			HostsWithVulnerabilities: 8,
			ScanCoveragePercent:      80.0,
			SnapshotDurationMs:       1234,
		},
	}

	// Test JSON serialization
	jsonData, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatalf("❌ Failed to marshal VulnerabilitySnapshot: %v", err)
	}

	// Test JSON deserialization
	var deserialized store.VulnerabilitySnapshot
	if err := json.Unmarshal(jsonData, &deserialized); err != nil {
		t.Fatalf("❌ Failed to unmarshal VulnerabilitySnapshot: %v", err)
	}

	// Verify data integrity
	if deserialized.SnapshotID != snapshot.SnapshotID {
		t.Errorf("❌ SnapshotID mismatch: expected %s, got %s", snapshot.SnapshotID, deserialized.SnapshotID)
	}

	if deserialized.Counts.Total != snapshot.Counts.Total {
		t.Errorf("❌ Total count mismatch: expected %d, got %d", snapshot.Counts.Total, deserialized.Counts.Total)
	}

	if len(deserialized.ByHost) != len(snapshot.ByHost) {
		t.Errorf("❌ ByHost length mismatch: expected %d, got %d", len(snapshot.ByHost), len(deserialized.ByHost))
	}

	t.Log("\n✅ VulnerabilitySnapshot serialization test passed")
}

func TestVulnerabilityCountsStructure(t *testing.T) {
	t.Log("\n🔍 Testing VulnerabilityCounts structure...")

	counts := store.VulnerabilityCounts{
		Total:         100,
		Critical:      10,
		High:          20,
		Medium:        30,
		Low:           35,
		Informational: 5,
	}

	// Verify sum equals total
	sum := counts.Critical + counts.High + counts.Medium + counts.Low + counts.Informational
	if sum != counts.Total {
		t.Errorf("❌ Severity counts don't sum to total: expected %d, got %d", counts.Total, sum)
	}

	t.Log("\n✅ VulnerabilityCounts structure test passed")
}

func TestHostVulnerabilityStatStructure(t *testing.T) {
	t.Log("\n🔍 Testing HostVulnerabilityStat structure...")

	hostStat := store.HostVulnerabilityStat{
		HostIP:        "192.168.1.1",
		Hostname:      "test-host",
		Total:         5,
		Critical:      1,
		High:          2,
		Medium:        1,
		Low:           1,
		Informational: 0,
	}

	// Verify sum equals total
	sum := hostStat.Critical + hostStat.High + hostStat.Medium + hostStat.Low + hostStat.Informational
	if sum != hostStat.Total {
		t.Errorf("❌ Host severity counts don't sum to total: expected %d, got %d", hostStat.Total, sum)
	}

	t.Log("\n✅ HostVulnerabilityStat structure test passed")
}

func TestSnapshotQueriesMatchAggregationInvariants(t *testing.T) {
	db, err := gorm.Open(pgdriver.Open("host=127.0.0.1 port=1 dbname=unused sslmode=disable"), &gorm.Config{
		DryRun:               true,
		DisableAutomaticPing: true,
		Logger:               logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}

	findingQueries := []struct {
		name              string
		query             func(*gorm.DB) *gorm.DB
		requireCoalesce   bool
		additionalClauses []string
	}{
		{
			name:            "global counts",
			query:           globalVulnerabilityCountsQuery,
			requireCoalesce: true,
			additionalClauses: []string{
				selectedFindingRiskSQL,
				"COUNT(*) as total",
			},
		},
		{
			name:            "per-host stats",
			query:           perHostVulnerabilityStatsQuery,
			requireCoalesce: true,
			additionalClauses: []string{
				selectedFindingRiskSQL,
				"hosts.ip as host_ip",
				"GROUP BY hosts.id, hosts.ip, hosts.hostname",
				"HAVING COUNT(*) > 0",
			},
		},
		{
			name:            "hosts with vulnerabilities",
			query:           hostsWithVulnerabilitiesQuery,
			requireCoalesce: false,
			additionalClauses: []string{
				"COUNT(DISTINCT hosts.id)",
			},
		},
	}

	for _, tc := range findingQueries {
		t.Run(tc.name, func(t *testing.T) {
			stmt := tc.query(db).Scan(&[]map[string]interface{}{}).Statement
			sql := stmt.SQL.String()
			for _, required := range []string{
				"SELECT DISTINCT ON (host_id, vulnerability_id) host_id, vulnerability_id, finding",
				"status = $1",
				`ORDER BY host_id, vulnerability_id, COALESCE(confidence, 0) DESC, last_seen DESC NULLS LAST, source COLLATE "C" ASC, endpoint_port ASC, endpoint_protocol COLLATE "C" ASC`,
				"hosts.deleted_at IS NULL",
				"hosts.owner_subject_id = ''",
				"vulnerabilities.deleted_at IS NULL",
			} {
				if !strings.Contains(sql, required) {
					t.Errorf("query missing %q:\n%s", required, sql)
				}
			}
			for _, extra := range tc.additionalClauses {
				if !strings.Contains(sql, extra) {
					t.Errorf("query missing %q:\n%s", extra, sql)
				}
			}
			if len(stmt.Vars) == 0 || stmt.Vars[0] != "active" {
				t.Fatalf("query must bind active status as first parameter: %v", stmt.Vars)
			}
			if tc.requireCoalesce {
				upper := strings.ToUpper(sql)
				if strings.Count(upper, "SUM(") != strings.Count(upper, "COALESCE(SUM(") {
					t.Errorf("all SUM aggregations must be wrapped in COALESCE(..., 0):\n%s", sql)
				}
				if strings.Contains(upper, "SUM(DISTINCT") {
					t.Errorf("equal risk scores must not be deduplicated with SUM(DISTINCT):\n%s", sql)
				}
			}
		})
	}

	t.Run("total hosts", func(t *testing.T) {
		var total int64
		stmt := totalHostsQuery(db).Count(&total).Statement
		sql := stmt.SQL.String()
		for _, required := range []string{
			"hosts.deleted_at IS NULL",
			"hosts.owner_subject_id = ''",
		} {
			if !strings.Contains(sql, required) {
				t.Errorf("total hosts query missing %q:\n%s", required, sql)
			}
		}
	})
}
