package migrate

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/SiriusScan/go-api/sirius/postgres"
)

func TestFindingResolutionMigration(t *testing.T) {
	db := migrationTestPool(t, migrationTestSchema(t))
	steps := Migrations()
	next := slices.IndexFunc(steps, func(step Migration) bool { return step.Version == "014_finding_resolution" })
	if next < 0 {
		t.Fatal("missing 014 migration")
	}
	if err := up(context.Background(), db, steps[:next]); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		`INSERT INTO hosts (id,h_id,ip) VALUES (1,'web-01','192.0.2.1'),(2,'','192.0.2.2')`,
		`INSERT INTO vulnerabilities (id,v_id) VALUES (1,'CWE-TEST-1'),(2,'smb2-security-mode')`,
		`INSERT INTO host_vulnerabilities (host_id,vulnerability_id,source,last_seen,status,finding) VALUES
		 (1,1,'agent','2025-01-02T05:04:05.123456+02:00','active','{"vid":"CWE-TEST-1","metadata":{"template_id":"T-1"}}'),
		 (1,1,'false-positive','2025-01-02T03:04:05Z','false_positive','{"vid":"CWE-TEST-1","metadata":{"template_id":"T-1"}}'),
		 (1,1,'number','2025-01-02T03:04:05Z','active','{"vid":"CWE-TEST-1","metadata":{"template_id":7}}'),
		 (1,1,'no-snapshot','2025-01-02T03:04:05Z','active',NULL),
		 (2,1,'no-host-id','2025-01-02T03:04:05Z','active','{"vid":"CWE-TEST-1","metadata":{"template_id":"T-1"}}'),
		 (1,2,'nmap','2025-01-02T03:04:05Z','active','{"vid":"smb2-security-mode","metadata":{"script":"smb2-security-mode"}}')`,
	} {
		if err := db.Exec(sql).Error; err != nil {
			t.Fatal(err)
		}
	}
	rows := func() string {
		t.Helper()
		var got []string
		if err := db.Raw(`SELECT source || ' ' || status || ' ' || COALESCE(check_state->>'last_seen','-') || ' ' || COALESCE(check_state->'checks'->0->>'id','-')
			|| ' ' || COALESCE(check_state->'checks'->0->>'context','-') || ' ' || COALESCE(check_state->'checks'->0->>'clear_after','-')
			FROM host_vulnerabilities ORDER BY source COLLATE "C"`).Scan(&got).Error; err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%q", got)
	}
	if err := Up(db); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%q", []string{
		"agent active 2025-01-02T03:04:05.123456Z template:T-1 agent:web-01 2025-01-02T03:09:05.123456Z",
		"false-positive false_positive 2025-01-02T03:04:05.000000Z template:T-1 agent:web-01 2025-01-02T03:09:05.000000Z",
		"nmap active - - - -",
		"no-host-id active - - - -",
		"no-snapshot active - - - -",
		"number active - - - -",
	})
	if got := rows(); got != want {
		t.Fatalf("backfill:\n got %s\nwant %s", got, want)
	}

	// Repeating the step must not touch a state that is already there.
	if err := db.Exec(`UPDATE hosts SET h_id = 'renamed' WHERE id = 1`).Error; err != nil {
		t.Fatal(err)
	}
	if err := postgres.AutoMigrateSchemaDB(db); err != nil {
		t.Fatal(err)
	}
	if err := apply014(db); err != nil {
		t.Fatal(err)
	}
	if got := rows(); got != want {
		t.Fatalf("repeat changed rows:\n got %s\nwant %s", got, want)
	}

	fresh := migrationTestPool(t, migrationTestSchema(t))
	if err := Up(fresh); err != nil {
		t.Fatal(err)
	}
	for _, column := range []string{"resolved_at", "reopened_at", "check_state"} {
		if exists, err := columnExists(fresh, "host_vulnerabilities", column); err != nil || !exists {
			t.Fatalf("fresh database lacks %s: %v", column, err)
		}
	}
}
