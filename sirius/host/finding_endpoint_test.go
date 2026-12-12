package host

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/SiriusScan/go-api/sirius"
	"github.com/SiriusScan/go-api/sirius/postgres/models"
	"github.com/SiriusScan/go-api/sirius/scope"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	pgdriver "gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const endpointVID = "SCRIBE-TLS-CERT-SUBJECT-RFC1918"

// endpointFinding has the shape app-scanner's Scribe mapper emits: a stable
// VID and module provenance, with the target endpoint in metadata.
func endpointFinding(port int, protocol, evidence string, confidence float64) sirius.Vulnerability {
	metadata := map[string]interface{}{"engine": "scribe", "module_id": "tls-cert-subject", "evidence": evidence}
	if port > 0 {
		metadata["port"] = port
	}
	if protocol != "" {
		metadata["protocol"] = protocol
	}
	return sirius.Vulnerability{VID: endpointVID, Title: "Private name in certificate", Description: "shared module text",
		RiskScore: 2, Severity: "low", Confidence: confidence, Tags: []string{"scribe"}, Metadata: metadata}
}

func endpointReport(ip string, findings ...sirius.Vulnerability) Report {
	return Report{Host: sirius.Host{IP: ip, Vulnerabilities: findings}, Source: models.ScanSource{Name: "scribe", Version: "1.140.0"}}
}

type endpointRow struct {
	Source           string
	EndpointProtocol string
	EndpointPort     int
	Evidence         string
	FirstSeen        time.Time
	LastSeen         time.Time
}

func endpointRows(t *testing.T, r *HostRepository, hostID uint) []endpointRow {
	t.Helper()
	sources, err := r.getVulnerabilitySources(hostID)
	if err != nil {
		t.Fatal(err)
	}
	rows := make([]endpointRow, 0, len(sources))
	for _, s := range sources {
		row := endpointRow{Source: s.Source, EndpointProtocol: s.EndpointProtocol, EndpointPort: s.EndpointPort, FirstSeen: s.FirstSeen, LastSeen: s.LastSeen}
		if s.Finding != nil {
			row.Evidence, _ = s.Finding.Metadata["evidence"].(string)
		}
		if s.Port != nil && *s.Port != s.EndpointPort {
			t.Fatalf("display port %d disagrees with endpoint %+v", *s.Port, row)
		}
		rows = append(rows, row)
	}
	return rows
}

func hostIDFor(t *testing.T, r *HostRepository, owner, ip string) uint {
	t.Helper()
	var h models.Host
	if err := r.db.Where("owner_subject_id = ? AND ip = ?", owner, ip).First(&h).Error; err != nil {
		t.Fatal(err)
	}
	return h.ID
}

func requireEndpoints(t *testing.T, rows []endpointRow, want ...string) {
	t.Helper()
	got := make([]string, 0, len(rows))
	for _, row := range rows {
		got = append(got, fmt.Sprintf("%s|%s/%d=%s", row.Source, row.EndpointProtocol, row.EndpointPort, row.Evidence))
	}
	sort.Strings(got)
	sort.Strings(want)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("endpoint observations:\n got %q\nwant %q", got, want)
	}
}

func TestEndpointObservationsSameVIDSourceAcrossPorts(t *testing.T) {
	repo := reportFixture(t)
	const ip = "192.0.2.10"
	// Two ports, same VID and source, in one report and then in separate reports.
	if err := repo.addReport(endpointReport(ip,
		endpointFinding(443, "tcp", "CN=intranet.corp 10.0.0.5", .9),
		endpointFinding(8443, "TCP", "CN=admin.corp 10.0.0.9", .9))); err != nil {
		t.Fatal(err)
	}
	hostID := hostIDFor(t, repo, "", ip)
	requireEndpoints(t, endpointRows(t, repo, hostID),
		"scribe|tcp/443=CN=intranet.corp 10.0.0.5", "scribe|tcp/8443=CN=admin.corp 10.0.0.9")
	first := endpointRows(t, repo, hostID)

	// Repeated port: a rescan of 443 alone updates only that endpoint.
	time.Sleep(5 * time.Millisecond)
	if err := repo.addReport(endpointReport(ip, endpointFinding(443, "tcp", "CN=intranet.corp 10.0.0.6", .9))); err != nil {
		t.Fatal(err)
	}
	second := endpointRows(t, repo, hostID)
	requireEndpoints(t, second, "scribe|tcp/443=CN=intranet.corp 10.0.0.6", "scribe|tcp/8443=CN=admin.corp 10.0.0.9")
	for i := range second {
		if !second[i].FirstSeen.Equal(first[i].FirstSeen) {
			t.Fatalf("first_seen changed on rescan: %+v -> %+v", first[i], second[i])
		}
		if second[i].EndpointPort == 8443 && !second[i].LastSeen.Equal(first[i].LastSeen) {
			t.Fatal("rescan of 443 refreshed 8443")
		}
		if second[i].EndpointPort == 443 && !second[i].LastSeen.After(first[i].LastSeen) {
			t.Fatal("rescan of 443 did not refresh it")
		}
	}

	// Retrying the identical report is idempotent.
	if err := repo.addReport(endpointReport(ip, endpointFinding(443, "tcp", "CN=intranet.corp 10.0.0.6", .9))); err != nil {
		t.Fatal(err)
	}
	requireEndpoints(t, endpointRows(t, repo, hostID), "scribe|tcp/443=CN=intranet.corp 10.0.0.6", "scribe|tcp/8443=CN=admin.corp 10.0.0.9")

	// UDP on the same number is a different endpoint; an unknown protocol and a
	// portless finding stay distinct and are not guessed.
	if err := repo.addReport(endpointReport(ip,
		endpointFinding(443, "udp", "quic", .5),
		endpointFinding(443, "quic", "unknown protocol", .5),
		endpointFinding(0, "tcp", "host level", .5))); err != nil {
		t.Fatal(err)
	}
	requireEndpoints(t, endpointRows(t, repo, hostID),
		"scribe|tcp/443=CN=intranet.corp 10.0.0.6", "scribe|tcp/8443=CN=admin.corp 10.0.0.9",
		"scribe|udp/443=quic", "scribe|/443=unknown protocol", "scribe|/0=host level")

	// Deduplicated views: one canonical finding and one counted vulnerability.
	relations, err := repo.getVulnerabilityRelations(hostID)
	if err != nil {
		t.Fatal(err)
	}
	if len(relations) != 1 || relations[0].Finding == nil {
		t.Fatalf("canonical relations=%+v", relations)
	}
	// Highest confidence, equal recency ties resolve by lowest endpoint.
	if relations[0].Confidence != .9 {
		t.Fatalf("canonical selection=%+v", relations[0])
	}
	var stats struct{ VulnerabilityCount int }
	if err := hostRiskStatisticsQuery(repo.db, ip).Scan(&stats).Error; err != nil {
		t.Fatal(err)
	}
	if stats.VulnerabilityCount != 1 {
		t.Fatalf("host vulnerability count=%d", stats.VulnerabilityCount)
	}
	var summaries []VulnerabilitySummary
	if err := vulnerabilitySummariesQuery(repo.db).Scan(&summaries).Error; err != nil {
		t.Fatal(err)
	}
	if len(summaries) != 1 || summaries[0].HostCount != 1 {
		t.Fatalf("summaries=%+v", summaries)
	}
	var perSource []struct {
		Source string
		N      int
	}
	if err := repo.db.Raw("SELECT source, COUNT(*) AS n FROM " + sourceObservationsSQL(true) + " AS hv GROUP BY source").Scan(&perSource).Error; err != nil {
		t.Fatal(err)
	}
	if len(perSource) != 1 || perSource[0].N != 1 {
		t.Fatalf("source observations not collapsed: %+v", perSource)
	}
	var firstSeen time.Time
	if err := repo.db.Raw("SELECT first_seen FROM " + sourceObservationsSQL(true) + " AS hv").Scan(&firstSeen).Error; err != nil {
		t.Fatal(err)
	}
	var earliest time.Time
	if err := repo.db.Raw("SELECT MIN(first_seen) FROM host_vulnerabilities").Scan(&earliest).Error; err != nil {
		t.Fatal(err)
	}
	if !firstSeen.Equal(earliest) {
		t.Fatalf("source first_seen=%v want earliest %v", firstSeen, earliest)
	}
}

func TestEndpointObservationsIsolatedByHostAndTenant(t *testing.T) {
	repo := reportFixture(t)
	const ip = "192.0.2.20"
	if err := repo.addReport(endpointReport(ip, endpointFinding(443, "tcp", "global 443", .9), endpointFinding(8443, "tcp", "global 8443", .9))); err != nil {
		t.Fatal(err)
	}
	// A second host, and a second tenant with the same IP, report the same VID
	// on the same ports with different evidence.
	if err := repo.addReport(endpointReport("192.0.2.21", endpointFinding(443, "tcp", "other host 443", .9))); err != nil {
		t.Fatal(err)
	}
	tenant := scope.ForSubject("tenant-b")
	if err := repo.addReportScoped(tenant, endpointReport(ip, endpointFinding(443, "tcp", "tenant 443", .9), endpointFinding(8443, "tcp", "tenant 8443", .9))); err != nil {
		t.Fatal(err)
	}
	globalID, otherID, tenantID := hostIDFor(t, repo, "", ip), hostIDFor(t, repo, "", "192.0.2.21"), hostIDFor(t, repo, "tenant-b", ip)
	if globalID == tenantID {
		t.Fatal("tenant shares the global host")
	}
	requireEndpoints(t, endpointRows(t, repo, globalID), "scribe|tcp/443=global 443", "scribe|tcp/8443=global 8443")
	requireEndpoints(t, endpointRows(t, repo, otherID), "scribe|tcp/443=other host 443")
	requireEndpoints(t, endpointRows(t, repo, tenantID), "scribe|tcp/443=tenant 443", "scribe|tcp/8443=tenant 8443")
	scoped, err := repo.GetHostWithRelationsScoped(tenant, ip)
	if err != nil || len(scoped.Vulnerabilities) != 1 || scoped.Vulnerabilities[0].Finding == nil ||
		scoped.Vulnerabilities[0].Finding.Metadata["evidence"] == "global 443" {
		t.Fatalf("scoped readback=%+v err=%v", scoped, err)
	}
	var summaries []VulnerabilitySummary
	if err := vulnerabilitySummariesQuery(repo.db).Scan(&summaries).Error; err != nil {
		t.Fatal(err)
	}
	if len(summaries) != 1 || summaries[0].HostCount != 2 {
		t.Fatalf("global summary must count two global hosts only: %+v", summaries)
	}
}

func TestEndpointAdoptsHistoricalNullSnapshot(t *testing.T) {
	repo := findingFixture(t)
	// Rows written before evidence snapshots existed: host-level, no finding,
	// legacy default confidence. One for the reporting source, one for another.
	if err := repo.db.Exec(`INSERT INTO vulnerabilities(id,v_id,title) VALUES (50,?,'catalog')`, endpointVID).Error; err != nil {
		t.Fatal(err)
	}
	if err := repo.db.Exec(`INSERT INTO host_vulnerabilities(host_id,vulnerability_id,source,first_seen,last_seen,status,confidence)
		VALUES (1,50,'scribe',TIMESTAMP '2020-01-02 03:04:05',TIMESTAMP '2020-01-02 03:04:05','active',1),
		       (1,50,'nmap',TIMESTAMP '2020-01-02 03:04:05',TIMESTAMP '2020-01-02 03:04:05','active',1)`).Error; err != nil {
		t.Fatal(err)
	}
	source := models.ScanSource{Name: "scribe"}
	if err := repo.UpsertHostVulnerability(1, endpointFinding(443, "tcp", "443 evidence", .9), source); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpsertHostVulnerability(1, endpointFinding(8443, "tcp", "8443 evidence", .9), source); err != nil {
		t.Fatal(err)
	}
	requireEndpoints(t, endpointRows(t, repo, 1), "nmap|/0=", "scribe|tcp/443=443 evidence", "scribe|tcp/8443=8443 evidence")
	var historic []string
	if err := repo.db.Raw(`SELECT source || '/' || endpoint_port FROM host_vulnerabilities
		WHERE first_seen = TIMESTAMP '2020-01-02 03:04:05' ORDER BY 1`).Scan(&historic).Error; err != nil {
		t.Fatal(err)
	}
	// The adopted row keeps its history; the second endpoint does not claim it.
	if fmt.Sprint(historic) != "[nmap/0 scribe/443]" {
		t.Fatalf("historic first_seen rows=%v", historic)
	}
	// The legacy compatibility link refreshes existing endpoint observations
	// without erasing their snapshots or adding a host-level placeholder.
	if err := repo.LinkHostVulnerability(1, 50, source); err != nil {
		t.Fatal(err)
	}
	requireEndpoints(t, endpointRows(t, repo, 1), "nmap|/0=", "scribe|tcp/443=443 evidence", "scribe|tcp/8443=8443 evidence")
	relations, err := repo.getVulnerabilityRelations(1)
	if err != nil || len(relations) != 1 {
		t.Fatalf("relations=%+v err=%v", relations, err)
	}
	if err := repo.LinkHostVulnerability(2, 50, source); err != nil {
		t.Fatal(err)
	}
	requireEndpoints(t, endpointRows(t, repo, 2), "scribe|/0=")
}

func TestEndpointConcurrentPortIngestion(t *testing.T) {
	dsn := os.Getenv("SIRIUS_FINDING_TEST_DSN")
	if dsn == "" {
		t.Skip("set SIRIUS_FINDING_TEST_DSN to a disposable Postgres instance")
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("endpoint_concurrency_%d", time.Now().UnixNano())
	config.RuntimeParams["search_path"] = name
	pool := stdlib.OpenDB(*config)
	pool.SetMaxOpenConns(8)
	t.Cleanup(func() { _ = pool.Close() })
	db, err := gorm.Open(pgdriver.New(pgdriver.Config{Conn: pool}), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE SCHEMA " + name).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Exec("DROP SCHEMA " + name + " CASCADE").Error; err != nil {
			t.Error(err)
		}
	})
	createReportTables(t, db, false)
	repo := &HostRepository{db: db}
	// Seed the host and catalog so legacy links can race the endpoint writers.
	if err := repo.addReport(endpointReport("192.0.2.30", endpointFinding(443, "tcp", "port 443", .9))); err != nil {
		t.Fatal(err)
	}
	hostID := hostIDFor(t, repo, "", "192.0.2.30")
	var vulnID uint
	if err := db.Table("vulnerabilities").Select("id").Where("v_id = ?", endpointVID).Scan(&vulnID).Error; err != nil {
		t.Fatal(err)
	}
	const workers = 24
	start := make(chan struct{})
	results := make(chan error, workers)
	for i := 0; i < workers; i++ {
		go func(i int) {
			<-start
			if i%3 == 2 {
				results <- repo.LinkHostVulnerability(hostID, vulnID, models.ScanSource{Name: "scribe"})
				return
			}
			// Retries of the same two endpoints race each other.
			port := []int{443, 8443}[i%3]
			results <- repo.addReport(endpointReport("192.0.2.30", endpointFinding(port, "tcp", fmt.Sprintf("port %d", port), .9)))
		}(i)
	}
	close(start)
	for i := 0; i < workers; i++ {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	requireEndpoints(t, endpointRows(t, repo, hostIDFor(t, repo, "", "192.0.2.30")), "scribe|tcp/443=port 443", "scribe|tcp/8443=port 8443")
	var hosts, catalog int64
	if err := db.Model(&models.Host{}).Count(&hosts).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&models.Vulnerability{}).Count(&catalog).Error; err != nil {
		t.Fatal(err)
	}
	if hosts != 1 || catalog != 1 {
		t.Fatalf("hosts=%d catalog=%d", hosts, catalog)
	}
}

// The full ledger schema, not a hand-written fixture, carries the API shape.
func TestEndpointSourcesOnMigratedSchema(t *testing.T) {
	repo, _ := journalPostgresFixture(t)
	const ip = "192.0.2.40"
	if err := repo.addReport(endpointReport(ip, endpointFinding(443, "tcp", "443", .9), endpointFinding(8443, "tcp", "8443", .9))); err != nil {
		t.Fatal(err)
	}
	if err := repo.addReport(endpointReport(ip, endpointFinding(8443, "tcp", "8443 again", .9))); err != nil {
		t.Fatal(err)
	}
	hostID := hostIDFor(t, repo, "", ip)
	requireEndpoints(t, endpointRows(t, repo, hostID), "scribe|tcp/443=443", "scribe|tcp/8443=8443 again")
	sources, err := repo.getVulnerabilitySources(hostID)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(sources[0])
	if err != nil {
		t.Fatal(err)
	}
	var row map[string]interface{}
	if err := json.Unmarshal(encoded, &row); err != nil {
		t.Fatal(err)
	}
	if row["endpoint_protocol"] != "tcp" || row["endpoint_port"] != float64(443) || row["port"] != float64(443) || row["source"] != "scribe" || row["VID"] != endpointVID {
		t.Fatalf("API row shape: %s", encoded)
	}
	host, err := repo.GetHostWithRelations(ip)
	if err != nil || len(host.Vulnerabilities) != 1 {
		t.Fatalf("canonical host=%+v err=%v", host, err)
	}
}
