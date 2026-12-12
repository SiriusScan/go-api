package host

import (
	"strings"
	"testing"

	"github.com/SiriusScan/go-api/sirius/postgres"
)

func TestHostAndSourceAwareNilDBGuards(t *testing.T) {
	if postgres.GetDB() != nil {
		t.Skip("requires uninitialized postgres connection")
	}

	checks := []struct {
		name string
		fn   func() error
	}{
		{"GetHostRiskStatistics", func() error { _, err := GetHostRiskStatistics("192.0.2.1"); return err }},
		{"GetHostVulnerabilitySeverityCounts", func() error { _, err := GetHostVulnerabilitySeverityCounts("192.0.2.1"); return err }},
		{"GetAllVulnerabilities", func() error { _, err := GetAllVulnerabilities(); return err }},
		{"DeleteHost", func() error { return DeleteHost("192.0.2.1") }},
		{"GetHostWithSources", func() error { _, err := GetHostWithSources("192.0.2.1"); return err }},
		{"GetVulnerabilityHistory", func() error { _, err := GetVulnerabilityHistory(1, 1); return err }},
		{"GetSourceCoverageStats", func() error { _, err := GetSourceCoverageStats(); return err }},
		{"GetVulnerabilitySources", func() error { _, err := GetVulnerabilitySources("CVE-2026-0001"); return err }},
	}

	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.fn()
			if err == nil {
				t.Fatalf("%s returned nil error when DB is uninitialized", tc.name)
			}
			if !strings.Contains(err.Error(), "database connection not initialized") {
				t.Fatalf("%s returned unexpected error: %v", tc.name, err)
			}
		})
	}
}
