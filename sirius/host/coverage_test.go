package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v5"
)

const testRevision = "sha256:50d858e0985ecc7f60418aaf0cc5ab587f42c2570a884095a9e8ccacd0f6545c"

func TestCoverageSchemaAndFixtures(t *testing.T) {
	root := filepath.Join("..", "..", "contracts", "report", "v1")
	schema, err := jsonschema.Compile(filepath.Join(root, "coverage.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]error{"valid": nil, "invalid": ErrInvalidCoverage} {
		data, err := os.ReadFile(filepath.Join(root, "fixtures", "coverage-"+name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var value any
		if err := json.Unmarshal(data, &value); err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(value); (err == nil) != (want == nil) {
			t.Fatalf("schema on %s fixture: %v", name, err)
		}
		coverage, err := DecodeCoverage(data)
		if !errors.Is(err, want) {
			t.Fatalf("decode %s fixture: %v", name, err)
		}
		if want == nil && (len(coverage.CleanChecks) != 2 || coverage.CleanChecks[1].Context != "smb:445" || coverage.Legacy.Findings[0] != "CWE-250" ||
			coverage.CompletedAt.Sub(coverage.StartedAt).Milliseconds() != 12250) {
			t.Fatalf("decoded %+v", coverage)
		}
	}
}

func TestDecodeCoverageRules(t *testing.T) {
	const clean = `{"id":"template:T-1","revision":"` + testRevision + `","context":"agent:a","port":0,"protocol":""}`
	const valid = `{"version":1,"started_at":"2026-12-24T10:00:00Z","completed_at":"2026-12-24T12:00:01+02:00","sent_at":"2026-12-24T10:00:02Z",` +
		`"clean_checks":[` + clean + `],"legacy":{"agent_id":"a","findings":["CWE-1"]},"later":true}`
	if coverage, err := DecodeCoverage(json.RawMessage(valid)); err != nil || coverage == nil {
		t.Fatalf("valid coverage: %v", err)
	}
	for _, raw := range []string{"", "null"} {
		if coverage, err := DecodeCoverage(json.RawMessage(raw)); coverage != nil || err != nil {
			t.Fatalf("%q: %v %v", raw, coverage, err)
		}
	}
	for name, change := range map[string]struct {
		old, new string
		want     error
	}{
		"other version":          {`"version":1`, `"version":2`, ErrCoverageVersion},
		"no version":             {`"version":1,`, ``, ErrInvalidCoverage},
		"broken JSON":            {`"later":true}`, ``, ErrInvalidCoverage},
		"no start":               {`"started_at":"2026-12-24T10:00:00Z",`, ``, ErrInvalidCoverage},
		"time without offset":    {`"2026-12-24T10:00:00Z"`, `"2026-12-24T10:00:00"`, ErrInvalidCoverage},
		"completed before start": {`T12:00:01+02:00`, `T11:59:59+02:00`, ErrInvalidCoverage},
		"sent before completed":  {`T10:00:02Z`, `T10:00:00Z`, ErrInvalidCoverage},
		"no clean checks":        {`"clean_checks":[` + clean + `],`, ``, ErrInvalidCoverage},
		"too many clean checks":  {clean, clean + strings.Repeat(","+clean, maxCoverageEntries), ErrInvalidCoverage},
		"no port":                {`"port":0,`, ``, ErrInvalidCoverage},
		"no protocol":            {`,"protocol":""`, ``, ErrInvalidCoverage},
		"port without protocol":  {`"port":0`, `"port":443`, ErrInvalidCoverage},
		"port out of range":      {`"port":0,"protocol":""`, `"port":65536,"protocol":"tcp"`, ErrInvalidCoverage},
		"upper-case protocol":    {`"port":0,"protocol":""`, `"port":443,"protocol":"TCP"`, ErrInvalidCoverage},
		"short revision":         {`sha256:50`, `sha256:`, ErrInvalidCoverage},
		"space around ID":        {`"template:T-1"`, `" template:T-1"`, ErrInvalidCoverage},
		"control character":      {`"template:T-1"`, `"template:\u0000"`, ErrInvalidCoverage},
		"long context":           {`"context":"agent:a"`, `"context":"` + strings.Repeat("a", maxNameLength+1) + `"`, ErrInvalidCoverage},
		"unconfirmed scan":       {`"later":true`, `"scan_id":"scan-1"`, ErrCoverageScan},
		"null scan":              {`"later":true`, `"scan_id":null`, ErrCoverageScan},
		"scan in upper case":     {`"later":true`, `"SCAN_ID":7`, ErrCoverageScan},
		"empty agent ID":         {`"agent_id":"a"`, `"agent_id":""`, ErrInvalidCoverage},
		"empty legacy finding":   {`["CWE-1"]`, `[""]`, ErrInvalidCoverage},
		"no legacy findings":     {`,"findings":["CWE-1"]`, ``, ErrInvalidCoverage},
		"too many legacy IDs":    {`["CWE-1"]`, `["a"` + strings.Repeat(`,"a"`, maxCoverageEntries) + `]`, ErrInvalidCoverage},
	} {
		t.Run(name, func(t *testing.T) {
			if strings.Count(valid, change.old) != 1 {
				t.Fatal("test must change one place")
			}
			coverage, err := DecodeCoverage(json.RawMessage(strings.Replace(valid, change.old, change.new, 1)))
			if coverage != nil || !errors.Is(err, change.want) {
				t.Fatalf("got %v %v, want %v", coverage, err, change.want)
			}
		})
	}
}

// A report with useless coverage is a valid report.
func TestValidateReportIgnoresCoverage(t *testing.T) {
	report := sampleReport()
	report.Coverage = json.RawMessage(`{"version":`)
	if err := ValidateReport(report); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fmt.Sprint(string(report.Coverage)), "version") {
		t.Fatal("validation changed the report")
	}
}
