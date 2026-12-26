package migrate

import "gorm.io/gorm"

// apply014 adds what the store needs to resolve and reopen observations, see
// docs/finding-resolution.md. Older rows that name their template get a legacy
// entry. Every other row keeps a NULL check_state, and the writer adds an
// entry that nothing clears before it first changes the row. Only NULL values
// are filled, so the step is safe to repeat.
func apply014(db *gorm.DB) error {
	return db.Transaction(func(tx *gorm.DB) error {
		return execAll(tx, []string{
			`ALTER TABLE host_vulnerabilities ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ`,
			`ALTER TABLE host_vulnerabilities ADD COLUMN IF NOT EXISTS reopened_at TIMESTAMPTZ`,
			`ALTER TABLE host_vulnerabilities ADD COLUMN IF NOT EXISTS check_state JSONB`,
			legacyCheckStateSQL(),
		})
	})
}

// legacyCheckStateSQL fills check_state in the JSON form the host package reads.
func legacyCheckStateSQL() string {
	utc := func(value string) string {
		return `to_char((` + value + `)::timestamptz AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`
	}
	return `UPDATE host_vulnerabilities hv SET check_state = jsonb_build_object(
		'last_seen', ` + utc("hv.last_seen") + `,
		'checks', jsonb_build_array(jsonb_build_object(
			'id', 'template:' || (hv.finding->'metadata'->>'template_id'), 'revision', '',
			'context', 'agent:' || h.h_id, 'kind', 'legacy', 'standing', true,
			'detected_at', ` + utc("COALESCE(hv.last_seen, now())") + `,
			'clear_after', ` + utc("COALESCE(hv.last_seen, now()) + interval '5 minutes'") + `)))
		FROM hosts h WHERE h.id = hv.host_id AND hv.check_state IS NULL
		AND jsonb_typeof(hv.finding->'metadata'->'template_id') = 'string'
		AND hv.finding->'metadata'->>'template_id' <> '' AND h.h_id <> ''`
}
