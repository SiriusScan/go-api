# Migration 014: finding resolution

This change is source-only. Run it through the normal `cmd/migrate` ledger or
`SIRIUS_SCHEMA_MODE=apply` startup as a separately authorized deployment step.
It has not been run against a live database as part of this change.

## What it adds

Three nullable columns on `host_vulnerabilities`. Their meaning is in the
[finding resolution contract](../docs/finding-resolution.md).

| Column | Meaning |
| --- | --- |
| `resolved_at TIMESTAMPTZ` | When the observation last became `resolved`. It stays when the finding comes back. |
| `reopened_at TIMESTAMPTZ` | When it last went from `resolved` to `active`. |
| `check_state JSONB` | Which checks assert the finding, and the `last_seen` this belongs to. |

`status` alone says whether a finding is resolved now.

## Backfill

- Rows whose snapshot has a `template_id`, on a host with a host ID, get a
  legacy entry for that template and the host's current host ID.
- All other rows keep a NULL `check_state`. The writer adds an entry that no
  clean check can clear before it first changes such a row.

No status, `last_seen` or snapshot changes. Only NULL values are filled, so the
step can be repeated.

## Rollout and compatibility

- 014 runs in one transaction and holds an `ACCESS EXCLUSIVE` lock on
  `host_vulnerabilities` until the backfill is done. Adding the columns rewrites
  nothing; the backfill updates the rows with a legacy entry.
- A database at 012 also gets 013. **013 stops all writers built before it**, and
  it has no down migration. Read [its notes](013_host_vulnerability_endpoint.md)
  and upgrade the writers together with it.
- 014 itself is additive. A binary at the level of 013 keeps working. It sets a
  resolved finding to `active` when it finds it again, but leaves `reopened_at`
  alone. The next new writer sees from `last_seen` that something else wrote the
  row, and no longer resolves it automatically.
- Upgrade the API before the agents and scanners that send coverage. Older API
  versions ignore it.

## Going back

There is no down migration, and none is needed to return to a binary at the
level of 013: leave the columns and the ledger row. Such a binary never resolves
anything, and resolved findings stay resolved until they are found again. Do not
clear `check_state` to start over. A row without it can no longer be resolved.

## Verification

Tests use the four `SIRIUS_*_TEST_DSN` variables against a disposable PostgreSQL,
in uniquely named schemas that are dropped afterwards:

- `TestFindingResolutionMigration`: upgrade from 013 with rows, a repeated step,
  AutoMigrate, and a fresh database.
- `TestIssue242` and the other tests in `sirius/host/resolution_test.go`: the
  rules of the contract on the full ledger schema.
