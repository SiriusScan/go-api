# Database Migrations

Core schema changes are applied by the **ledger migrator** in `sirius/migrate`,
invoked via `cmd/migrate`. Applied versions are recorded in
`schema_migrations_core`.

## Production / Compose

```bash
# Preferred: one-shot service (see Sirius docker-compose.yaml sirius-migrate)
docker compose run --rm sirius-migrate

# Or run the binary directly against Postgres
DB_HOST=sirius-postgres DB_USER=postgres DB_PASSWORD=... DB_NAME=sirius \
  ./migrate
```

For the first upgrade to a build with core migration locking, stop all older
processes that can run migrations against the target database. Run the new
one-shot migrator by itself before starting upgraded services. Older migration
binaries predate the lock and can otherwise run schema changes concurrently.
The one-shot CLI gives migrations ten minutes by default. Pass `-timeout` with
a Go duration, such as `-timeout=25m`, when a larger database needs more time.

## Local development

```bash
# Apply all pending core migrations
go run ./cmd/migrate

# Optional: AutoMigrate on connect for throwaway local DBs only
# This does not replace the ledger migrator; 008 owns host_ports.state.
export SIRIUS_SCHEMA_AUTO_MIGRATE=true

# Tests only — destructive reset before AutoMigrate
export SIRIUS_SCHEMA_FORCE_RESET=true
export SIRIUS_SCHEMA_AUTO_MIGRATE=true
```

**Do not** use `SIRIUS_SCHEMA_FORCE_RESET` in production. Connecting to the
database no longer drops tables by default.

## Legacy per-directory scripts

The numbered directories (`002_source_attribution`, …) remain for historical
reference and one-off debugging. New deployments must use `cmd/migrate`, which
applies equivalent idempotent steps (`001_baseline` … `008_host_port_state`).

## Ledger

| Table | Purpose |
| --- | --- |
| `schema_migrations_core` | Versions applied for Community/core schema |

Pro editions use a separate `schema_migrations_pro` ledger (not in this repo).

The core migrator takes a PostgreSQL transaction-scoped lock for each version
before checking the ledger. The pending step and its ledger row commit together.
A failed step rolls back and leaves earlier committed versions available for a
retry. Future steps must use transactional PostgreSQL statements or define a
separate recovery protocol first. Go callers can use `migrate.UpContext` to
bound the time spent acquiring locks and applying pending steps.

Go services can use `migrate.VerifyContext` before startup to check the required
versions with read-only queries. A missing ledger or version returns a
`*migrate.PendingVersionsError` with the ordered missing versions. For a
process launched with `SIRIUS_SCHEMA_MODE=verify`, the SDK also skips legacy
on-connect AutoMigrate and reset, including when their environment flags are set.

## Host/source port state

Migration 008 requires a coordinated writer upgrade and an affected-host rescan.
Read [008 rollout and compatibility notes](008_host_port_state.md) before release.

## Source-specific vulnerability evidence

Migration 009 preserves full findings per host/source. See [009_host_vulnerability_finding.md](009_host_vulnerability_finding.md) for compatibility, preflight, rollout, and isolated tests.

## Accepted report history

Migration 012 adds an ordered index for the live host journal. See [012_scan_history_journal.md](012_scan_history_journal.md) for rollout and PostgreSQL acceptance checks.

## Finding resolution

Migration 014 adds the columns that resolve and reopen findings. See [014_finding_resolution.md](014_finding_resolution.md) for the backfill, rollout and way back.
