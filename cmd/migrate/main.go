// Command migrate applies forward-only core schema migrations
// (schema_migrations_core ledger).
//
// Usage:
//
//	DB_HOST=sirius-postgres DB_USER=postgres DB_PASSWORD=... DB_NAME=sirius \
//	  go run ./cmd/migrate
//
// Or run the compiled binary shipped in production images.
package main

import (
	"context"
	"database/sql/driver"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/SiriusScan/go-api/sirius/migrate"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	startupTimeoutEnv     = "SIRIUS_SCHEMA_STARTUP_TIMEOUT"
	defaultStartupTimeout = 30 * time.Second
	initialStartupBackoff = 250 * time.Millisecond
	maxStartupBackoff     = 2 * time.Second
)

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	timeout := flag.Duration("timeout", 10*time.Minute, "maximum time to apply core migrations")
	startupTimeout := flag.Duration("startup-timeout", startupTimeoutFromEnv(), "maximum time to retry transient PostgreSQL startup connection failures (overrides SIRIUS_SCHEMA_STARTUP_TIMEOUT)")
	flag.Parse()
	if *timeout <= 0 {
		slog.Error("Migration timeout must be positive", "timeout", *timeout)
		os.Exit(2)
	}
	if *startupTimeout < 0 {
		slog.Error("Migration startup timeout must not be negative", "startup_timeout", *startupTimeout)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	slog.Info("Starting core schema migrations", "startup_timeout", *startupTimeout)
	if err := runMigrationsWithRetry(ctx, *startupTimeout, initialStartupBackoff, maxStartupBackoff, migrate.UpFromDefaultContext); err != nil {
		slog.Error("Migration failed", "error", err)
		os.Exit(1)
	}
	slog.Info("All core migrations applied successfully")
}

func startupTimeoutFromEnv() time.Duration {
	raw := strings.TrimSpace(os.Getenv(startupTimeoutEnv))
	if raw == "" {
		return defaultStartupTimeout
	}
	if d, err := time.ParseDuration(raw); err == nil {
		if d < 0 {
			slog.Warn("Ignoring negative startup timeout; using default",
				"env", startupTimeoutEnv, "value", raw, "default", defaultStartupTimeout)
			return defaultStartupTimeout
		}
		return d
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs < 0 {
			slog.Warn("Ignoring negative startup timeout; using default",
				"env", startupTimeoutEnv, "value", raw, "default", defaultStartupTimeout)
			return defaultStartupTimeout
		}
		return time.Duration(secs) * time.Second
	}
	slog.Warn("Ignoring invalid startup timeout; using default",
		"env", startupTimeoutEnv, "value", raw, "default", defaultStartupTimeout)
	return defaultStartupTimeout
}

func runMigrationsWithRetry(
	ctx context.Context,
	startupTimeout time.Duration,
	initialBackoff time.Duration,
	maxBackoff time.Duration,
	run func(context.Context) error,
) error {
	if initialBackoff <= 0 {
		initialBackoff = initialStartupBackoff
	}
	if maxBackoff < initialBackoff {
		maxBackoff = initialBackoff
	}

	start := time.Now()
	deadline := start.Add(startupTimeout)
	backoff := initialBackoff

	for attempt := 1; ; attempt++ {
		err := run(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return err
		}
		if startupTimeout <= 0 || !isTransientStartupError(err) {
			return err
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("transient PostgreSQL startup failure persisted after %d attempts (%s): %w",
				attempt, time.Since(start).Round(time.Millisecond), err)
		}

		wait := backoff
		if wait > remaining {
			wait = remaining
		}
		slog.Warn("Transient PostgreSQL error during migration startup; retrying",
			"attempt", attempt,
			"retry_in", wait.Round(time.Millisecond),
			"remaining", remaining.Round(time.Millisecond),
			"error", err,
		)

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return ctx.Err()
		case <-timer.C:
		}

		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func isTransientStartupError(err error) bool {
	if err == nil {
		return false
	}

	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "57P03", // cannot_connect_now (starting up / recovery)
			"57P01", // admin_shutdown
			"57P02", // crash_shutdown
			"53300": // too_many_connections
			return true
		}
		if strings.HasPrefix(pgErr.Code, "08") {
			return true
		}
		return false
	}

	if errors.Is(err, driver.ErrBadConn) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, context.DeadlineExceeded) {
		return true
	}

	var netErr net.Error
	if errors.As(err, &netErr) || pgconn.Timeout(err) {
		return true
	}

	msg := strings.ToLower(err.Error())
	for _, transient := range []string{
		"postgresql refused the connection",
		"postgresql connection timed out",
		"could not resolve the postgresql host",
		"failed to connect to postgresql",
		"database not connected",
		"the database system is starting up",
		"the database system is in recovery",
		"cannot connect now",
		"connection refused",
		"connection reset by peer",
		"broken pipe",
		"unexpected eof",
		"i/o timeout",
	} {
		if strings.Contains(msg, transient) {
			return true
		}
	}

	return false
}
