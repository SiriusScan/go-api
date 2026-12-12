package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestStartupTimeoutFromEnv(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  time.Duration
	}{
		{name: "default when unset", value: "", want: defaultStartupTimeout},
		{name: "go duration", value: "45s", want: 45 * time.Second},
		{name: "trimmed go duration", value: " 1m30s ", want: 90 * time.Second},
		{name: "integer seconds", value: "20", want: 20 * time.Second},
		{name: "zero disables retry", value: "0s", want: 0},
		{name: "negative duration uses default", value: "-5s", want: defaultStartupTimeout},
		{name: "invalid value uses default", value: "not-a-duration", want: defaultStartupTimeout},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(startupTimeoutEnv, tc.value)
			if got := startupTimeoutFromEnv(); got != tc.want {
				t.Fatalf("startupTimeoutFromEnv() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRunMigrationsWithRetryRecoversFromTransientStartupErrors(t *testing.T) {
	transientErrs := []error{
		errors.New("PostgreSQL refused the connection. Check the server is listening on the configured host and port"),
		fmt.Errorf("migration 001_baseline failed: %w", &pgconn.PgError{Code: "57P03", Message: "the database system is starting up"}),
		errors.New("failed to connect to PostgreSQL. Check server availability, host, port and TLS settings"),
	}

	attempts := 0
	err := runMigrationsWithRetry(context.Background(), 2*time.Second, 5*time.Millisecond, 20*time.Millisecond, func(ctx context.Context) error {
		attempts++
		if attempts <= len(transientErrs) {
			return transientErrs[attempts-1]
		}
		return nil
	})
	if err != nil {
		t.Fatalf("expected recovery after transient startup errors, got: %v", err)
	}
	if attempts != len(transientErrs)+1 {
		t.Fatalf("attempts = %d, want %d", attempts, len(transientErrs)+1)
	}
}

func TestRunMigrationsWithRetryFailsFastOnPermanentErrors(t *testing.T) {
	permanentErrs := []struct {
		name string
		err  error
	}{
		{name: "auth diagnostic", err: errors.New("PostgreSQL rejected authentication. Check the configured role, password and server authentication rules")},
		{name: "missing database diagnostic", err: errors.New("PostgreSQL database does not exist. Check DB_NAME or POSTGRES_DB")},
		{name: "invalid settings", err: errors.New("invalid PostgreSQL connection settings. Check DB_HOST, DB_PORT, DB_SSLMODE, their POSTGRES_ aliases, and PG* driver settings")},
		{name: "pg auth code", err: &pgconn.PgError{Code: "28P01", Message: "password authentication failed"}},
		{name: "sql syntax error", err: &pgconn.PgError{Code: "42601", Message: "syntax error at or near"}},
	}

	for _, tc := range permanentErrs {
		t.Run(tc.name, func(t *testing.T) {
			attempts := 0
			err := runMigrationsWithRetry(context.Background(), time.Second, 5*time.Millisecond, 20*time.Millisecond, func(ctx context.Context) error {
				attempts++
				return tc.err
			})
			if !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
			if attempts != 1 {
				t.Fatalf("permanent error retried %d times, want 1 attempt", attempts)
			}
		})
	}
}

func TestRunMigrationsWithRetryRespectsStartupTimeout(t *testing.T) {
	sentinel := &pgconn.PgError{Code: "57P03", Message: "the database system is starting up"}
	attempts := 0

	err := runMigrationsWithRetry(context.Background(), 40*time.Millisecond, 10*time.Millisecond, 20*time.Millisecond, func(ctx context.Context) error {
		attempts++
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected wrapped sentinel error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "transient PostgreSQL startup failure persisted") {
		t.Fatalf("expected startup timeout diagnostic, got: %v", err)
	}
	if attempts < 2 {
		t.Fatalf("expected at least 2 attempts before timeout, got %d", attempts)
	}
}

func TestRunMigrationsWithRetryRespectsContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	attempts := 0

	err := runMigrationsWithRetry(ctx, 5*time.Second, 200*time.Millisecond, 500*time.Millisecond, func(ctx context.Context) error {
		attempts++
		go func() {
			time.Sleep(15 * time.Millisecond)
			cancel()
		}()
		return syscall.ECONNREFUSED
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
}

func TestIsTransientStartupErrorClassification(t *testing.T) {
	for _, err := range []error{
		&pgconn.PgError{Code: "57P03", Message: "starting up"},
		&pgconn.PgError{Code: "57P01", Message: "admin shutdown"},
		&pgconn.PgError{Code: "08006", Message: "connection failure"},
		io.EOF,
		io.ErrUnexpectedEOF,
		syscall.ECONNREFUSED,
		syscall.ECONNRESET,
		errors.New("database not connected"),
	} {
		if !isTransientStartupError(err) {
			t.Errorf("expected transient for %v", err)
		}
	}

	for _, err := range []error{
		nil,
		context.Canceled,
		&pgconn.PgError{Code: "28P01", Message: "auth"},
		&pgconn.PgError{Code: "3D000", Message: "missing db"},
		&pgconn.PgError{Code: "23505", Message: "duplicate key"},
		errors.New("migration 002 failed: column missing"),
	} {
		if isTransientStartupError(err) {
			t.Errorf("expected non-transient for %v", err)
		}
	}
}
