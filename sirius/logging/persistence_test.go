package logging

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SiriusScan/go-api/sirius/postgres/models"
)

func TestFinalFlushRetainsEventsOnFailure(t *testing.T) {
	t.Parallel()
	ep := &EventPersistence{
		buffer:        []models.Event{{EventID: "final-flush-test"}},
		stopChan:      make(chan bool),
		flushInterval: time.Hour,
	}
	close(ep.stopChan)
	done := make(chan struct{})
	go func() {
		ep.flushRoutine()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("flush routine did not stop after final flush failure")
	}
	if len(ep.buffer) != 1 || ep.buffer[0].EventID != "final-flush-test" {
		t.Fatalf("failed final flush discarded buffered events: %v", ep.buffer)
	}
}

func TestConvertToEventGeneratesUniqueEventIDs(t *testing.T) {
	t.Parallel()
	ep := &EventPersistence{}

	const workers = 8
	const perWorker = 500
	ids := make(chan string, workers*perWorker)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				ev := ep.convertToEvent(LogEntry{
					Timestamp: time.Now(),
					Service:   "test-service",
					Level:     LogLevelInfo,
					Message:   "burst event",
				})
				ids <- ev.EventID
			}
		}()
	}
	wg.Wait()
	close(ids)

	seen := make(map[string]struct{}, workers*perWorker)
	for id := range ids {
		if !strings.HasPrefix(id, "evt_") {
			t.Fatalf("unexpected event_id prefix: %q", id)
		}
		if len(id) > 255 {
			t.Fatalf("event_id exceeds column size: %d", len(id))
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate event_id generated: %q", id)
		}
		seen[id] = struct{}{}
	}
	if len(seen) != workers*perWorker {
		t.Fatalf("generated %d unique IDs, want %d", len(seen), workers*perWorker)
	}
}

func TestEventPersistenceDropsPoisonBatchAfterRetryLimit(t *testing.T) {
	t.Parallel()

	var flushed []string
	ep := &EventPersistence{
		bufferSize:      2,
		maxBufferSize:   10,
		maxFlushRetries: 3,
		flushFn: func(batch []models.Event) error {
			for _, ev := range batch {
				if ev.EventID == "poison" {
					return errors.New("duplicate key value violates unique constraint")
				}
			}
			for _, ev := range batch {
				flushed = append(flushed, ev.EventID)
			}
			return nil
		},
	}

	// Fill buffer with poison batch -> triggers failure #1 (retained)
	if err := ep.StoreEvent(LogEntry{EventID: "poison", Message: "bad"}); err != nil {
		t.Fatalf("unexpected error buffering first event: %v", err)
	}
	if err := ep.StoreEvent(LogEntry{EventID: "companion", Message: "paired"}); err == nil {
		t.Fatal("expected first flush of poison batch to fail")
	}
	if len(ep.buffer) != 2 {
		t.Fatalf("buffer len after failure 1 = %d, want 2", len(ep.buffer))
	}

	// Failure #2 retains batch for one more retry
	if err := ep.FlushEvents(); err == nil {
		t.Fatal("expected second flush of poison batch to fail")
	}
	if len(ep.buffer) != 2 {
		t.Fatalf("buffer len after failure 2 = %d, want 2", len(ep.buffer))
	}

	// Failure #3 hits retry limit and drops the poison batch
	if err := ep.FlushEvents(); err == nil {
		t.Fatal("expected third flush of poison batch to fail")
	}
	if len(ep.buffer) != 0 {
		t.Fatalf("buffer len after reaching retry limit = %d, want 0", len(ep.buffer))
	}

	// Subsequent healthy batch flushes cleanly without being wedged
	if err := ep.StoreEvent(LogEntry{EventID: "ok-1", Message: "good 1"}); err != nil {
		t.Fatalf("unexpected error storing ok-1: %v", err)
	}
	if err := ep.StoreEvent(LogEntry{EventID: "ok-2", Message: "good 2"}); err != nil {
		t.Fatalf("expected healthy batch flush to succeed, got: %v", err)
	}
	if len(ep.buffer) != 0 {
		t.Fatalf("buffer not cleared after healthy flush: %d", len(ep.buffer))
	}
	if len(flushed) != 2 || flushed[0] != "ok-1" || flushed[1] != "ok-2" {
		t.Fatalf("unexpected flushed events: %v", flushed)
	}
}

func TestEventPersistenceCapsBufferSizeOnRepeatedFailures(t *testing.T) {
	t.Parallel()

	ep := &EventPersistence{
		bufferSize:      10,
		maxBufferSize:   4,
		maxFlushRetries: 100,
		flushFn: func(batch []models.Event) error {
			return errors.New("database temporarily unavailable")
		},
	}

	for i := 0; i < 12; i++ {
		_ = ep.StoreEvent(LogEntry{
			EventID: fmt.Sprintf("evt-%d", i),
			Message: "event",
		})
		if len(ep.buffer) > 4 {
			t.Fatalf("buffer exceeded maxBufferSize 4: len=%d", len(ep.buffer))
		}
	}

	if len(ep.buffer) != 4 {
		t.Fatalf("buffer len = %d, want 4", len(ep.buffer))
	}
	// Verify oldest events were evicted and newest 4 retained
	for i, want := range []string{"evt-8", "evt-9", "evt-10", "evt-11"} {
		if ep.buffer[i].EventID != want {
			t.Fatalf("buffer[%d] = %q, want %q", i, ep.buffer[i].EventID, want)
		}
	}
}
