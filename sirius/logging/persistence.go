package logging

import (
	"crypto/rand"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SiriusScan/go-api/sirius/postgres"
	"github.com/SiriusScan/go-api/sirius/postgres/models"
	"gorm.io/gorm"
)

const (
	defaultEventBufferSize = 100
	defaultEventFlushEvery = 5 * time.Second
	defaultMaxFlushRetries = 3
	defaultMaxBufferFactor = 10
	defaultMaxBufferSize   = 1000
)

var eventIDCounter atomic.Uint64

// generateUniqueID generates a collision-free RFC 4122 UUIDv4 with the given
// prefix, falling back to a monotonic counter if crypto/rand is unavailable.
func generateUniqueID(prefix string) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		b[6] = (b[6] & 0x0f) | 0x40 // Version 4
		b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
		return fmt.Sprintf("%s_%08x-%04x-%04x-%04x-%012x",
			prefix, b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
	}
	seq := eventIDCounter.Add(1)
	return fmt.Sprintf("%s_%s_%d_%d", prefix, time.Now().UTC().Format("20060102_150405"), time.Now().UnixNano(), seq)
}

func generateEventID() string {
	return generateUniqueID("evt")
}

// EventPersistence handles PostgreSQL persistence for events
type EventPersistence struct {
	db                  *gorm.DB
	flushFn             func([]models.Event) error
	buffer              []models.Event
	mutex               sync.Mutex
	stopChan            chan bool
	flushInterval       time.Duration
	bufferSize          int
	maxBufferSize       int
	maxFlushRetries     int
	consecutiveFailures int
}

// NewEventPersistence creates a new EventPersistence instance
func NewEventPersistence(flushInterval time.Duration, bufferSize int) *EventPersistence {
	if flushInterval <= 0 {
		flushInterval = defaultEventFlushEvery
	}
	if bufferSize <= 0 {
		bufferSize = defaultEventBufferSize
	}

	ep := &EventPersistence{
		db:              postgres.GetDB(),
		buffer:          make([]models.Event, 0, bufferSize),
		stopChan:        make(chan bool),
		flushInterval:   flushInterval,
		bufferSize:      bufferSize,
		maxBufferSize:   bufferSize * defaultMaxBufferFactor,
		maxFlushRetries: defaultMaxFlushRetries,
	}

	// Start flush routine
	go ep.flushRoutine()

	return ep
}

func (ep *EventPersistence) effectiveBufferSize() int {
	if ep.bufferSize > 0 {
		return ep.bufferSize
	}
	return defaultEventBufferSize
}

func (ep *EventPersistence) effectiveMaxBufferSize() int {
	if ep.maxBufferSize > 0 {
		return ep.maxBufferSize
	}
	if ep.bufferSize > 0 {
		if scaled := ep.bufferSize * defaultMaxBufferFactor; scaled > ep.bufferSize {
			return scaled
		}
		return ep.bufferSize
	}
	return defaultMaxBufferSize
}

func (ep *EventPersistence) effectiveMaxFlushRetries() int {
	if ep.maxFlushRetries > 0 {
		return ep.maxFlushRetries
	}
	return defaultMaxFlushRetries
}

func (ep *EventPersistence) resetBufferUnsafe() {
	clear(ep.buffer)
	if cap(ep.buffer) > ep.effectiveMaxBufferSize() {
		ep.buffer = make([]models.Event, 0, ep.effectiveBufferSize())
	} else {
		ep.buffer = ep.buffer[:0]
	}
}

// StoreEvent buffers an event for batch insertion
func (ep *EventPersistence) StoreEvent(entry LogEntry) error {
	if ep.db == nil && ep.flushFn == nil {
		return fmt.Errorf("database connection not available")
	}

	// Convert LogEntry to models.Event
	event := ep.convertToEvent(entry)

	ep.mutex.Lock()
	defer ep.mutex.Unlock()

	maxBuf := ep.effectiveMaxBufferSize()
	if len(ep.buffer) >= maxBuf {
		dropCount := len(ep.buffer) - maxBuf + 1
		slog.Warn("Event persistence buffer capacity reached; dropping oldest events",
			"dropped", dropCount, "max_buffer_size", maxBuf)
		copy(ep.buffer, ep.buffer[dropCount:])
		clear(ep.buffer[len(ep.buffer)-dropCount:])
		ep.buffer = ep.buffer[:len(ep.buffer)-dropCount]
	}

	// Add to buffer
	ep.buffer = append(ep.buffer, event)

	// Flush if buffer is full
	if len(ep.buffer) >= ep.effectiveBufferSize() {
		return ep.flushBufferUnsafe()
	}

	return nil
}

// convertToEvent converts a LogEntry to a models.Event
func (ep *EventPersistence) convertToEvent(entry LogEntry) models.Event {
	// Generate event_id if not provided
	eventID := entry.EventID
	if eventID == "" {
		eventID = generateEventID()
	}

	// Convert metadata to JSONB
	metadata := models.JSONB{}
	if entry.Metadata != nil {
		for k, v := range entry.Metadata {
			metadata[k] = v
		}
	}

	// Add context to metadata if present
	if entry.Context != nil {
		if len(metadata) == 0 {
			metadata = models.JSONB{}
		}
		metadata["context"] = entry.Context
	}

	// Determine severity from level if not provided
	severity := entry.Severity
	if severity == "" {
		severity = ep.levelToSeverity(entry.Level)
	}

	// Use title or message as title
	title := entry.Title
	if title == "" {
		title = entry.Message
		if len(title) > 255 {
			title = title[:252] + "..."
		}
	}

	// Use description or empty
	description := entry.Description
	if description == "" && entry.Title != "" {
		// If we have a title, use the full message as description
		description = entry.Message
	}

	return models.Event{
		EventID:      eventID,
		Timestamp:    entry.Timestamp,
		Service:      entry.Service,
		Subcomponent: entry.Subcomponent,
		EventType:    entry.EventType,
		Severity:     severity,
		Title:        title,
		Description:  description,
		Metadata:     metadata,
		EntityType:   entry.EntityType,
		EntityID:     entry.EntityID,
		CreatedAt:    time.Now(),
	}
}

// levelToSeverity converts LogLevel to severity string
func (ep *EventPersistence) levelToSeverity(level LogLevel) string {
	switch level {
	case LogLevelError:
		return models.SeverityError
	case LogLevelWarn:
		return models.SeverityWarning
	case LogLevelInfo:
		return models.SeverityInfo
	case LogLevelDebug:
		return models.SeverityInfo
	default:
		return models.SeverityInfo
	}
}

// FlushEvents flushes all buffered events to PostgreSQL
func (ep *EventPersistence) FlushEvents() error {
	ep.mutex.Lock()
	defer ep.mutex.Unlock()

	return ep.flushBufferUnsafe()
}

// flushBufferUnsafe flushes the buffer without acquiring the mutex
// Caller must hold the mutex
func (ep *EventPersistence) flushBufferUnsafe() error {
	if len(ep.buffer) == 0 {
		return nil
	}

	var err error
	if ep.flushFn != nil {
		err = ep.flushFn(ep.buffer)
	} else {
		if ep.db == nil {
			err = fmt.Errorf("database connection not available")
		} else {
			err = ep.db.CreateInBatches(ep.buffer, len(ep.buffer)).Error
		}
	}

	if err != nil {
		ep.consecutiveFailures++
		maxRetries := ep.effectiveMaxFlushRetries()
		if ep.consecutiveFailures >= maxRetries {
			slog.Warn("Dropping event batch after repeated flush failures",
				"dropped", len(ep.buffer),
				"consecutive_failures", ep.consecutiveFailures,
				"error", err)
			ep.resetBufferUnsafe()
			ep.consecutiveFailures = 0
		} else {
			slog.Error("Failed to flush events to PostgreSQL",
				"error", err,
				"consecutive_failures", ep.consecutiveFailures,
				"max_retries", maxRetries)
		}
		return err
	}

	slog.Debug("Flushed events to PostgreSQL", "count", len(ep.buffer))

	// Clear buffer
	ep.resetBufferUnsafe()
	ep.consecutiveFailures = 0

	return nil
}

// flushRoutine periodically flushes the buffer
func (ep *EventPersistence) flushRoutine() {
	ticker := time.NewTicker(ep.flushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			ep.mutex.Lock()
			if len(ep.buffer) > 0 {
				err := ep.flushBufferUnsafe()
				if err != nil {
					slog.Error("Periodic flush failed", "error", err)
				}
			}
			ep.mutex.Unlock()
		case <-ep.stopChan:
			// Final flush before stopping
			ep.mutex.Lock()
			if len(ep.buffer) > 0 {
				if err := ep.flushBufferUnsafe(); err != nil {
					slog.Error("Final event flush failed", "error", err)
				}
			}
			ep.mutex.Unlock()
			return
		}
	}
}

// Close stops the flush routine and flushes remaining events
func (ep *EventPersistence) Close() error {
	close(ep.stopChan)

	// Give it a moment to flush
	time.Sleep(100 * time.Millisecond)

	return nil
}
