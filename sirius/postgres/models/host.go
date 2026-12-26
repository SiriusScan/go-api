// File: host.go
package models

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"time"

	"gorm.io/gorm"
)

// JSONB represents a JSONB field that can properly scan from PostgreSQL
type JSONB map[string]interface{}

// Value implements the driver.Valuer interface for database writes
func (j JSONB) Value() (driver.Value, error) {
	if j == nil {
		return "{}", nil
	}
	return json.Marshal(j)
}

// Scan implements the sql.Scanner interface for database reads
func (j *JSONB) Scan(value interface{}) error {
	if value == nil {
		*j = make(map[string]interface{})
		return nil
	}

	var data []byte
	switch v := value.(type) {
	case []byte:
		data = v
	case string:
		data = []byte(v)
	default:
		return fmt.Errorf("cannot scan %T into JSONB", value)
	}

	if len(data) == 0 {
		*j = make(map[string]interface{})
		return nil
	}

	return json.Unmarshal(data, j)
}

type Host struct {
	gorm.Model
	OwnerSubjectID string `gorm:"column:owner_subject_id;not null;default:'';-:migration" json:"owner_subject_id,omitempty"`
	HID            string `gorm:"uniqueIndex"` // Generated, globally unique host identifier
	ClientID       uint   `gorm:"index"`       // Foreign key to Client (Prime Radiant)
	OS             string
	OSVersion      string
	IP             string `gorm:"index"` // No longer unique - same IP can exist across clients
	Hostname       string
	// REMOVED: Ports []Port `gorm:"many2many:host_ports"` - circular reference eliminated
	Services []Service
	// REMOVED: Vulnerabilities []Vulnerability `gorm:"many2many:host_vulnerabilities"` - circular reference eliminated
	HostVulnerabilities []HostVulnerability `gorm:"foreignKey:HostID"`
	HostPorts           []HostPort          `gorm:"foreignKey:HostID"`
	CPEs                []CPE
	Users               []User
	Notes               []Note
	AgentID             uint

	// SBOM and Fingerprinting JSONB fields (Migration 004) - Fixed with custom JSONB type
	SoftwareInventory JSONB `gorm:"type:jsonb;column:software_inventory;default:'{}'" json:"software_inventory,omitempty"`
	SystemFingerprint JSONB `gorm:"type:jsonb;column:system_fingerprint;default:'{}'" json:"system_fingerprint,omitempty"`
	AgentMetadata     JSONB `gorm:"type:jsonb;column:agent_metadata;default:'{}'" json:"agent_metadata,omitempty"`
}

// String returns a safe string representation without circular references
// Uses pointer receiver to work with GORM-loaded entities
func (h *Host) String() string {
	if h == nil {
		return "Host{nil}"
	}
	return fmt.Sprintf("Host{ID:%d, HID:%s, IP:%s, Hostname:%s, Services:%d}",
		h.ID, h.HID, h.IP, h.Hostname, len(h.Services))
}

type Port struct {
	gorm.Model
	Number   int    `gorm:"not null;uniqueIndex:idx_ports_identity_unique"` // Port number (22, 80, 443, etc.)
	Protocol string `gorm:"not null;uniqueIndex:idx_ports_identity_unique"`
	// State is a legacy catalog field, retained for response compatibility.
	// Persist observations on HostPort.State, never on this shared identity.
	State string
	// REMOVED: Hosts []Host `gorm:"many2many:host_ports"` - circular reference eliminated
	HostPorts []HostPort `gorm:"foreignKey:PortID"`
}

// TableName ensures GORM uses the correct table name
func (Port) TableName() string {
	return "ports"
}

// String returns a safe string representation without circular references
// Uses pointer receiver to work with GORM-loaded entities
func (p *Port) String() string {
	if p == nil {
		return "Port{nil}"
	}
	return fmt.Sprintf("Port{ID:%d, Number:%d, Protocol:%s, State:%s}",
		p.ID, p.Number, p.Protocol, p.State)
}

// Enhanced HostPort junction table with source attribution. Migration 008 owns
// the state column so baseline AutoMigrate cannot prefill legacy rows before
// their state is backfilled from the old catalog.
type HostPort struct {
	HostID           uint      `json:"host_id" gorm:"primaryKey"`
	PortID           uint      `json:"port_id" gorm:"primaryKey"`
	State            string    `json:"state" gorm:"-:migration"`                          // Per-host, per-source observation
	Source           string    `json:"source" gorm:"primaryKey;not null;default:unknown"` // "nmap", "agent", "manual", "rustscan"
	SourceVersion    string    `json:"source_version"`                                    // Scanner version/build
	FirstSeen        time.Time `json:"first_seen"`                                        // When first detected
	LastSeen         time.Time `json:"last_seen"`                                         // When last confirmed
	Status           string    `json:"status" gorm:"default:active"`                      // "active", "resolved", "false_positive"
	Notes            string    `json:"notes,omitempty"`                                   // Additional context
	ServiceName      string    `json:"service_name,omitempty" gorm:"-:migration"`         // Migration 011: detected service name
	ServiceProduct   string    `json:"service_product,omitempty" gorm:"-:migration"`      // Migration 011: product banner
	ServiceVersion   string    `json:"service_version,omitempty" gorm:"-:migration"`      // Migration 011: product version
	ServiceExtraInfo string    `json:"service_extrainfo,omitempty" gorm:"column:service_extrainfo;-:migration"` // Migration 011: extra version info
}

type Service struct {
	gorm.Model
	Name   string
	HostID uint
}

// Enhanced HostVulnerability junction table with source attribution
type HostVulnerability struct {
	HostID          uint        `json:"host_id" gorm:"primaryKey"`
	VulnerabilityID uint        `json:"vulnerability_id" gorm:"primaryKey"`              // Foreign Key to Vulnerability from models/vulnerability
	Source          string      `json:"source" gorm:"primaryKey"`                        // "nmap", "agent", "manual", "rustscan"
	SourceVersion   string      `json:"source_version"`                                  // Scanner version/build
	FirstSeen       time.Time   `json:"first_seen"`                                      // When first detected
	LastSeen        time.Time   `json:"last_seen"`                                       // When last confirmed
	Status          string      `json:"status" gorm:"default:active"`                    // "active", "resolved", "false_positive"
	Finding         FindingJSON `json:"finding,omitempty" gorm:"type:jsonb;-:migration"` // Full observation; nullable for legacy rows
	Confidence      float64     `json:"confidence" gorm:"default:1.0"`                   // 0.0-1.0 confidence score
	// Migration 013 owns the endpoint key columns. Port 0 with protocol '' is
	// a host-level observation; otherwise one row per reported endpoint.
	EndpointPort     int    `json:"endpoint_port" gorm:"-:migration"`
	EndpointProtocol string `json:"endpoint_protocol" gorm:"-:migration"`
	// Migration 014 owns these. Status says whether the finding is resolved now.
	ResolvedAt  *time.Time `json:"resolved_at,omitempty" gorm:"-:migration"`
	ReopenedAt  *time.Time `json:"reopened_at,omitempty" gorm:"-:migration"`
	Port        *int       `json:"port,omitempty"`         // Specific port if applicable
	ServiceInfo string     `json:"service_info,omitempty"` // Service details
	Notes       string     `json:"notes,omitempty"`        // Additional context
}

type Agent struct {
	gorm.Model
	Name string
	// ... other fields
}

type User struct {
	gorm.Model
	Name   string
	HostID uint
}

type Note struct {
	gorm.Model
	Content string
	HostID  uint
}

type CPE struct {
	gorm.Model
	Name   string
	HostID uint
}
