package host

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/SiriusScan/go-api/sirius"
	"github.com/SiriusScan/go-api/sirius/postgres"
	"github.com/SiriusScan/go-api/sirius/postgres/models"
	"github.com/SiriusScan/go-api/sirius/scope"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// generateHostID creates a unique host identifier for scan-discovered hosts
// Format: scan-<random-hex> to distinguish from agent-generated HIDs
func generateHostID(random io.Reader) (string, error) {
	bytes := make([]byte, 8)
	if _, err := io.ReadFull(random, bytes); err != nil {
		return "", fmt.Errorf("generate host identity: %w", err)
	}
	return "scan-" + hex.EncodeToString(bytes), nil
}

// HostRepository provides explicit database operations for hosts without circular references
type HostRepository struct {
	db *gorm.DB
}

// NewHostRepository creates a new HostRepository instance
func NewHostRepository() *HostRepository {
	return &HostRepository{
		db: postgres.GetDB(),
	}
}

// HostWithRelations represents a host with its ports and vulnerabilities loaded via explicit JOINs
type HostWithRelations struct {
	Host            models.Host
	Ports           []PortRelation
	Vulnerabilities []VulnerabilityRelation
}

// PortRelation represents a port with source attribution
type PortRelation struct {
	Port             models.Port
	Source           string
	SourceVersion    string
	FirstSeen        time.Time
	LastSeen         time.Time
	Status           string
	Notes            string
	ServiceName      string
	ServiceProduct   string
	ServiceVersion   string
	ServiceExtraInfo string
}

// VulnerabilityRelation represents a vulnerability with source attribution
type VulnerabilityRelation struct {
	Finding       *sirius.Vulnerability
	Vulnerability models.Vulnerability
	Source        string
	SourceVersion string
	FirstSeen     time.Time
	LastSeen      time.Time
	Status        string
	ResolvedAt    *time.Time
	ReopenedAt    *time.Time
	Confidence    float64
	Port          *int
	ServiceInfo   string
	Notes         string
	// Endpoint identity of this observation; zero values are host-level.
	EndpointProtocol string
	EndpointPort     int
}

// UpsertHost creates or updates a host and returns its ID
func (r *HostRepository) UpsertHost(ip, hostname, os, osVersion, hid string) (hostID uint, err error) {
	return r.UpsertHostScoped(scope.Global(), ip, hostname, os, osVersion, hid)
}

// UpsertHostScoped stores a host in the scope supplied by a trusted caller.
func (r *HostRepository) UpsertHostScoped(resourceScope scope.ResourceScope, ip, hostname, os, osVersion, hid string) (hostID uint, err error) {
	if r.db == nil {
		return 0, fmt.Errorf("database connection not available")
	}

	var host models.Host
	result := r.db.Select("id, owner_subject_id, h_id, os, os_version, ip, hostname, agent_id, created_at, updated_at, deleted_at").
		Where("ip = ? AND owner_subject_id = ?", ip, resourceScope.OwnerSubjectID).
		First(&host)

	if result.Error == nil {
		// Host exists - update it
		// Only update non-empty values to preserve existing data from earlier scans
		updates := map[string]interface{}{
			"updated_at": time.Now(),
		}
		// Only update hostname if non-empty (don't overwrite with empty)
		if hostname != "" {
			updates["hostname"] = hostname
		}
		// Only update OS fields if non-empty (preserve fingerprint data from ping++)
		if os != "" {
			updates["os"] = os
		}
		if osVersion != "" {
			updates["os_version"] = osVersion
		}
		if hid != "" {
			updates["h_id"] = hid
		}

		err = r.db.Model(&host).Updates(updates).Error
		if err != nil {
			return 0, fmt.Errorf("failed to update host: %w", err)
		}
		return host.ID, nil
	}

	if !errors.Is(result.Error, gorm.ErrRecordNotFound) {
		return 0, fmt.Errorf("failed to find host: %w", result.Error)
	}

	// Host doesn't exist - create it
	// Generate a unique HID if not provided to satisfy uniqueIndex constraint
	hostHID := hid
	if hostHID == "" {
		hostHID, err = generateHostID(rand.Reader)
		if err != nil {
			return 0, err
		}
		slog.Debug("Generated HID for scan-discovered host", "hid", hostHID, "ip", ip)
	}

	newHost := models.Host{
		OwnerSubjectID: string(resourceScope.OwnerSubjectID),
		HID:            hostHID,
		IP:             ip,
		Hostname:       hostname,
		OS:             os,
		OSVersion:      osVersion,
	}

	err = r.db.Create(&newHost).Error
	if err != nil {
		return 0, fmt.Errorf("failed to create host: %w", err)
	}

	return newHost.ID, nil
}

// UpdateHostJSONB updates JSONB fields for a host
func (r *HostRepository) UpdateHostJSONB(hostID uint, softwareInventory, systemFingerprint, agentMetadata map[string]interface{}) error {
	if r.db == nil {
		return fmt.Errorf("database connection not available")
	}

	updates := make(map[string]interface{})
	if len(softwareInventory) > 0 {
		updates["software_inventory"] = models.JSONB(softwareInventory)
	}
	if len(systemFingerprint) > 0 {
		updates["system_fingerprint"] = models.JSONB(systemFingerprint)
	}
	if len(agentMetadata) > 0 {
		updates["agent_metadata"] = models.JSONB(agentMetadata)
	}

	if len(updates) == 0 {
		return nil
	}

	updates["updated_at"] = time.Now()
	return r.db.Model(&models.Host{}).Where("id = ?", hostID).Updates(updates).Error
}

// UpsertVulnerability creates or finds a vulnerability by VID, returns its ID.
// Uses ON CONFLICT (v_id) DO NOTHING followed by SELECT so concurrent writers
// introducing the same brand-new VID never collide on idx_vulnerabilities_vid.
func (r *HostRepository) UpsertVulnerability(vid, title, desc string, score float64) (vulnID uint, err error) {
	if r.db == nil {
		return 0, fmt.Errorf("database connection not available")
	}

	newVuln := models.Vulnerability{
		VID:         vid,
		Title:       title,
		Description: desc,
		RiskScore:   score,
	}
	if err := r.db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "v_id"}},
		DoNothing: true,
	}).Create(&newVuln).Error; err != nil {
		return 0, fmt.Errorf("failed to create vulnerability: %w", err)
	}

	var vuln models.Vulnerability
	if err := r.db.Select("id, v_id, description, title, risk_score, created_at, updated_at, deleted_at").
		Where("v_id = ?", vid).
		First(&vuln).Error; err != nil {
		return 0, fmt.Errorf("failed to find vulnerability: %w", err)
	}

	// Update existing catalog row when non-empty fresher fields are supplied.
	// Scoped callers pass empty title/desc and score 0, leaving len(updates) == 1
	// so no update occurs and private findings never leak into the shared catalog.
	updates := map[string]interface{}{
		"updated_at": time.Now(),
	}
	if title != "" && vuln.Title != title {
		updates["title"] = title
	}
	if desc != "" && vuln.Description != desc {
		updates["description"] = desc
	}
	if score > 0 && vuln.RiskScore != score {
		updates["risk_score"] = score
	}

	if len(updates) > 1 { // More than just updated_at
		if err := r.db.Model(&vuln).Updates(updates).Error; err != nil {
			return 0, fmt.Errorf("failed to update vulnerability: %w", err)
		}
	}

	return vuln.ID, nil
}

// GetHostWithRelations retrieves a host with ports and vulnerabilities using explicit JOINs
func (r *HostRepository) GetHostWithRelations(ip string) (*HostWithRelations, error) {
	return r.GetHostWithRelationsScoped(scope.Global(), ip)
}

// GetHostWithRelationsScoped never searches outside the supplied scope.
func (r *HostRepository) GetHostWithRelationsScoped(resourceScope scope.ResourceScope, ip string) (*HostWithRelations, error) {
	if r.db == nil {
		return nil, fmt.Errorf("database connection not available")
	}

	// First, get the host basic info
	var host models.Host
	err := hostByScopedIP(r.db, resourceScope, ip).
		Select("id, owner_subject_id, h_id, os, os_version, ip, hostname, agent_id, software_inventory, system_fingerprint, agent_metadata, created_at, updated_at, deleted_at").
		First(&host).Error
	if err != nil {
		return nil, fmt.Errorf("host not found: %w", err)
	}

	result := &HostWithRelations{
		Host:            host,
		Ports:           []PortRelation{},
		Vulnerabilities: []VulnerabilityRelation{},
	}

	// Get ports with source attribution
	portQuery := `
		SELECT 
			p.id, p.number, p.protocol, COALESCE(NULLIF(hp.state, ''), 'unknown'), p.created_at, p.updated_at, p.deleted_at,
			hp.source, hp.source_version, hp.first_seen, hp.last_seen, hp.status, hp.notes,
			COALESCE(hp.service_name, ''), COALESCE(hp.service_product, ''), COALESCE(hp.service_version, ''), COALESCE(hp.service_extrainfo, '')
		FROM host_ports hp
		JOIN ports p ON hp.port_id = p.id
		WHERE hp.host_id = ? AND hp.status = 'active' AND p.deleted_at IS NULL
		ORDER BY p.number, p.protocol, hp.source
	`

	portRows, err := r.db.Raw(portQuery, host.ID).Rows()
	if err != nil {
		return nil, fmt.Errorf("failed to query ports: %w", err)
	}
	defer portRows.Close()

	portMap := make(map[uint]*PortRelation)
	for portRows.Next() {
		var port models.Port
		var pr PortRelation
		var firstSeen, lastSeen sql.NullTime

		err := portRows.Scan(
			&port.ID, &port.Number, &port.Protocol, &port.State,
			&port.CreatedAt, &port.UpdatedAt, &port.DeletedAt,
			&pr.Source, &pr.SourceVersion, &firstSeen, &lastSeen,
			&pr.Status, &pr.Notes,
			&pr.ServiceName, &pr.ServiceProduct, &pr.ServiceVersion, &pr.ServiceExtraInfo,
		)
		if err != nil {
			slog.Warn("Error scanning port row", "error", err)
			continue
		}

		if firstSeen.Valid {
			pr.FirstSeen = firstSeen.Time
		}
		if lastSeen.Valid {
			pr.LastSeen = lastSeen.Time
		}

		pr.Port = port

		// Deduplicate ports (same port can have multiple sources, e.g. naabu + nmap).
		// Keep the most recent observation, while preserving non-empty service
		// identification from whichever source detected it.
		existing, exists := portMap[port.ID]
		if !exists {
			portMap[port.ID] = &pr
			continue
		}
		prHasSvc := pr.ServiceName != "" || pr.ServiceProduct != "" || pr.ServiceVersion != "" || pr.ServiceExtraInfo != ""
		exHasSvc := existing.ServiceName != "" || existing.ServiceProduct != "" || existing.ServiceVersion != "" || existing.ServiceExtraInfo != ""
		if pr.LastSeen.After(existing.LastSeen) {
			if !prHasSvc && exHasSvc {
				pr.ServiceName = existing.ServiceName
				pr.ServiceProduct = existing.ServiceProduct
				pr.ServiceVersion = existing.ServiceVersion
				pr.ServiceExtraInfo = existing.ServiceExtraInfo
			}
			portMap[port.ID] = &pr
		} else if !exHasSvc && prHasSvc {
			existing.ServiceName = pr.ServiceName
			existing.ServiceProduct = pr.ServiceProduct
			existing.ServiceVersion = pr.ServiceVersion
			existing.ServiceExtraInfo = pr.ServiceExtraInfo
		}
	}

	// Convert map to slice
	for _, pr := range portMap {
		result.Ports = append(result.Ports, *pr)
	}

	result.Vulnerabilities, err = r.getVulnerabilityRelations(host.ID)
	if err != nil {
		return nil, err
	}

	return result, nil
}

// GetAllHostsWithRelations retrieves all hosts with their ports and vulnerabilities
func (r *HostRepository) GetAllHostsWithRelations() ([]HostWithRelations, error) {
	return r.GetAllHostsWithRelationsScoped(scope.Global())
}

// GetAllHostsWithRelationsScoped lists only hosts in the supplied scope.
func (r *HostRepository) GetAllHostsWithRelationsScoped(resourceScope scope.ResourceScope) ([]HostWithRelations, error) {
	if r.db == nil {
		return nil, fmt.Errorf("database connection not available")
	}

	// Get all hosts
	var hosts []models.Host
	err := r.db.Select("id, owner_subject_id, h_id, os, os_version, ip, hostname, agent_id, software_inventory, system_fingerprint, agent_metadata, created_at, updated_at, deleted_at").
		Where("owner_subject_id = ?", resourceScope.OwnerSubjectID).
		Find(&hosts).Error
	if err != nil {
		return nil, fmt.Errorf("failed to query hosts: %w", err)
	}

	results := make([]HostWithRelations, 0, len(hosts))
	for _, host := range hosts {
		hostWithRelations, err := r.GetHostWithRelationsScoped(resourceScope, host.IP)
		if err != nil {
			return nil, fmt.Errorf("failed to get relations for host: %w", err)
		}
		results = append(results, *hostWithRelations)
	}

	return results, nil
}
