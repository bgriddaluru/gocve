package models

import (
	"encoding/json"
)

// Reference:https://ossf.github.io/osv-schema/

// OSV represents an Open Source Vulnerability record returned by GET /v1/vulns/{id}.
// See https://ossf.github.io/osv-schema/ for field semantics and validation rules.
type OSV struct {
	SchemaVersion string            `json:"schema_version,omitempty"`
	ID            string            `json:"id"`
	Aliases       []string          `json:"aliases,omitempty"`
	Severity      []Severity        `json:"severity,omitempty"`
	Affected      []AffectedPackage `json:"affected,omitempty"`
}

type Severity struct {
	Type   string `json:"type"`
	Score  string `json:"score"`
	Source string `json:"source,omitempty"`
}

type AffectedPackage struct {
	Package           *VulnerabilityPackage      `json:"package,omitempty"`
	Severity          []Severity                 `json:"severity,omitempty"`
	Ranges            []AffectedRange            `json:"ranges,omitempty"`
	Versions          []string                   `json:"versions,omitempty"`
	EcosystemSpecific map[string]json.RawMessage `json:"ecosystem_specific,omitempty"`
}

// VulnerabilityPackage is the OSV package identity, separate from a dependency's version.
type VulnerabilityPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	PURL      string `json:"purl,omitempty"`
}

type AffectedRange struct {
	Type             string                     `json:"type"`
	Repo             string                     `json:"repo,omitempty"`
	Events           []RangeEvent               `json:"events"`
	DatabaseSpecific map[string]json.RawMessage `json:"database_specific,omitempty"`
}

// RangeEvent contains one boundary: introduced, fixed, last_affected, or limit.
type RangeEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}
