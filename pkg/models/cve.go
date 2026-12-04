package models

import (
	"fmt"
	"regexp"
)

var cveIDPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

func ValidateCVEID(id string) error {
	if !cveIDPattern.MatchString(id) {
		return fmt.Errorf("invalid CVE ID %q", id)
	}
	return nil
}

// CVE contains the CVE Record Format fields used for Go vulnerability details.
// See https://github.com/CVEProject/cve-schema.
type CVE struct {
	CVEMetadata CVEMetadata   `json:"cveMetadata"`
	Containers  CVEContainers `json:"containers"`
}

type CVEMetadata struct {
	CVEID string `json:"cveId"`
	State string `json:"state"`
}

type CVEContainers struct {
	CNA CVEContainer   `json:"cna"`
	ADP []CVEContainer `json:"adp,omitempty"`
}

type CVEContainer struct {
	Affected   []CVEAffected  `json:"affected,omitempty"`
	Metrics    []CVEMetric    `json:"metrics,omitempty"`
	References []CVEReference `json:"references,omitempty"`
}

type CVEReference struct {
	URL string `json:"url"`
}

type CVEAffected struct {
	CollectionURL string       `json:"collectionURL,omitempty"`
	PackageName   string       `json:"packageName,omitempty"`
	PackageURL    string       `json:"packageURL,omitempty"`
	DefaultStatus string       `json:"defaultStatus,omitempty"`
	Versions      []CVEVersion `json:"versions,omitempty"`
}

type CVEVersion struct {
	Version         string             `json:"version"`
	Status          string             `json:"status"`
	VersionType     string             `json:"versionType,omitempty"`
	LessThan        string             `json:"lessThan,omitempty"`
	LessThanOrEqual string             `json:"lessThanOrEqual,omitempty"`
	Changes         []CVEVersionChange `json:"changes,omitempty"`
}

type CVEVersionChange struct {
	At     string `json:"at"`
	Status string `json:"status"`
}

type CVEMetric struct {
	CVSSV2  *CVECVSS `json:"cvssV2_0,omitempty"`
	CVSSV30 *CVECVSS `json:"cvssV3_0,omitempty"`
	CVSSV31 *CVECVSS `json:"cvssV3_1,omitempty"`
	CVSSV40 *CVECVSS `json:"cvssV4_0,omitempty"`
}

type CVECVSS struct {
	VectorString string `json:"vectorString"`
}
