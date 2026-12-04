package models

import "fmt"

type ManifestInfo struct {
	Path          string
	WorkspacePath string
}

type Module struct {
	Name    string
	Version string
}

type VulnerabilityAssessment struct {
	Severity     string
	FixedVersion string
}

type Vulnerability struct {
	ID      string
	Aliases []string
	VulnerabilityAssessment
}

type ModuleVulnerabilities struct {
	Module
	Vulnerabilities []*Vulnerability
	Assessment      VulnerabilityAssessment
}

type ModuleVulnerabilitiesMap map[string]*ModuleVulnerabilities

func (m ModuleVulnerabilitiesMap) Insert(moduleName, version, vulnID string) {
	if vulnID == "" {
		return
	}
	key := fmt.Sprintf("%s@%s", moduleName, version)
	if _, ok := m[key]; !ok {
		m[key] = &ModuleVulnerabilities{
			Module: Module{
				Name:    moduleName,
				Version: version,
			},
			Vulnerabilities: make([]*Vulnerability, 0),
		}
	}
	vulnEntry := m[key]
	vulnEntry.Vulnerabilities = append(vulnEntry.Vulnerabilities, &Vulnerability{
		ID:      vulnID,
		Aliases: []string{vulnID},
	})
}

func (m ModuleVulnerabilitiesMap) ToList() []*ModuleVulnerabilities {
	list := make([]*ModuleVulnerabilities, 0, len(m))
	for _, v := range m {
		list = append(list, v)
	}
	return list
}
