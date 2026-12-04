package models

import (
	"fmt"
	"iter"
)

type ManifestInfo struct {
	Path          string
	WorkspacePath string
}

type Module struct {
	Name    string
	Version string
}

type VulnerabilitySummary struct {
	MaxSeverity     string
	MaxFixedVersion string
}

type Vulnerability struct {
	ID      string
	Aliases []string
	VulnerabilitySummary
}

type ModuleVulnerabilities struct {
	Module
	Vulnerabilities []*Vulnerability
	Summary         VulnerabilitySummary
}

func (m ModuleVulnerabilities) IterateAliases() iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, vuln := range m.Vulnerabilities {
			for _, alias := range vuln.Aliases {
				if !yield(alias) {
					return
				}
			}
		}
	}
}

func (m ModuleVulnerabilities) GetAliases() []string {
	aliases := []string{}
	for _, vuln := range m.Vulnerabilities {
		for _, alias := range vuln.Aliases {
			aliases = append(aliases, alias)
		}
	}
	return aliases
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
