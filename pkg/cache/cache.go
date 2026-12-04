package cache

import (
	"slices"

	"github.com/bgriddaluru/gocve/pkg/models"
)

type Cache struct {
	modVuln    map[string]models.ModuleVulnerabilities
	vulnDetail map[string]models.OSV
}

func NewCache() *Cache {
	return &Cache{
		modVuln:    make(map[string]models.ModuleVulnerabilities),
		vulnDetail: make(map[string]models.OSV),
	}
}

func (c *Cache) GetVulnerability(id string) (models.OSV, bool) {
	vuln, ok := c.vulnDetail[id]
	return vuln, ok
}

func (c *Cache) SetVulnerability(id string, vuln models.OSV) {
	c.vulnDetail[id] = vuln
}

func (c *Cache) GetModuleVulnerabilities(module string) (models.ModuleVulnerabilities, bool) {
	modVuln, ok := c.modVuln[module]
	modVuln.Vulnerabilities = slices.Clone(modVuln.Vulnerabilities)
	for i := range modVuln.Vulnerabilities {
		modVuln.Vulnerabilities[i].Aliases = slices.Clone(modVuln.Vulnerabilities[i].Aliases)
	}
	return modVuln, ok
}

func (c *Cache) SetModuleVulnerabilities(module string, modVuln models.ModuleVulnerabilities) {
	modVuln.Vulnerabilities = slices.Clone(modVuln.Vulnerabilities)
	for i := range modVuln.Vulnerabilities {
		modVuln.Vulnerabilities[i].Aliases = slices.Clone(modVuln.Vulnerabilities[i].Aliases)
	}
	c.modVuln[module] = modVuln
}
