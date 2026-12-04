package advisory

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/bgriddaluru/gocve/pkg/advisory/osvutils/fixedversion"
	"github.com/bgriddaluru/gocve/pkg/advisory/osvutils/severity"
	"github.com/bgriddaluru/gocve/pkg/advisory/vulndetail"
	"github.com/bgriddaluru/gocve/pkg/advisory/vulndiscovery"
	"github.com/bgriddaluru/gocve/pkg/cache"
	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/utils/logger"
)

type Advisory struct {
	config              models.Config
	vulnDiscoveryClient *vulndiscovery.VulnerabilityDiscovery
	vulnDetailClient    *vulndetail.VulnerabilityDetail
	cache               *cache.Cache
	logger              *logger.Logger
}

func New(_ string, cache *cache.Cache, logger *logger.Logger, config models.Config) *Advisory {

	return &Advisory{
		config:              config,
		vulnDiscoveryClient: vulndiscovery.New(config, logger),
		vulnDetailClient:    vulndetail.New(config, cache, logger),
		cache:               cache,
		logger:              logger,
	}
}

func (a *Advisory) DiscoverVulnerabilities(ctx context.Context, modules []models.Module) ([]*models.ModuleVulnerabilities, error) {
	// Base query for vulnerabilities
	modVulns, err := a.vulnDiscoveryClient.DiscoverVulnerabilities(ctx, modules)
	if err != nil {
		return nil, err
	}

	err = a.EnrichWithVulnerabilityAliases(ctx, modVulns)
	if err != nil {
		return nil, err
	}

	err = a.EnrichWithFixedVersionAndSeverity(ctx, modVulns)
	if err != nil {
		return nil, err
	}

	filtered := a.FilterVulnerabilities(modVulns)
	a.printPackageVulnerabilities(filtered)
	return filtered, err
}

func (a *Advisory) FilterVulnerabilities(modVulns []*models.ModuleVulnerabilities) []*models.ModuleVulnerabilities {
	var filtered []*models.ModuleVulnerabilities
	for _, mod := range modVulns {
		if a.config.IgnoreUnfixed && mod.Assessment.FixedVersion == "" {
			continue
		}
		if a.config.IgnoreUnknownSeverity && mod.Assessment.Severity == "UNKNOWN" {
			continue
		}
		var vulns []*models.Vulnerability
		for _, vuln := range mod.Vulnerabilities {
			vulns = append(vulns, vuln)
		}
		if len(vulns) > 0 {
			mod.Vulnerabilities = vulns
			filtered = append(filtered, mod)
		}
	}
	return filtered
}

// EnrichWithVulnerabilityAliases merges equivalent findings per module version, preferring CVE IDs over Go and GHSA IDs.
func (a *Advisory) EnrichWithVulnerabilityAliases(ctx context.Context, modVulns []*models.ModuleVulnerabilities) error {
	// Add aliases for each vulnerability
	for _, mod := range modVulns {
		for _, vulnDetail := range mod.Vulnerabilities {
			record, err := a.vulnDetailClient.GetVulnerability(ctx, vulnDetail.ID)
			if err != nil {
				return fmt.Errorf("get vulnerability from cache: %w", err)
			}
			vulnDetail.Aliases = append(vulnDetail.Aliases, record.Aliases...)
		}
		mod.Vulnerabilities = deduplicateVulnerabilities(mod.Vulnerabilities)
	}

	return nil
}

func deduplicateVulnerabilities(vulns []*models.Vulnerability) []*models.Vulnerability {
	parent := make(map[string]string)
	var find func(string) string
	find = func(id string) string {
		if _, exists := parent[id]; !exists {
			parent[id] = id
		}
		if parent[id] != id {
			parent[id] = find(parent[id])
		}
		return parent[id]
	}

	union := func(id1, id2 string) {
		pid1 := find(id1)
		pid2 := find(id2)
		if pid1 != pid2 {
			pid := min(pid1, pid2)
			parent[pid2], parent[pid1] = pid, pid
		}
	}

	for _, vuln := range vulns {
		for _, alias := range vuln.Aliases {
			union(vuln.ID, alias)
		}
	}

	var dedupedVulns []*models.Vulnerability
	seen := make(map[string]*models.Vulnerability)
	for _, vuln := range vulns {
		p := find(vuln.ID)
		existing := seen[p]
		if existing == nil {
			seen[p] = &models.Vulnerability{
				ID:      vuln.ID,
				Aliases: vuln.Aliases,
			}
			dedupedVulns = append(dedupedVulns, seen[p])
		} else {
			for _, alias := range vuln.Aliases {
				if !slices.Contains(existing.Aliases, alias) {
					existing.Aliases = append(existing.Aliases, alias)
				}
			}
		}
	}

	return dedupedVulns
}

// TODO: Handle when multiple CVE IDs are associated with single GO vulnerability

// Enrich with fixed version and severity for each vulnerability. This is combined result from all the vulnerabilities associated with the module. Highest severity and latest fixed version are recorded.
func (a *Advisory) EnrichWithFixedVersionAndSeverity(ctx context.Context, modVulns []*models.ModuleVulnerabilities) error {
	// Enrich package summary details
	for _, mod := range modVulns {
		for _, vuln := range mod.Vulnerabilities {
			goVulnID, cveVulnID, ghsaVulnID := findVulnerabilityIDs(vuln.ID, vuln.Aliases)

			if cveVulnID == "" {
				vuln.Severity, mod.Assessment.Severity = "UNKNOWN", "UNKNOWN"
				// Skip filling the fixed version if there is no associated CVE ID for GO and GHSA vulnerabilities
				continue
			}
			// Prefer CVE ID over other IDs for the vulnerability
			vuln.ID = cveVulnID
			cveVulnDetail, err := a.vulnDetailClient.GetVulnerability(ctx, cveVulnID)
			if err != nil {
				return fmt.Errorf("get vulnerability from cache: %w", err)
			}
			var fixedVersion string
			if goVulnID != "" {
				goVulnDetail, err := a.vulnDetailClient.GetVulnerability(ctx, goVulnID)
				if err != nil {
					return fmt.Errorf("get vulnerability from cache: %w", err)
				}
				// Find fixed version from Go vulnerability details
				fixedVersion, err = fixedversion.Find(goVulnDetail.Affected, mod.Name, mod.Version)
				if err != nil {
					return fmt.Errorf("find fixed version for %s@%s: %w", mod.Name, mod.Version, err)
				}
			} else if ghsaVulnID != "" {
				ghsaVulnDetail, err := a.vulnDetailClient.GetVulnerability(ctx, ghsaVulnID)
				if err != nil {
					return fmt.Errorf("get vulnerability from cache: %w", err)
				}
				fixedVersion, err = fixedversion.Find(ghsaVulnDetail.Affected, mod.Name, mod.Version)
				if err != nil {
					return fmt.Errorf("find fixed version for %s@%s: %w", mod.Name, mod.Version, err)
				}
			}

			// Caluclate severity for the vulnerability
			severityStr, err := severity.CalculateSeverity(cveVulnDetail.Severity)
			if err != nil {
				return fmt.Errorf("calculate severity score: %w", err)
			}

			if fixedVersion != "" && !strings.HasPrefix(fixedVersion, "v") {
				fixedVersion = "v" + fixedVersion
			}

			if vuln.FixedVersion == "" || fixedVersion > vuln.FixedVersion {
				vuln.FixedVersion = fixedVersion
			}

			if mod.Assessment.FixedVersion == "" || fixedVersion > mod.Assessment.FixedVersion {
				mod.Assessment.FixedVersion = fixedVersion
			}

			mod.Assessment.Severity = severity.GetHighestSeverity(mod.Assessment.Severity, severityStr)
			vuln.Severity = severity.GetHighestSeverity(vuln.Severity, severityStr)
		}
	}
	return nil
}

func findVulnerabilityIDs(vulnID string, aliases []string) (goID, cveID, ghsaID string) {
	for _, id := range append([]string{vulnID}, aliases...) {
		if cveID == "" && strings.HasPrefix(id, "CVE-") {
			cveID = id
		} else if goID == "" && strings.HasPrefix(id, "GO-") {
			goID = id
		} else if ghsaID == "" && strings.HasPrefix(id, "GHSA-") {
			ghsaID = id
		}
		if goID != "" && cveID != "" && ghsaID != "" {
			break
		}
	}
	return goID, cveID, ghsaID
}

func (a *Advisory) printPackageVulnerabilities(modVulns []*models.ModuleVulnerabilities) {
	for _, mv := range modVulns {
		for _, vulnSummary := range mv.Vulnerabilities {
			a.logger.Debug("CVE:", vulnSummary.ID, "Severity:", mv.Assessment.Severity, "Module:", mv.Name, "Installed Version:", mv.Version, "Fixed Version:", mv.Assessment.FixedVersion, "Aliases:", vulnSummary.Aliases)
		}
	}
	a.logger.Debug("-----------------------------")
}
