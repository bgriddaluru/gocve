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
		vulnDetailClient:    vulndetail.New(config, logger),
		cache:               cache,
		logger:              logger,
	}
}

func (a *Advisory) GetVulnerability(ctx context.Context, id string) (models.OSV, error) {
	if id == "" {
		return models.OSV{}, fmt.Errorf("vulnerability ID cannot be empty")
	}
	if vuln, ok := a.cache.GetVulnerability(id); ok {
		return vuln, nil
	}
	vuln, err := a.vulnDetailClient.GetVulnerability(ctx, id)
	if err != nil {
		return models.OSV{}, err
	}
	a.cache.SetVulnerability(id, vuln)
	return vuln, nil
}

func (a *Advisory) DiscoverVulnerabilities(ctx context.Context, modules []models.Module) ([]*models.ModuleVulnerabilities, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var modVulns []*models.ModuleVulnerabilities
	var uncachedModules []models.Module
	for _, mod := range modules {
		key := fmt.Sprintf("%s@%s", mod.Name, mod.Version)
		if cached, ok := a.cache.GetModuleVulnerabilities(key); ok {
			modVulns = append(modVulns, &cached)
		} else {
			uncachedModules = append(uncachedModules, mod)
		}
	}

	if len(uncachedModules) > 0 {
		discovered, err := a.vulnDiscoveryClient.DiscoverVulnerabilities(ctx, uncachedModules)
		if err != nil {
			return nil, err
		}
		if err := a.EnrichWithAliases(ctx, discovered); err != nil {
			return nil, err
		}
		if err := a.EnrichWithFixedVersionAndSeverity(ctx, discovered); err != nil {
			return nil, err
		}

		enriched := make(map[models.Module]*models.ModuleVulnerabilities, len(discovered))
		for _, mod := range discovered {
			enriched[mod.Module] = mod
		}
		for _, mod := range uncachedModules {
			if strings.TrimSpace(mod.Name) == "" || strings.TrimSpace(mod.Version) == "" {
				continue
			}
			result, ok := enriched[mod]
			if !ok {
				// Discovery omits modules with no vulnerabilities.
				result = &models.ModuleVulnerabilities{Module: mod}
			}
			key := fmt.Sprintf("%s@%s", mod.Name, mod.Version)
			a.cache.SetModuleVulnerabilities(key, *result)
		}
		modVulns = append(modVulns, discovered...)
	}

	filtered := a.FilterVulnerabilities(modVulns)

	if a.config.Debug {
		for _, mv := range modVulns {
			for _, vulnSummary := range mv.Vulnerabilities {
				a.logger.Debug("CVE:", vulnSummary.ID, "Severity:", mv.Summary.MaxSeverity, "Module:", mv.Name, "Installed Version:", mv.Version, "Fixed Version:", mv.Summary.MaxFixedVersion, "Aliases:", vulnSummary.Aliases)
			}
		}
		a.logger.Debug("-----------------------------")
	}

	return filtered, nil
}

func (a *Advisory) FilterVulnerabilities(modVulns []*models.ModuleVulnerabilities) []*models.ModuleVulnerabilities {
	var filtered []*models.ModuleVulnerabilities
	for _, mod := range modVulns {
		if a.config.IgnoreUnfixed && mod.Summary.MaxFixedVersion == "" {
			continue
		}
		if a.config.IgnoreUnknownSeverity && mod.Summary.MaxSeverity == "UNKNOWN" {
			continue
		}
		var vulns []models.Vulnerability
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
func (a *Advisory) EnrichWithAliases(ctx context.Context, modVulns []*models.ModuleVulnerabilities) error {
	// Add aliases for each vulnerability
	for _, mod := range modVulns {
		for i := range mod.Vulnerabilities {
			vulnDetail := &mod.Vulnerabilities[i]
			record, err := a.GetVulnerability(ctx, vulnDetail.ID)
			if err != nil {
				return fmt.Errorf("get vulnerability: %w", err)
			}
			vulnDetail.Aliases = append(vulnDetail.Aliases, record.Aliases...)
		}
		mod.Vulnerabilities = deduplicateVulnerabilities(mod.Vulnerabilities)
	}

	return nil
}

// TODO: Handle when multiple CVE IDs are associated with single GO vulnerability

// Enrich with fixed version and severity for each vulnerability. This is combined result from all the vulnerabilities associated with the module. Highest severity and latest fixed version are recorded.
func (a *Advisory) EnrichWithFixedVersionAndSeverity(ctx context.Context, modVulns []*models.ModuleVulnerabilities) (err error) {
	// Enrich vulnerability summary details
	for _, mod := range modVulns {
		for i := range mod.Vulnerabilities {
			severityStr, fixedVersion := "UNKNOWN", ""
			vuln := &mod.Vulnerabilities[i]
			goVulnID, cveVulnID, ghsaVulnID := findVulnerabilityIDs(vuln.ID, vuln.Aliases)
			var cveVulnDetail, goVulnDetail, ghsaVulnDetail models.OSV
			if cveVulnID != "" {
				// Prefer CVE ID over other IDs for the vulnerability
				vuln.ID = cveVulnID
				var err error
				if cveVulnDetail, err = a.GetVulnerability(ctx, cveVulnID); err != nil {
					return fmt.Errorf("get vulnerability: %w", err)
				}
			}

			if goVulnID != "" {
				if goVulnDetail, err = a.GetVulnerability(ctx, goVulnID); err != nil {
					return fmt.Errorf("get vulnerability: %w", err)
				}
				// Find fixed version from Go vulnerability details
				if fixedVersion, err = fixedversion.Find(goVulnDetail.Affected, mod.Name, mod.Version); err != nil {
					return fmt.Errorf("find fixed version for %s@%s: %w", mod.Name, mod.Version, err)
				}
			} else if ghsaVulnID != "" {
				if ghsaVulnDetail, err = a.GetVulnerability(ctx, ghsaVulnID); err != nil {
					return fmt.Errorf("get vulnerability: %w", err)
				}
				if fixedVersion, err = fixedversion.Find(ghsaVulnDetail.Affected, mod.Name, mod.Version); err != nil {
					return fmt.Errorf("find fixed version for %s@%s: %w", mod.Name, mod.Version, err)
				}
			}

			// Caluclate severity for the vulnerability
			if severityStr, err = severity.CalculateSeverity(cveVulnDetail.Severity); err != nil {
				return fmt.Errorf("calculate severity score: %w", err)
			}

			if fixedVersion != "" && !strings.HasPrefix(fixedVersion, "v") {
				fixedVersion = "v" + fixedVersion
			}

			// Update the maximum fixed version and severity for the vulnerability
			vuln.MaxFixedVersion = max(vuln.MaxFixedVersion, fixedVersion)
			vuln.MaxSeverity = severity.GetHighestSeverity(vuln.MaxSeverity, severityStr)

			// Update the maximum fixed version and severity for the module summary as well
			mod.Summary.MaxFixedVersion = max(mod.Summary.MaxFixedVersion, fixedVersion)
			mod.Summary.MaxSeverity = severity.GetHighestSeverity(mod.Summary.MaxSeverity, severityStr)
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

func deduplicateVulnerabilities(vulns []models.Vulnerability) []models.Vulnerability {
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

	// Union-Find to group IDs by alias
	for _, vuln := range vulns {
		for _, alias := range vuln.Aliases {
			union(vuln.ID, alias)
		}
	}

	var dedupedVulns []models.Vulnerability
	seen := make(map[string]int)
	for _, vuln := range vulns {
		p := find(vuln.ID)
		index, ok := seen[p]
		if !ok {
			seen[p] = len(dedupedVulns)
			dedupedVulns = append(dedupedVulns, models.Vulnerability{
				ID:      vuln.ID,
				Aliases: vuln.Aliases,
			})
		} else {
			existing := &dedupedVulns[index]
			for _, alias := range vuln.Aliases {
				if !slices.Contains(existing.Aliases, alias) {
					existing.Aliases = append(existing.Aliases, alias)
				}
			}
		}
	}

	return dedupedVulns
}
