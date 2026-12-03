package remediate

import (
	"fmt"
	"slices"
	"strings"

	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/utils/logger"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

type remediationSelection struct {
	vulns     map[string]bool
	skipVulns map[string]bool
	modules   map[string]string
	matched   map[string]bool
}

func newRemediationSelection(config models.Config) (*remediationSelection, error) {
	s := &remediationSelection{
		vulns: make(map[string]bool), skipVulns: make(map[string]bool),
		modules: make(map[string]string), matched: make(map[string]bool),
	}
	for _, list := range []struct {
		name   string
		values []string
		target map[string]bool
	}{
		{"vulns", config.Vulns, s.vulns},
		{"skip-vulns", config.SkipVulns, s.skipVulns},
	} {
		for _, value := range list.values {
			id := strings.ToUpper(strings.TrimSpace(value))
			if id == "" || strings.ContainsAny(id, " \t\r\n") {
				return nil, fmt.Errorf("--%s contains an empty or invalid vulnerability ID %q", list.name, value)
			}
			list.target[id] = false
		}
	}
	for id := range s.vulns {
		if _, skip := s.skipVulns[id]; skip {
			return nil, fmt.Errorf("vulnerability %s appears in both --vulns and --skip-vulns", id)
		}
	}
	for _, value := range config.Modules {
		path, version, hasVersion := strings.Cut(strings.TrimSpace(value), "@")
		if err := module.CheckPath(path); err != nil {
			return nil, fmt.Errorf("invalid --modules entry %q: %w", value, err)
		}
		if hasVersion {
			if version == "" || module.CanonicalVersion(version) != version {
				return nil, fmt.Errorf("invalid --modules version in %q: use a canonical Go version such as v1.2.3", value)
			}
			if err := module.Check(path, version); err != nil {
				return nil, fmt.Errorf("invalid --modules entry %q: %w", value, err)
			}
		}
		if previous, exists := s.modules[path]; exists && previous != version {
			return nil, fmt.Errorf("conflicting --modules entries for %s", path)
		}
		s.modules[path] = version
	}
	return s, nil
}

func (s *remediationSelection) active() bool {
	return len(s.vulns)+len(s.skipVulns)+len(s.modules) > 0
}

func (s *remediationSelection) skipReason(finding models.Finding) (string, error) {
	included := len(s.vulns) == 0
	excluded := false
	for _, id := range append([]string{finding.VulnerabilityID}, finding.Aliases...) {
		id = strings.ToUpper(id)
		if _, exists := s.vulns[id]; exists {
			s.vulns[id] = true
			included = true
		}
		if _, exists := s.skipVulns[id]; exists {
			excluded = true
		}
	}
	_, moduleSelected := s.modules[finding.Package]
	if moduleSelected {
		s.matched[finding.Package] = true
	}
	if included && excluded && len(s.vulns) > 0 {
		return "", fmt.Errorf("vulnerability %s is both selected and skipped through its IDs or aliases", finding.VulnerabilityID)
	}
	switch {
	case excluded:
		return "excluded_vulnerability", nil
	case !included:
		return "vulnerability_not_selected", nil
	case len(s.modules) > 0 && !moduleSelected:
		return "module_not_selected", nil
	default:
		return "", nil
	}
}

func (s *remediationSelection) logUnmatched(log *logger.Logger) {
	var unmatched []string
	for id, matched := range s.vulns {
		if !matched {
			unmatched = append(unmatched, id)
		}
	}
	slices.Sort(unmatched)
	for _, id := range unmatched {
		log.Info("Requested vulnerability has no matching scan findings:", id)
	}
	unmatched = nil
	for path := range s.modules {
		if !s.matched[path] {
			unmatched = append(unmatched, path)
		}
	}
	slices.Sort(unmatched)
	for _, path := range unmatched {
		log.Info("Requested dependency module has no matching scan findings:", path)
	}
}

type packageUpgrade struct {
	path     string
	version  string
	findings []models.Finding
}

func (r *Remediator) planUpgrades(modulePath string, findings []models.Finding, selection *remediationSelection, result *models.RemediationResult) ([]packageUpgrade, error) {
	var upgrades []packageUpgrade
	indices := make(map[string]int)
	for _, finding := range findings {
		reason, err := selection.skipReason(finding)
		if err != nil {
			return nil, err
		}
		if reason == "" {
			reason, _ = r.skipVulnerability(finding)
		} else {
			r.logger.Info("Skipping vulnerability:", finding.VulnerabilityID, "Reason:", reason)
		}
		if reason != "" {
			result.AddSkipped(modulePath, finding, reason)
			continue
		}
		if !semver.IsValid(finding.FixedVersion) {
			return nil, fmt.Errorf("invalid fixed version %q for %s", finding.FixedVersion, finding.Package)
		}
		index, exists := indices[finding.Package]
		if !exists {
			index = len(upgrades)
			indices[finding.Package] = index
			upgrades = append(upgrades, packageUpgrade{path: finding.Package, version: finding.FixedVersion})
		}
		upgrade := &upgrades[index]
		if semver.Compare(finding.FixedVersion, upgrade.version) > 0 {
			upgrade.version = finding.FixedVersion
		}
		upgrade.findings = append(upgrade.findings, finding)
	}
	for i := range upgrades {
		upgrade := &upgrades[i]
		if target := selection.modules[upgrade.path]; target != "" {
			if semver.Compare(target, upgrade.version) < 0 {
				return nil, fmt.Errorf("requested version %s for %s is below the selected findings' reported fixed version %s", target, upgrade.path, upgrade.version)
			}
			for _, finding := range upgrade.findings {
				if !semver.IsValid(finding.InstalledVersion) || semver.Compare(target, finding.InstalledVersion) <= 0 {
					return nil, fmt.Errorf("requested version %s for %s must be newer than installed version %s", target, upgrade.path, finding.InstalledVersion)
				}
			}
			upgrade.version = target
		}
	}
	return upgrades, nil
}
