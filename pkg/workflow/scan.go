package workflow

import (
	"context"
	"fmt"

	"github.com/bgriddaluru/gocve/pkg/formatter/table"
	"github.com/bgriddaluru/gocve/pkg/gomanifest"
	"github.com/bgriddaluru/gocve/pkg/models"
)

func (s *Workflow) Scan(ctx context.Context) (err error) {

	if err := ctx.Err(); err != nil {
		return err
	}

	moduleClient := gomanifest.New(s.logger)
	manifestList, err := moduleClient.GetManifests(ctx, s.config.Path, s.config.SkipDirs)
	if err != nil {
		s.logger.Error("Failed to discover module manifest:", err)
		return err
	}

	for _, manifest := range manifestList {
		s.logger.Debug("Module Path:", manifest.Path)
		if _, err := s.ScanModule(ctx, manifest.Path); err != nil {
			return err
		}
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

// TODO: Filter vulnerabilities
func (s *Workflow) ScanModule(ctx context.Context, manifestPath string) ([]*models.ModuleVulnerabilities, error) {
	s.logger.Info("Scanning Module for vulnerabilities:", manifestPath)
	moduleClient := gomanifest.New(s.logger)
	depModules, err := moduleClient.GetModulesFromManifest(manifestPath)
	if err != nil {
		s.logger.Error("Failed to get dependent modules for manifest:", manifestPath, err)
		return nil, err
	}
	// Query vulnerabilities for the packages
	vulns, err := s.advisoryClient.DiscoverVulnerabilities(ctx, depModules)
	if err != nil {
		return nil, fmt.Errorf("query vulnerabilities for module %s: %w", manifestPath, err)
	}
	// s.filterVulnerabilities(vulns)
	if len(vulns) != 0 {
		table.PrintPackageVulnerabilities(vulns)
	} else {
		s.logger.Info("\t No vulnerabilities found in module:", manifestPath)
	}

	s.report.AddModuleVulnerabilities(manifestPath, vulns)
	return vulns, nil
}
