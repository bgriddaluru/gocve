package scan

import (
	"context"
	"fmt"
	"sort"

	"github.com/bgriddaluru/gocve/pkg/advisory"
	"github.com/bgriddaluru/gocve/pkg/cache"
	"github.com/bgriddaluru/gocve/pkg/formatter/table"
	"github.com/bgriddaluru/gocve/pkg/gomanifest"
	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/utils/logger"
)

type Scanner struct {
	advisory interface {
		QueryVulnerabilities(context.Context, []models.Module) ([]*models.ModuleVulnerabilities, error)
	}
	cache  *cache.Cache
	logger *logger.Logger
	config models.Config
}

func NewScanner(config models.Config) *Scanner {
	cache := cache.NewCache()
	logger := logger.NewLogger(config.Debug)
	return &Scanner{
		advisory: advisory.New("osv", cache, logger, config),
		cache:    cache,
		logger:   logger,
		config:   config,
	}
}

func (s *Scanner) Scan(ctx context.Context) (result models.ScanResult, err error) {
	result = models.NewScanResult()
	defer func() {
		result.Completed = err == nil
		sort.Slice(result.ModuleResults, func(i, j int) bool { return result.ModuleResults[i].Path < result.ModuleResults[j].Path })
	}()
	if err := ctx.Err(); err != nil {
		result.AddError("scan", "", "", err)
		return result, err
	}

	moduleClient := gomanifest.New(s.logger)
	manifestList, err := moduleClient.GetManifests(ctx, s.config.Path, s.config.SkipDirs)
	if err != nil {
		s.logger.Error("Failed to discover module manifest:", err)
		result.AddError("discover", "", "", err)
		return result, err
	}

	for _, manifest := range manifestList {
		s.logger.Debug("Module Path:", manifest.Path)
		vulns, err := s.ScanModule(ctx, manifest.Path)
		if err != nil {
			result.AddError("scan", manifest.Path, "", err)
			return result, err
		}
		result.ModuleResults = append(result.ModuleResults, models.NewModuleScanResult(manifest.Path, vulns))
	}

	if err := ctx.Err(); err != nil {
		result.AddError("scan", "", "", err)
		return result, err
	}
	return result, nil
}

func (s *Scanner) ScanModule(ctx context.Context, manifestPath string) ([]*models.ModuleVulnerabilities, error) {
	s.logger.Info("Scanning Module for vulnerabilities:", manifestPath)
	moduleClient := gomanifest.New(s.logger)
	depModules, err := moduleClient.GetModulesFromManifest(manifestPath)
	if err != nil {
		s.logger.Error("Failed to get dependent modules for manifest:", manifestPath, err)
		return nil, err
	}
	// Query vulnerabilities for the packages
	vulns, err := s.advisory.QueryVulnerabilities(ctx, depModules)
	if err != nil {
		return nil, fmt.Errorf("query vulnerabilities for module %s: %w", manifestPath, err)
	}
	// s.filterVulnerabilities(vulns)
	if len(vulns) != 0 {
		table.PrintPackageVulnerabilities(vulns)
	} else {
		s.logger.Info("\t No vulnerabilities found in module:", manifestPath)
	}
	s.logger.Debug("-----------------------------")
	return vulns, nil
}
