package remediate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/bgriddaluru/gocve/pkg/advisory"
	"github.com/bgriddaluru/gocve/pkg/cache"
	"github.com/bgriddaluru/gocve/pkg/gomanifest"
	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/scan"
	"github.com/bgriddaluru/gocve/pkg/utils/logger"
)

type Remediator struct {
	scanner interface {
		ScanModule(context.Context, string) ([]*models.ModuleVulnerabilities, error)
	}
	runGo    func(context.Context, *logger.Logger, string, ...string) ([]byte, error)
	advisory *advisory.Advisory
	cache    *cache.Cache
	logger   *logger.Logger
	config   models.Config
}

func NewRemediator(config models.Config) *Remediator {
	cache := cache.NewCache()
	logger := logger.NewLogger(config.Debug)
	return &Remediator{
		scanner:  scan.NewScanner(config),
		runGo:    runGoCommand,
		advisory: advisory.New("osv", cache, logger, config),
		cache:    cache,
		logger:   logger,
		config:   config,
	}
}

func (r *Remediator) Remediate(ctx context.Context) (result models.RemediationResult, err error) {
	// Result for Json output
	result = models.NewRemediationResult()
	defer func() {
		if len(result.Changes) > 0 {
			err = errors.Join(err, r.updateResolvedVersionInResult(ctx, &result))
		}
		result.Completed = err == nil
	}()
	selection, err := newRemediationSelection(r.config)
	if err != nil {
		result.AddError("selection", "", "", err)
		return result, err
	}
	// Detect module layout and gather packages
	moduleClient := gomanifest.New(r.logger)
	modulesList, err := moduleClient.GetManifests(ctx, r.config.Path, r.config.SkipDirs)
	if err != nil {
		r.logger.Error("Failed to discover module layout:", err)
		result.AddError("discover", "", "", err)
		return result, err
	}
	err = r.remediateVulns(ctx, modulesList, selection, &result)
	if err == nil {
		selection.logUnmatched(r.logger)
	}
	return result, err
}

func (r *Remediator) remediateVulns(ctx context.Context, modulesList []models.ManifestInfo, selection *remediationSelection, result *models.RemediationResult) error {
	for _, mod := range modulesList {
		updated, err := r.remediateVulnsInModule(ctx, mod.Path, selection, result)
		if err != nil {
			return err
		}

		if mod.WorkspacePath != "" && updated {
			if err := r.syncWorkspace(ctx, mod.WorkspacePath); err != nil {
				result.AddError("workspace_sync", mod.WorkspacePath, "", err)
				return err
			}
		}
	}
	return nil
}

func (r *Remediator) remediateVulnsInModule(ctx context.Context, modulePath string, selection *remediationSelection, result *models.RemediationResult) (bool, error) {
	updated := false
	pkgVulns, err := r.scanner.ScanModule(ctx, modulePath)
	if err != nil {
		result.AddError("scan", modulePath, "", err)
		return false, err
	}
	r.logger.Info("Remediating vulnerabilities in module:", modulePath)
	module := models.NewModuleScanResult(modulePath, pkgVulns)

	upgrades, err := r.planUpgrades(modulePath, module.Findings, selection, result)
	if err != nil {
		result.AddError("selection", modulePath, "", err)
		return false, err
	}
	for _, upgrade := range upgrades {
		r.logger.Info("Upgrading dependency:", upgrade.path, "to", upgrade.version)
		if err := r.upgradePackage(ctx, modulePath, upgrade.path, upgrade.version); err != nil {
			result.AddError("upgrade", modulePath, upgrade.path, err)
			return updated, err
		}
		for _, finding := range upgrade.findings {
			finding.FixedVersion = upgrade.version
			result.RecordChange(modulePath, finding)
		}
		updated = true
	}

	if !updated && selection.active() {
		r.logger.Info("No eligible vulnerabilities selected for remediation in module:", modulePath)
		return false, nil
	}
	if err := r.tidyModule(ctx, modulePath); err != nil {
		result.AddError("tidy", modulePath, "", err)
		return updated, err
	}
	return updated, nil
}

func (r *Remediator) skipVulnerability(finding models.Finding) (string, bool) {
	skip := false
	reason := ""
	if finding.FixedVersion == "" {
		skip = true
		reason = "no_fixed_version"
	}
	if r.config.IgnoreUnknownSeverity && strings.ToLower(finding.Severity) == "unknown" {
		skip = true
		reason = "unknown_severity"
	}
	if skip {
		r.logger.Info("Skipping vulnerability:", finding.VulnerabilityID, "Reason:", reason)
	}
	return reason, skip
}

func (r *Remediator) updateResolvedVersionInResult(_ context.Context, result *models.RemediationResult) error {
	packagesList := make(map[string]map[string]string)
	client := gomanifest.New(r.logger)
	var errs []error
	for i := range result.Changes {
		change := &result.Changes[i]
		change.ResolvedVersion = nil
		change.Removed = false

		versions, cached := packagesList[change.Module]
		if !cached {
			packagesList[change.Module] = nil
			pkgs, err := client.GetModulesFromManifest(change.Module)
			if err != nil {
				err = fmt.Errorf("resolve dependency versions in %q: %w", change.Module, err)
				result.AddError("resolve_versions", change.Module, "", err)
				errs = append(errs, err)
				continue
			}
			versions = make(map[string]string, len(pkgs))
			for _, pkg := range pkgs {
				versions[pkg.Name] = pkg.Version
			}
			packagesList[change.Module] = versions
		}
		if versions == nil {
			continue
		}
		version, present := versions[change.Package]
		if !present {
			change.Removed = true
			continue
		}
		if version == "" {
			err := fmt.Errorf("no resolved version for %s in %q", change.Package, change.Module)
			result.AddError("resolve_versions", change.Module, change.Package, err)
			errs = append(errs, err)
			continue
		}
		change.ResolvedVersion = &version
	}
	return errors.Join(errs...)
}

func (r *Remediator) upgradePackage(ctx context.Context, moudulePath, ModuleName, version string) error {
	targetPackageURL := fmt.Sprintf("%s@%s", ModuleName, version)
	// https://github.com/golang/go/issues/58116 - ensure the module is downloaded before running 'go get' to avoid issues with version resolution
	_, err := r.runGo(ctx, r.logger, moudulePath, "mod", "download", targetPackageURL)
	if err != nil {
		return err
	}
	_, err = r.runGo(ctx, r.logger, moudulePath, "get", targetPackageURL)
	return err
}

func (r *Remediator) syncWorkspace(ctx context.Context, workspaceDir string) error {
	_, err := r.runGo(ctx, r.logger, workspaceDir, "work", "sync")
	return err
}

func (r *Remediator) tidyModule(ctx context.Context, modulePath string) error {
	_, err := r.runGo(ctx, r.logger, modulePath, "mod", "tidy")
	return err
}

func runGoCommand(ctx context.Context, logger *logger.Logger, dir string, args ...string) ([]byte, error) {
	if logger != nil {
		logger.Debug("Running 'go", strings.Join(args, " "))
	}
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s in %q: %w\n%s", strings.Join(args, " "), dir, err, strings.TrimSpace(stderr.String()))
	}
	return output, nil
}
