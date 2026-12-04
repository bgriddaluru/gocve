package workflow

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/utils/oscmd"
)

func (r *Workflow) Remediate(ctx context.Context) (result models.RemediationResult, err error) {
	// Result for Json output
	result = models.NewRemediationResult()
	defer func() {
		if len(result.Changes) > 0 {
			err = errors.Join(err, r.updateResolvedVersionInResult(ctx, &result))
		}
		result.Completed = err == nil
	}()

	// Detect module manifests in the repository
	manifestList, err := r.manifestClient.GetManifests(ctx, r.config.Path, r.config.SkipDirs)
	if err != nil {
		r.logger.Error("Failed to discover module layout:", err)
		result.AddError("discover", "", "", err)
		return result, err
	}

	for _, manifest := range manifestList {
		updated, err := r.remediateForManifest(ctx, manifest.Path, &result)
		if err != nil {
			return result, err
		}

		if updated {
			if err := oscmd.SyncWorkspace(ctx, manifest.WorkspacePath, r.logger); err != nil {
				result.AddError("workspace_sync", manifest.WorkspacePath, "", err)
				return result, err
			}
		}
	}

	return result, err
}

func (r *Workflow) remediateForManifest(ctx context.Context, manifestPath string, result *models.RemediationResult) (bool, error) {
	updated := false
	modVulns, err := r.ScanModule(ctx, manifestPath)
	if err != nil {
		result.AddError("scan", manifestPath, "", err)
		return false, err
	}
	r.logger.Info("Remediating vulnerabilities in module:", manifestPath)
	// moduleResult := models.NewModuleScanResult(modulePath, modVulns)

	for _, modVuln := range modVulns {
		if reason, skip := r.skipVulnerability(modVuln); skip {
			r.logger.Info("Skipping vulnerability:", strings.Join(modVuln.GetAliases(), ", "), "Reason:", reason)
			continue
		}

		moduleName, fixedVersion := modVuln.Module.Name, modVuln.Summary.MaxFixedVersion
		if err := oscmd.UpgradeModule(ctx, manifestPath, moduleName, fixedVersion, r.logger); err != nil {
			result.AddError("upgrade", manifestPath, modVuln.Module.Name, err)
			return updated, err
		}
		updated = true

		if err := r.updateResolvedVersionInResult(ctx, result); err != nil {
			return updated, err
		}
	}

	if updated {
		if err := oscmd.TidyModule(ctx, manifestPath, r.logger); err != nil {
			result.AddError("tidy", manifestPath, "", err)
			return updated, err
		}
	}

	return updated, nil
}

func (r *Workflow) skipVulnerability(modVuln *models.ModuleVulnerabilities) (reason string, skip bool) {

	if modVuln.Summary.MaxFixedVersion == "" {
		skip, reason = true, "no_fixed_version"
		return
	}
	if r.config.IgnoreUnknownSeverity && strings.ToLower(modVuln.Summary.MaxSeverity) == "unknown" {
		skip, reason = true, "unknown_severity"
		return
	}
	if len(r.config.Vulns) > 0 {
		found := false
		for alias := range modVuln.IterateAliases() {
			if slices.Contains(r.config.Vulns, alias) {
				found = true
				break
			}
		}
		if !found {
			skip, reason = true, "not_in_user_specified_vulns_list"
			return
		}
	}

	if len(r.config.SkipVulns) > 0 {
		for alias := range modVuln.IterateAliases() {
			if slices.Contains(r.config.SkipVulns, alias) {
				skip, reason = true, "in_skip_vulns_list"
				return
			}
		}
	}

	return
}

func (r *Workflow) updateResolvedVersionInResult(_ context.Context, result *models.RemediationResult) error {
	packagesList := make(map[string]map[string]string)
	client := r.manifestClient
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
