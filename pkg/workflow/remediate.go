package workflow

import (
	"context"
	"slices"
	"strings"

	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/utils/oscmd"
)

func (r *Workflow) Remediate(ctx context.Context) (err error) {
	// Detect module manifests in the repository
	manifestList, err := r.manifestClient.GetManifests(ctx, r.config.Path, r.config.SkipDirs)
	if err != nil {
		r.logger.Error("Failed to discover module layout:", err)
		return err
	}

	for _, manifest := range manifestList {
		updated, err := r.remediateForManifest(ctx, manifest.Path)
		if err != nil {
			return err
		}

		if updated {
			if err := oscmd.SyncWorkspace(ctx, manifest.WorkspacePath, r.logger); err != nil {
				return err
			}
		}
	}

	return err
}

func (r *Workflow) remediateForManifest(ctx context.Context, manifestPath string) (updated bool, err error) {
	var modVulns []*models.ModuleVulnerabilities

	if modVulns, err = r.ScanModule(ctx, manifestPath); err != nil {
		r.logger.Error("Failed to scan module:", manifestPath, err)
		return
	}

	r.logger.Info("Remediating vulnerabilities in module:", manifestPath)

	for _, modVuln := range modVulns {
		if reason, skip := r.skipVulnerability(modVuln); skip {
			r.report.AddModuleRemediationInfo(manifestPath, modVuln, &models.ReportRemediation{
				Skipped:       true,
				SkippedReason: reason,
			})
			r.logger.Info("Skipping vulnerability:", strings.Join(modVuln.GetAliases(), ", "), "Reason:", reason)
			continue
		}

		moduleName, fixedVersion := modVuln.Module.Name, modVuln.Summary.MaxFixedVersion
		if err = oscmd.UpgradeModule(ctx, manifestPath, moduleName, fixedVersion, r.logger); err != nil {
			r.logger.Error("Failed to upgrade module:", manifestPath, modVuln.Module.Name, err)
			return
		}
		updated = true

		r.report.AddModuleRemediationInfo(manifestPath, modVuln, &models.ReportRemediation{
			RequestedVersion: fixedVersion,
			ResolvedVersion:  fixedVersion, // TODO: Update this if the resolved version differs from the fixed version in the future
		})
	}

	if updated {
		if err = oscmd.TidyModule(ctx, manifestPath, r.logger); err != nil {
			return
		}
	}

	return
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
