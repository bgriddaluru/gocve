package workflow

import (
	"context"
	"slices"

	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/utils/oscmd"
)

func (r *Workflow) UpgradeModules(ctx context.Context) error {
	r.logger.Info("Starting upgrade for modules:", r.config.UpgradeModules)
	manifestList, err := r.manifestClient.GetManifests(ctx, r.config.Path, r.config.SkipDirs)
	if err != nil {
		return err
	}

	for _, manifest := range manifestList {
		upgraded, err := r.upgradeForManifest(ctx, manifest.Path, r.config.UpgradeModules)
		if err != nil {
			return err
		}
		if upgraded {
			if err := oscmd.SyncWorkspace(ctx, manifest.WorkspacePath, r.logger); err != nil {
				return err
			}
		}
	}

	return nil
}

func (r *Workflow) upgradeForManifest(ctx context.Context, manifestPath string, targetModules []models.Module) (bool, error) {
	upgraded := false
	modulesInManifest, err := r.manifestClient.GetModulesFromManifest(manifestPath)
	if err != nil {
		return false, err
	}
	r.logger.Info("Checking Path:", manifestPath)
	for _, targetModule := range targetModules {
		if slices.ContainsFunc(modulesInManifest, func(m models.Module) bool {
			return m.Name == targetModule.Name
		}) {
			r.logger.Info("	Upgrading module:", targetModule)
			// Upgrade logic for the module goes here
			if err := oscmd.UpgradeModule(ctx, manifestPath, targetModule.Name, targetModule.Version, r.logger); err != nil {
				return false, err
			}
			upgraded = true
		}
	}

	if upgraded {
		if err := oscmd.TidyModule(ctx, manifestPath, r.logger); err != nil {
			return false, err
		}
	} else {
		r.logger.Info("	No modules to upgrade in manifest:", manifestPath)
	}
	return upgraded, nil
}
