package gomanifest

import (
	"context"
	"os"
	"path/filepath"

	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/utils/logger"
	"golang.org/x/mod/modfile"
)

type Client struct {
	logger *logger.Logger
}

func New(logger *logger.Logger) *Client {
	return &Client{
		logger: logger,
	}
}

func (g *Client) GetManifests(ctx context.Context, root string, excludeDirs []string) ([]models.ManifestInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Check if the root path exists
	if _, err := os.Stat(root); err != nil {
		g.logger.Error("Error: ", root, " path does not exist")
		return nil, err
	}

	excludeDirsMap := make(map[string]struct{})
	for _, excludeDir := range excludeDirs {
		excludeDirsMap[excludeDir] = struct{}{}
	}

	var moduleDirs []string
	var workspaceDirs []string
	modulesToWorkspaceMap := make(map[string]string)

	// WalkDir() is more efficient than Walk() because it avoids calling os.Stat on every file
	// Walks all the files including subdirectories and their file entries
	err := filepath.WalkDir(root,
		func(path string, dirEntry os.DirEntry, err error) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err != nil {
				return nil
			}
			if dirEntry.IsDir() {
				if _, ok := excludeDirsMap[dirEntry.Name()]; ok {
					return filepath.SkipDir
				}
				return nil
			}
			dirName := filepath.Dir(path)
			switch dirEntry.Name() {
			case "go.mod":
				moduleDirs = append(moduleDirs, dirName)
			case "go.work":
				// Extract modules from go.work file
				wsModules, err := g.GetModulesFromGoWork(path)
				if err != nil {
					g.logger.Error("Error: ", path, " failed to parse go.work")
					return err
				}
				// Convert the relative module paths to absolute paths based on the go.work file location
				for _, wsModulePath := range wsModules {
					absPath := filepath.Join(filepath.Dir(path), wsModulePath)
					modulesToWorkspaceMap[absPath] = dirName // Map module -> workspace
				}
				workspaceDirs = append(workspaceDirs, dirName)
			}
			return nil
		})
	if err != nil {
		return nil, err
	}

	manifestsList := []models.ManifestInfo{}

	for _, moduleDir := range moduleDirs {
		manifestsList = append(manifestsList, models.ManifestInfo{
			Path:          moduleDir,
			WorkspacePath: modulesToWorkspaceMap[moduleDir],
		})
	}

	return manifestsList, nil
}

func (g *Client) GetModulesFromManifest(manifestPath string) ([]models.Module, error) {
	data, err := os.ReadFile(filepath.Join(manifestPath, "go.mod"))
	if err != nil {
		return nil, err
	}

	modData, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		return nil, err
	}

	packageMap := make(map[string]models.Module)
	for _, req := range modData.Require {
		packageMap[req.Mod.Path] = models.Module{
			Name:     req.Mod.Path,
			Version:  req.Mod.Version,
			Indirect: req.Indirect,
		}
	}

	for _, rep := range modData.Replace {
		if rep.Old.Version != "" {
			dep := packageMap[rep.Old.Path]
			dep.Version = rep.New.Version
			packageMap[rep.Old.Path] = dep
		}
	}

	packages := make([]models.Module, 0, len(packageMap))
	for _, pkg := range packageMap {
		packages = append(packages, pkg)
	}
	return packages, nil
}

func (g *Client) GetModulesFromGoWork(goWorkPath string) ([]string, error) {
	workData, err := g.ParseGoWork(goWorkPath)
	if err != nil {
		return nil, err
	}

	var modules []string
	for _, use := range workData.Use {
		modules = append(modules, use.Path)
	}
	return modules, nil
}

func (g *Client) ParseGoWork(goWorkPath string) (*modfile.WorkFile, error) {
	data, err := os.ReadFile(goWorkPath)
	if err != nil {
		return nil, err
	}

	workData, err := modfile.ParseWork("go.work", data, nil)
	if err != nil {
		return nil, err
	}

	return workData, nil
}
