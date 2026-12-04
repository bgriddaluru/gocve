package oscmd

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"

	"github.com/bgriddaluru/gocve/pkg/utils/logger"
)

func SyncWorkspace(ctx context.Context, workspaceDir string, logger *logger.Logger) error {
	if workspaceDir == "" {
		return nil
	}
	_, err := RunGoCommand(ctx, logger, workspaceDir, "work", "sync")
	return err
}

func TidyModule(ctx context.Context, manifestDir string, logger *logger.Logger) error {
	if manifestDir == "" {
		return nil
	}
	_, err := RunGoCommand(ctx, logger, manifestDir, "mod", "tidy")
	return err
}

func UpgradeModule(ctx context.Context, manifestDir, moduleName, version string, logger *logger.Logger) error {
	targetPackageURL := fmt.Sprintf("%s@%s", moduleName, version)
	// https://github.com/golang/go/issues/58116 - ensure the module is downloaded before running 'go get' to avoid issues with version resolution
	_, err := RunGoCommand(ctx, logger, manifestDir, "mod", "download", targetPackageURL)
	if err != nil {
		return err
	}
	_, err = RunGoCommand(ctx, logger, manifestDir, "get", targetPackageURL)
	return err
}

func RunGoCommand(ctx context.Context, logger *logger.Logger, dir string, args ...string) ([]byte, error) {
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
