/*
Copyright © 2026 NAME HERE <EMAIL ADDRESS>
*/
package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"

	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/workflow"

	"github.com/spf13/cobra"
	"golang.org/x/mod/module"
)

var Version = "dev"

var rootCmd = &cobra.Command{
	Use:   "gocve",
	Short: "Scan vulnerabilities, remediate findings, and upgrade Go dependencies",
}

func resolveVersion(version string, info *debug.BuildInfo) string {
	// A downloaded module has a checksum; a local build can have a VCS version without one.
	if version == "dev" && info != nil && info.Main.Sum != "" {
		return strings.TrimPrefix(info.Main.Version, "v")
	}
	return version
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := rootCmd.ExecuteContext(ctx)
	stop()
	if err != nil {
		os.Exit(1)
	}
}

func init() {
	info, _ := debug.ReadBuildInfo()
	rootCmd.Version = resolveVersion(Version, info)

	scanCmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan vulnerabilities in Go repositories",
		Args:  cobra.NoArgs,
		RunE:  runScan,
	}

	remediateCmd := &cobra.Command{
		Use:   "remediate",
		Short: "Remediate vulnerabilities in Go repositories",
		Args:  cobra.NoArgs,
		RunE:  runRemediation,
	}
	upgradeModulesCmd := &cobra.Command{
		Use:   "upgrade-modules",
		Short: "Upgrade specified Go dependencies to target versions",
		Args:  cobra.NoArgs,
		RunE:  runUpgradeModules,
	}
	scanCmd.Flags().StringSlice("modules", nil, "Scan only these dependency module paths (comma-separated or repeated)")
	// remediateCmd.Flags().StringSlice("vulns", nil, "Remediate only these vulnerability IDs or aliases (comma-separated or repeated)")
	// remediateCmd.Flags().StringSlice("skip-vulns", nil, "Skip these vulnerability IDs or aliases (comma-separated or repeated)")
	// remediateCmd.Flags().StringSlice("modules", nil, "Remediate only these dependency module paths (comma-separated or repeated)")
	upgradeModulesCmd.Flags().StringSlice("modules", nil, "Dependency modules to upgrade as path@version (required; comma-separated or repeated)")
	for _, subcommand := range []*cobra.Command{scanCmd, remediateCmd, upgradeModulesCmd} {
		subcommand.Flags().String("path", ".", "Path to the Go repository")
		subcommand.Flags().StringSlice("skip-dirs", nil, "Directory names to skip (comma-separated or repeated)")
		subcommand.Flags().Bool("debug", false, "Enable debug logging")
		rootCmd.AddCommand(subcommand)
	}
	for _, subcommand := range []*cobra.Command{scanCmd, remediateCmd} {
		subcommand.Flags().Bool("ignore-unfixed", false, "Exclude vulnerabilities without a known fixed version")
		subcommand.Flags().Bool("ignore-unknown-severity", false, "Exclude vulnerabilities with unknown severity")
		subcommand.Flags().String("json-output", "", "Also write a JSON report to this file (overwrites existing report)")
	}
}

func runScan(cmd *cobra.Command, args []string) error {
	config, err := buildConfig(cmd)
	if err != nil {
		return err
	}

	wf := workflow.NewWorkflow(config)
	return runWithJSONReport(cmd, wf, func() error {
		return wf.Scan(cmd.Context())
	})
}

func runRemediation(cmd *cobra.Command, args []string) error {
	config, err := buildConfig(cmd)
	if err != nil {
		return err
	}

	wf := workflow.NewWorkflow(config)
	return runWithJSONReport(cmd, wf, func() error {
		return wf.Remediate(cmd.Context())
	})
}

func runUpgradeModules(cmd *cobra.Command, args []string) error {
	config, err := buildConfig(cmd)
	if err != nil {
		return err
	}

	wf := workflow.NewWorkflow(config)
	return wf.UpgradeModules(cmd.Context())
}

func buildConfig(cmd *cobra.Command) (models.Config, error) {
	path, err := cmd.Flags().GetString("path")
	if err != nil {
		return models.Config{}, err
	}
	skipDirs, err := cmd.Flags().GetStringSlice("skip-dirs")
	if err != nil {
		return models.Config{}, err
	}
	debug, err := cmd.Flags().GetBool("debug")
	if err != nil {
		return models.Config{}, err
	}
	command := cmd.Name()
	config := models.Config{
		Path:     path,
		Command:  command,
		SkipDirs: skipDirs,
		Debug:    debug,
	}
	for _, option := range []struct {
		name  string
		value *bool
	}{
		{"ignore-unfixed", &config.IgnoreUnfixed},
		{"ignore-unknown-severity", &config.IgnoreUnknownSeverity},
	} {
		if cmd.Flags().Lookup(option.name) == nil {
			continue
		}
		value, err := cmd.Flags().GetBool(option.name)
		if err != nil {
			return models.Config{}, err
		}
		*option.value = value
	}
	var moduleTargets []string
	for _, selection := range []struct {
		name   string
		values *[]string
	}{
		{"vulns", &config.Vulns},
		{"skip-vulns", &config.SkipVulns},
		{"modules", &moduleTargets},
	} {
		flag := cmd.Flags().Lookup(selection.name)
		if flag == nil {
			continue
		}
		values, err := cmd.Flags().GetStringSlice(selection.name)
		if err != nil {
			return models.Config{}, err
		}
		if flag.Changed && len(values) == 0 {
			return models.Config{}, fmt.Errorf("--%s requires at least one value", selection.name)
		}
		for i, value := range values {
			values[i] = strings.TrimSpace(value)
			if values[i] == "" {
				return models.Config{}, fmt.Errorf("--%s contains an empty value", selection.name)
			}
		}
		*selection.values = values
	}
	isUpgrade := cmd.Name() == "upgrade-modules"
	if isUpgrade && len(moduleTargets) == 0 {
		return models.Config{}, fmt.Errorf("upgrade-modules requires --modules with at least one path@version target")
	}
	for _, target := range moduleTargets {
		path, version, hasVersion := strings.Cut(target, "@")
		if !isUpgrade {
			if hasVersion {
				return models.Config{}, fmt.Errorf("--modules accepts only module paths for %s; use 'gocve upgrade-modules --modules path@version' for explicit versions", cmd.Name())
			}
			if err := module.CheckPath(path); err != nil {
				return models.Config{}, fmt.Errorf("invalid --modules entry %q: %w", target, err)
			}
			config.Modules = append(config.Modules, path)
			continue
		}
		if !hasVersion || path == "" || version == "" {
			return models.Config{}, fmt.Errorf("upgrade-modules requires each --modules entry to be path@version: %q", target)
		}
		if module.CanonicalVersion(version) != version {
			return models.Config{}, fmt.Errorf("invalid --modules version in %q: use a canonical Go version such as v1.2.3", target)
		}
		if err := module.Check(path, version); err != nil {
			return models.Config{}, fmt.Errorf("invalid --modules entry %q: %w", target, err)
		}
		config.UpgradeModules = append(config.UpgradeModules, models.Module{
			Name:    path,
			Version: version,
		})
	}
	return config, nil
}
