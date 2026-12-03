/*
Copyright © 2026 NAME HERE <EMAIL ADDRESS>
*/
package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/remediate"
	"github.com/bgriddaluru/gocve/pkg/scan"

	"github.com/spf13/cobra"
	"golang.org/x/mod/module"
)

var Version = "dev"

var rootCmd = &cobra.Command{
	Use:     "gocve",
	Short:   "Scan vulnerabilities, remediate findings, and upgrade Go dependencies",
	Version: Version,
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
	upgradeCmd := &cobra.Command{
		Use:   "upgrade",
		Short: "Upgrade specified Go dependencies to target versions",
		Args:  cobra.NoArgs,
		RunE:  runRemediation,
	}
	scanCmd.Flags().StringSlice("modules", nil, "Scan only these dependency module paths (comma-separated or repeated)")
	remediateCmd.Flags().StringSlice("vulns", nil, "Remediate only these vulnerability IDs or aliases (comma-separated or repeated)")
	remediateCmd.Flags().StringSlice("skip-vulns", nil, "Skip these vulnerability IDs or aliases (comma-separated or repeated)")
	remediateCmd.Flags().StringSlice("modules", nil, "Remediate only these dependency module paths (comma-separated or repeated)")
	upgradeCmd.Flags().StringSlice("modules", nil, "Dependency modules to upgrade as path@version (required; comma-separated or repeated)")
	for _, subcommand := range []*cobra.Command{scanCmd, remediateCmd, upgradeCmd} {
		subcommand.Flags().String("path", ".", "Path to the Go repository")
		subcommand.Flags().StringSlice("skip-dirs", nil, "Directory names to skip (comma-separated or repeated)")
		subcommand.Flags().Bool("debug", false, "Enable debug logging")
		subcommand.Flags().String("json-output", "", "Also write a JSON report to this file (overwrites existing report)")
		rootCmd.AddCommand(subcommand)
	}
	for _, subcommand := range []*cobra.Command{scanCmd, remediateCmd} {
		subcommand.Flags().Bool("ignore-unfixed", false, "Exclude vulnerabilities without a known fixed version")
		subcommand.Flags().Bool("ignore-unknown-severity", false, "Exclude vulnerabilities with unknown severity")
	}
}

func runScan(cmd *cobra.Command, args []string) error {
	config, err := buildConfig(cmd)
	if err != nil {
		return err
	}

	scanner := scan.NewScanner(config)
	return runWithJSONReport(cmd, models.NewScanResult(), func() (models.ScanResult, error) {
		return scanner.Scan(cmd.Context())
	})
}

func runRemediation(cmd *cobra.Command, args []string) error {
	config, err := buildConfig(cmd)
	if err != nil {
		return err
	}

	remediator := remediate.NewRemediator(config)
	initial := models.NewRemediationResult()
	initial.Command = cmd.Name()
	return runWithJSONReport(cmd, initial, func() (models.RemediationResult, error) {
		result, err := remediator.Remediate(cmd.Context())
		result.Command = cmd.Name()
		return result, err
	})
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
	config := models.Config{
		Path:        path,
		SkipDirs:    skipDirs,
		Debug:       debug,
		UpgradeOnly: cmd.Name() == "upgrade",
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
	for _, selection := range []struct {
		name   string
		values *[]string
	}{
		{"vulns", &config.Vulns},
		{"skip-vulns", &config.SkipVulns},
		{"modules", &config.Modules},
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
	if config.UpgradeOnly && len(config.Modules) == 0 {
		return models.Config{}, fmt.Errorf("upgrade requires --modules with at least one path@version target")
	}
	for _, target := range config.Modules {
		path, version, hasVersion := strings.Cut(target, "@")
		if !config.UpgradeOnly {
			if hasVersion {
				return models.Config{}, fmt.Errorf("--modules accepts only module paths for %s; use 'gocve upgrade --modules path@version' for explicit versions", cmd.Name())
			}
			if err := module.CheckPath(path); err != nil {
				return models.Config{}, fmt.Errorf("invalid --modules entry %q: %w", target, err)
			}
			continue
		}
		if !hasVersion || path == "" || version == "" {
			return models.Config{}, fmt.Errorf("upgrade requires each --modules entry to be path@version: %q", target)
		}
		if module.CanonicalVersion(version) != version {
			return models.Config{}, fmt.Errorf("invalid --modules version in %q: use a canonical Go version such as v1.2.3", target)
		}
		if err := module.Check(path, version); err != nil {
			return models.Config{}, fmt.Errorf("invalid --modules entry %q: %w", target, err)
		}
	}
	return config, nil
}
