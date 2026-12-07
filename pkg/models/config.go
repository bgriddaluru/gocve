package models

type Config struct {
	// Path to the Go repository
	Path string
	// Command to run (e.g., "scan", "remediate", "upgrade-modules")
	Command string
	// Directory names to skip (comma-separated or repeated)
	SkipDirs []string
	// Enable debug logging
	Debug bool
	// Exclude scan findings without a known fixed version.
	IgnoreUnfixed bool
	// Exclude scan findings with unknown severity.
	IgnoreUnknownSeverity bool
	// Remediation vulnerability selectors.
	Vulns     []string
	SkipVulns []string
	// Dependency module paths, or path@version targets when UpgradeOnly is true.
	Modules []string
	// Set by upgrade-modules to request explicit upgrades without vulnerability scanning.
	UpgradeModules []Module
}
