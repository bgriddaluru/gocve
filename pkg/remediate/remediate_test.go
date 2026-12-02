package remediate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bgriddaluru/gocve/pkg/models"
	"github.com/bgriddaluru/gocve/pkg/utils/logger"
)

type moduleScannerFunc func(context.Context, string) (map[string]*models.PackageVulnerability, error)

func (f moduleScannerFunc) ScanModule(ctx context.Context, path string) (map[string]*models.PackageVulnerability, error) {
	return f(ctx, path)
}

func testRemediator(t *testing.T) *Remediator {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/test\n\ngo 1.27.4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return NewRemediator(models.Config{Path: root, IgnoreUnknownSeverity: true})
}

func remediationFindings() map[string]*models.PackageVulnerability {
	return map[string]*models.PackageVulnerability{
		"a": {
			PackageName: "example.com/a", InstalledVersion: "v1.0.0",
			VulnSummary: map[string]*models.PackageVulnerabilitySummary{
				"GO-A": {ID: "GO-A", Severity: "HIGH", FixedVersion: "v1.2.0"},
				"GO-B": {ID: "GO-B", Severity: "HIGH", FixedVersion: "v1.3.0"},
			},
		},
		"b": {
			PackageName: "example.com/b", InstalledVersion: "v1.0.0",
			VulnSummary: map[string]*models.PackageVulnerabilitySummary{
				"GO-C": {ID: "GO-C", Severity: "HIGH"},
				"GO-D": {ID: "GO-D", Severity: "UNKNOWN", FixedVersion: "v1.2.0"},
			},
		},
	}
}

func TestRemediationResult(t *testing.T) {
	r := testRemediator(t)
	r.scanner = moduleScannerFunc(func(context.Context, string) (map[string]*models.PackageVulnerability, error) {
		return remediationFindings(), nil
	})
	var commands []string
	r.runGo = func(_ context.Context, _ *logger.Logger, dir string, args ...string) ([]byte, error) {
		if dir != r.config.Path {
			t.Fatalf("unexpected module: %s", dir)
		}
		commands = append(commands, strings.Join(args, " "))
		if args[0] == "mod" && args[1] == "tidy" {
			return nil, os.WriteFile(filepath.Join(dir, "go.mod"),
				[]byte("module example.com/test\nrequire example.com/a v1.4.0\n"), 0600)
		}
		return nil, nil
	}
	result, err := r.Remediate(context.Background())
	if err != nil || !result.Completed || len(result.Errors) != 0 || len(result.Changes) != 1 || len(result.Skipped) != 2 {
		t.Fatalf("unexpected result: %+v, %v", result, err)
	}
	change := result.Changes[0]
	if change.Module != r.config.Path || change.Package != "example.com/a" ||
		change.PreviousVersion != "v1.0.0" || change.RequestedVersion != "v1.3.0" ||
		change.ResolvedVersion == nil || *change.ResolvedVersion != "v1.4.0" ||
		!reflect.DeepEqual(change.VulnerabilityIDs, []string{"GO-A", "GO-B"}) {
		t.Fatalf("incorrect change: %+v", change)
	}
	if result.Skipped[0].Reason != "no_fixed_version" || result.Skipped[1].Reason != "unknown_severity" {
		t.Fatalf("incorrect skip reasons: %+v", result.Skipped)
	}
	want := []string{
		"mod download example.com/a@v1.2.0", "get example.com/a@v1.2.0",
		"mod download example.com/a@v1.3.0", "get example.com/a@v1.3.0",
		"mod tidy",
	}
	if !reflect.DeepEqual(commands, want) {
		t.Fatalf("commands = %v, want %v", commands, want)
	}
}

func TestSkipVulnerabilityUnknownSeverity(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		severity              string
		ignoreUnknownSeverity bool
		wantReason            string
	}{
		{"unknown severity included by default", "UNKNOWN", false, ""},
		{"unknown severity skipped when configured", "UNKNOWN", true, "unknown_severity"},
		{"case insensitive unknown severity", "unknown", true, "unknown_severity"},
		{"known severity retained", "HIGH", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := testRemediator(t)
			r.config.IgnoreUnknownSeverity = tc.ignoreUnknownSeverity
			reason, skip := r.skipVulnerability(models.Finding{
				VulnerabilityID: "GO-D", Severity: tc.severity, FixedVersion: "v1.2.0",
			})
			if reason != tc.wantReason || skip != (tc.wantReason != "") {
				t.Fatalf("got reason %q, skip %t; want reason %q, skip %t",
					reason, skip, tc.wantReason, tc.wantReason != "")
			}
		})
	}
}

func TestRemediationPartialResults(t *testing.T) {
	for _, stage := range []string{"upgrade", "tidy", "workspace_sync", "resolve_versions"} {
		t.Run(stage, func(t *testing.T) {
			r := testRemediator(t)
			if stage == "workspace_sync" {
				if err := os.WriteFile(filepath.Join(r.config.Path, "go.work"), []byte("go 1.27.4\nuse .\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			r.scanner = moduleScannerFunc(func(context.Context, string) (map[string]*models.PackageVulnerability, error) {
				return remediationFindings(), nil
			})
			failure := errors.New("operation failed")
			if stage == "resolve_versions" {
				failure = os.ErrNotExist
			}
			r.runGo = func(_ context.Context, _ *logger.Logger, _ string, args ...string) ([]byte, error) {
				if (stage == "upgrade" && args[0] == "get" && args[1] == "example.com/a@v1.3.0") ||
					(stage == "tidy" && args[0] == "mod" && args[1] == "tidy") ||
					(stage == "workspace_sync" && args[0] == "work") {
					return nil, failure
				}
				if args[0] == "get" {
					return nil, os.WriteFile(filepath.Join(r.config.Path, "go.mod"),
						[]byte("module example.com/test\nrequire example.com/a v1.2.0\n"), 0600)
				}
				if stage == "resolve_versions" && args[0] == "mod" && args[1] == "tidy" {
					return nil, os.Remove(filepath.Join(r.config.Path, "go.mod"))
				}
				return nil, nil
			}
			result, err := r.Remediate(context.Background())
			if !errors.Is(err, failure) || result.Completed || len(result.Changes) != 1 ||
				len(result.Errors) != 1 || result.Errors[0].Stage != stage {
				t.Fatalf("partial results lost: %+v, %v", result, err)
			}
			change := result.Changes[0]
			if (change.ResolvedVersion == nil) != (stage == "resolve_versions") {
				t.Fatalf("unexpected resolved version: %+v", change)
			}
			if stage == "upgrade" && !reflect.DeepEqual(change.VulnerabilityIDs, []string{"GO-A"}) {
				t.Fatalf("failed upgrade was reported as successful: %+v", change)
			}
		})
	}
}

func TestRemediationVersionResolutionErrors(t *testing.T) {
	for _, content := range []string{"not a module file", "module example.com/test\nrequire example.com/a\n"} {
		t.Run(content, func(t *testing.T) {
			r := testRemediator(t)
			r.scanner = moduleScannerFunc(func(context.Context, string) (map[string]*models.PackageVulnerability, error) {
				return remediationFindings(), nil
			})
			r.runGo = func(_ context.Context, _ *logger.Logger, _ string, args ...string) ([]byte, error) {
				if args[0] == "mod" && args[1] == "tidy" {
					return nil, os.WriteFile(filepath.Join(r.config.Path, "go.mod"), []byte(content), 0600)
				}
				return nil, nil
			}
			result, err := r.Remediate(context.Background())
			if err == nil || result.Completed || len(result.Errors) != 1 ||
				result.Errors[0].Stage != "resolve_versions" || result.Changes[0].ResolvedVersion != nil {
				t.Fatalf("version resolution failure hidden: %+v, %v", result, err)
			}
		})
	}
}

func TestResolveChangesFromGoMod(t *testing.T) {
	r := testRemediator(t)
	if err := os.WriteFile(filepath.Join(r.config.Path, "go.mod"), []byte(
		"module example.com/test\nrequire (\nexample.com/a v1.4.0\nexample.com/b v1.5.0 // indirect\n)\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r.runGo = func(context.Context, *logger.Logger, string, ...string) ([]byte, error) {
		t.Fatal("version resolution must not run Go commands")
		return nil, nil
	}
	result := models.NewRemediationResult()
	for _, pkg := range []string{"example.com/a", "example.com/b", "example.com/removed"} {
		result.RecordChange(r.config.Path, models.Finding{
			Package: pkg, InstalledVersion: "v1.0.0", FixedVersion: "v1.2.0",
		})
	}
	if err := r.updateResolvedVersionInResult(context.Background(), &result); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"v1.4.0", "v1.5.0"} {
		change := result.Changes[i]
		if change.ResolvedVersion == nil || *change.ResolvedVersion != want || change.Removed {
			t.Fatalf("incorrect resolved change: %+v, want %s", change, want)
		}
	}
	if change := result.Changes[2]; !change.Removed || change.ResolvedVersion != nil {
		t.Fatalf("incorrect removed change: %+v", change)
	}
}

func TestRemediationReportsDependencyRemovedByTidy(t *testing.T) {
	r := testRemediator(t)
	r.scanner = moduleScannerFunc(func(context.Context, string) (map[string]*models.PackageVulnerability, error) {
		return remediationFindings(), nil
	})
	r.runGo = func(_ context.Context, _ *logger.Logger, _ string, args ...string) ([]byte, error) {
		return nil, nil
	}
	result, err := r.Remediate(context.Background())
	if err != nil || !result.Completed || len(result.Changes) != 1 ||
		!result.Changes[0].Removed || result.Changes[0].ResolvedVersion != nil {
		t.Fatalf("removed dependency was not reported: %+v, %v", result, err)
	}
}

func TestResolveChangesCachesModuleErrors(t *testing.T) {
	r := testRemediator(t)
	missing := t.TempDir()
	if err := os.WriteFile(filepath.Join(r.config.Path, "go.mod"),
		[]byte("module example.com/test\nrequire example.com/a v1.4.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result := models.NewRemediationResult()
	for _, module := range []string{missing, r.config.Path, missing} {
		result.Changes = append(result.Changes, models.RemediationChange{
			Module: module, Package: "example.com/a",
		})
	}
	err := r.updateResolvedVersionInResult(context.Background(), &result)
	if !errors.Is(err, os.ErrNotExist) || len(result.Errors) != 1 ||
		result.Errors[0].Stage != "resolve_versions" || result.Errors[0].Module != missing {
		t.Fatalf("module error must be reported once: %+v, %v", result, err)
	}
	change := result.Changes[1]
	if change.ResolvedVersion == nil || *change.ResolvedVersion != "v1.4.0" {
		t.Fatalf("valid module was not resolved: %+v", change)
	}
	for _, i := range []int{0, 2} {
		if change := result.Changes[i]; change.ResolvedVersion != nil || change.Removed {
			t.Fatalf("failed read produced a resolved change: %+v", change)
		}
	}
}

func TestRemediationWithNoUpgrades(t *testing.T) {
	for _, skipped := range []bool{false, true} {
		name := "empty"
		if skipped {
			name = "all skipped"
		}
		t.Run(name, func(t *testing.T) {
			r := testRemediator(t)
			r.scanner = moduleScannerFunc(func(context.Context, string) (map[string]*models.PackageVulnerability, error) {
				findings := make(map[string]*models.PackageVulnerability)
				if skipped {
					findings["b"] = remediationFindings()["b"]
				}
				return findings, nil
			})
			r.runGo = func(_ context.Context, _ *logger.Logger, _ string, args ...string) ([]byte, error) {
				if !reflect.DeepEqual(args, []string{"mod", "tidy"}) {
					t.Fatalf("unexpected command without upgrades: %v", args)
				}
				return nil, nil
			}
			result, err := r.Remediate(context.Background())
			wantSkipped := 0
			if skipped {
				wantSkipped = 2
			}
			if err != nil || !result.Completed || result.Changes == nil || len(result.Changes) != 0 ||
				result.Skipped == nil || len(result.Skipped) != wantSkipped || result.Errors == nil || len(result.Errors) != 0 {
				t.Fatalf("unexpected result without upgrades: %+v, %v", result, err)
			}
		})
	}
}
