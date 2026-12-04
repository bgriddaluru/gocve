package models

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

var (
	cveGOIDPattern   = regexp.MustCompile(`^GO-[0-9]{4}-[0-9]{4,}$`)
	cveGHSAIDPattern = regexp.MustCompile(`^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$`)
)

// ToOSV converts CNA Go package/version data and CNA/ADP CVSS and advisory links.
// CVE upper bounds are limits, not evidence of released fixes. Package names
// remain import paths; callers must not assume they identify module roots.
func (c CVE) ToOSV() (OSV, error) {
	if err := ValidateCVEID(c.CVEMetadata.CVEID); err != nil {
		return OSV{}, err
	}
	if c.CVEMetadata.State != "PUBLISHED" {
		return OSV{}, fmt.Errorf("CVE %s is %q, not PUBLISHED", c.CVEMetadata.CVEID, c.CVEMetadata.State)
	}
	if len(c.Containers.CNA.Affected) == 0 {
		return OSV{}, fmt.Errorf("CVE %s has no CNA affected packages", c.CVEMetadata.CVEID)
	}

	result := OSV{ID: c.CVEMetadata.CVEID}
	for i, product := range c.Containers.CNA.Affected {
		affected, err := product.toOSV()
		if err != nil {
			return OSV{}, fmt.Errorf("CVE %s affected[%d]: %w", result.ID, i, err)
		}
		result.Affected = append(result.Affected, affected)
	}
	containers := append([]CVEContainer{c.Containers.CNA}, c.Containers.ADP...)
	aliases := make(map[string]bool)
	for i, container := range containers {
		for _, reference := range container.References {
			if alias := cveReferenceAlias(reference.URL); alias != "" && !aliases[alias] {
				result.Aliases = append(result.Aliases, alias)
				aliases[alias] = true
			}
		}
		for _, metric := range container.Metrics {
			for _, assessment := range []struct {
				cvss *CVECVSS
				kind string
			}{
				{metric.CVSSV2, "CVSS_V2"},
				{metric.CVSSV30, "CVSS_V3"},
				{metric.CVSSV31, "CVSS_V3"},
				{metric.CVSSV40, "CVSS_V4"},
			} {
				if assessment.cvss == nil {
					continue
				}
				if assessment.cvss.VectorString == "" {
					return OSV{}, fmt.Errorf("CVE %s container[%d]: empty %s vector", result.ID, i, assessment.kind)
				}
				result.Severity = append(result.Severity, Severity{
					Type: assessment.kind, Score: assessment.cvss.VectorString,
				})
			}
		}
	}
	return result, nil
}

func cveReferenceAlias(reference string) string {
	u, err := url.Parse(reference)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return ""
	}
	path := strings.TrimSuffix(u.Path, "/")
	var id string
	switch u.Host {
	case "pkg.go.dev":
		id, _ = strings.CutPrefix(path, "/vuln/")
	case "vuln.go.dev":
		id, _ = strings.CutPrefix(path, "/ID/")
		id = strings.TrimSuffix(id, ".json")
	case "github.com":
		parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
		if len(parts) == 2 && parts[0] == "advisories" {
			id = parts[1]
		} else if len(parts) == 5 && parts[0] != "" && parts[1] != "" &&
			parts[2] == "security" && parts[3] == "advisories" {
			id = parts[4]
		}
		if cveGHSAIDPattern.MatchString(id) {
			return id
		}
		return ""
	}
	if cveGOIDPattern.MatchString(id) {
		return id
	}
	return ""
}

func (p CVEAffected) toOSV() (AffectedPackage, error) {
	name := p.PackageName
	if p.PackageURL != "" {
		if !strings.HasPrefix(p.PackageURL, "pkg:golang/") {
			return AffectedPackage{}, fmt.Errorf("unsupported package URL %q", p.PackageURL)
		}
		path, _, _ := strings.Cut(strings.TrimPrefix(p.PackageURL, "pkg:golang/"), "?")
		if strings.ContainsAny(path, "@#") || strings.Contains(p.PackageURL, "#") {
			return AffectedPackage{}, fmt.Errorf("versioned or subpath package URL %q is unsupported", p.PackageURL)
		}
		purlName, err := url.PathUnescape(path)
		if err != nil {
			return AffectedPackage{}, fmt.Errorf("decode package URL %q: %w", p.PackageURL, err)
		}
		if name != "" && name != purlName {
			return AffectedPackage{}, fmt.Errorf("package name %q differs from package URL name %q", name, purlName)
		}
		name = purlName
	} else if strings.TrimRight(p.CollectionURL, "/") != "https://pkg.go.dev" &&
		strings.TrimRight(p.CollectionURL, "/") != "https://golang.org/pkg" {
		return AffectedPackage{}, fmt.Errorf("cannot identify Go package from collection %q", p.CollectionURL)
	}
	if err := module.CheckImportPath(name); err != nil {
		return AffectedPackage{}, fmt.Errorf("invalid Go package name: %w", err)
	}
	if p.DefaultStatus != "" && p.DefaultStatus != "unknown" && p.DefaultStatus != "unaffected" {
		return AffectedPackage{}, fmt.Errorf("unsupported default status %q", p.DefaultStatus)
	}
	if len(p.Versions) == 0 {
		return AffectedPackage{}, fmt.Errorf("package %q has no explicit versions", name)
	}
	result := AffectedPackage{
		Package: &VulnerabilityPackage{Ecosystem: "Go", Name: name, PURL: p.PackageURL},
	}
	for i, version := range p.Versions {
		ranges, exact, err := version.toOSV()
		if err != nil {
			return AffectedPackage{}, fmt.Errorf("versions[%d]: %w", i, err)
		}
		for j := 0; j < i; j++ {
			if cveVersionsOverlap(p.Versions[j], version) {
				return AffectedPackage{}, fmt.Errorf("versions[%d] overlaps versions[%d]", i, j)
			}
		}
		if exact != "" {
			result.Versions = append(result.Versions, exact)
		}
		result.Ranges = append(result.Ranges, ranges...)
	}
	if len(result.Ranges) == 0 && len(result.Versions) == 0 {
		return AffectedPackage{}, fmt.Errorf("package %q has no known affected versions", name)
	}
	return result, nil
}

func (v CVEVersion) toOSV() ([]AffectedRange, string, error) {
	if v.Status != "affected" && v.Status != "unaffected" {
		return nil, "", fmt.Errorf("unsupported version status %q", v.Status)
	}
	if v.VersionType != "" && v.VersionType != "semver" {
		return nil, "", fmt.Errorf("unsupported version type %q", v.VersionType)
	}
	if v.LessThan == "" && v.LessThanOrEqual == "" {
		if len(v.Changes) > 0 {
			return nil, "", fmt.Errorf("status changes require a version range")
		}
		exact, err := cveSemver(v.Version)
		if err != nil {
			return nil, "", err
		}
		if v.Status == "unaffected" {
			return nil, "", nil
		}
		return nil, exact, nil
	}
	if v.VersionType != "semver" || (v.LessThan != "" && v.LessThanOrEqual != "") {
		return nil, "", fmt.Errorf("range requires semver and exactly one upper bound")
	}
	start := "0"
	if v.Version != "0" {
		var err error
		start, err = cveSemver(v.Version)
		if err != nil {
			return nil, "", err
		}
	}
	end := v.LessThan
	inclusive := v.LessThanOrEqual != ""
	if inclusive {
		end = v.LessThanOrEqual
	}
	if end != "*" || inclusive {
		var err error
		end, err = cveSemver(end)
		if err != nil {
			return nil, "", err
		}
		if start != "0" && (semver.Compare("v"+start, "v"+end) > 0 ||
			(semver.Compare("v"+start, "v"+end) == 0 && !inclusive)) {
			return nil, "", fmt.Errorf("invalid range %q to %q", start, end)
		}
	}

	changes := append([]CVEVersionChange(nil), v.Changes...)
	for i := range changes {
		at, err := cveSemver(changes[i].At)
		if err != nil {
			return nil, "", err
		}
		if changes[i].Status != "affected" && changes[i].Status != "unaffected" {
			return nil, "", fmt.Errorf("unsupported change status %q", changes[i].Status)
		}
		if (start != "0" && semver.Compare("v"+at, "v"+start) < 0) ||
			(end != "*" && (semver.Compare("v"+at, "v"+end) > 0 ||
				(semver.Compare("v"+at, "v"+end) == 0 && !inclusive))) {
			return nil, "", fmt.Errorf("change %q is outside version range", at)
		}
		changes[i].At = at
	}
	sort.Slice(changes, func(i, j int) bool {
		return semver.Compare("v"+changes[i].At, "v"+changes[j].At) < 0
	})
	status := v.Status
	var ranges []AffectedRange
	for i, change := range changes {
		if i > 0 && semver.Compare("v"+changes[i-1].At, "v"+change.At) == 0 {
			return nil, "", fmt.Errorf("duplicate status changes at %q", change.At)
		}
		if start != "0" && semver.Compare("v"+change.At, "v"+start) == 0 {
			status = change.Status
			continue
		}
		if change.Status == status {
			continue
		}
		if status == "affected" {
			ranges = append(ranges, AffectedRange{Type: "SEMVER", Events: []RangeEvent{
				{Introduced: start}, {Limit: change.At},
			}})
		}
		start, status = change.At, change.Status
	}
	if status == "affected" {
		events := []RangeEvent{{Introduced: start}}
		if inclusive {
			events = append(events, RangeEvent{LastAffected: end})
		} else if end != "*" {
			events = append(events, RangeEvent{Limit: end})
		}
		ranges = append(ranges, AffectedRange{Type: "SEMVER", Events: events})
	}
	return ranges, "", nil
}

// CVE entries use first-match semantics, whereas OSV ranges are a union.
func cveVersionsOverlap(a, b CVEVersion) bool {
	before := func(left, right CVEVersion) bool {
		if right.Version == "0" && (right.LessThan != "" || right.LessThanOrEqual != "") {
			return false
		}
		end, inclusive := left.Version, true
		if left.LessThan != "" {
			end, inclusive = left.LessThan, false
		} else if left.LessThanOrEqual != "" {
			end = left.LessThanOrEqual
		}
		if end == "*" {
			return false
		}
		comparison := semver.Compare("v"+strings.TrimPrefix(end, "v"), "v"+strings.TrimPrefix(right.Version, "v"))
		return comparison < 0 || (comparison == 0 && !inclusive)
	}
	return !before(a, b) && !before(b, a)
}

func cveSemver(version string) (string, error) {
	value := strings.TrimPrefix(version, "v")
	if !semver.IsValid("v"+value) || strings.Count(strings.SplitN(value, "-", 2)[0], ".") < 2 {
		return "", fmt.Errorf("unsupported semantic version %q", version)
	}
	return value, nil
}
