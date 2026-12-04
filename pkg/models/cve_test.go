package models

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestCVEToOSV(t *testing.T) {
	const record = `{
		"dataType": "CVE_RECORD",
		"dataVersion": "5.2",
		"cveMetadata": {"cveId": "CVE-2023-39325", "state": "PUBLISHED"},
		"containers": {
			"cna": {
				"providerMetadata": {"shortName": "Go"},
				"references": [
					{"url": "https://pkg.go.dev/vuln/GO-2023-2102"},
					{"url": "https://github.com/advisories/GHSA-m425-mq94-257g"},
					{"url": "https://go.dev/issue/63417"}
				],
				"affected": [{
					"collectionURL": "https://pkg.go.dev",
					"packageName": "golang.org/x/net/http2",
					"defaultStatus": "unaffected",
					"versions": [
						{"version": "0", "lessThan": "0.17.0", "status": "affected", "versionType": "semver"}
					]
				}],
				"metrics": [
					{"cvssV2_0": {"vectorString": "AV:N/AC:L/Au:N/C:N/I:N/A:C"}},
					{"cvssV3_0": {"vectorString": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}},
					{"cvssV3_1": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}}
				]
			},
			"adp": [{
				"providerMetadata": {"orgId": "cisa-org"},
				"references": [
					{"url": "https://vuln.go.dev/ID/GO-2023-2102.json"},
					{"url": "https://github.com/golang/net/security/advisories/GHSA-m425-mq94-257g"}
				],
				"metrics": [
					{"other": {"type": "ssvc"}},
					{"cvssV4_0": {"vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"}}
				]
			}]
		}
	}`
	var cve CVE
	if err := json.Unmarshal([]byte(record), &cve); err != nil {
		t.Fatal(err)
	}
	got, err := cve.ToOSV()
	if err != nil {
		t.Fatal(err)
	}
	want := OSV{
		ID:      "CVE-2023-39325",
		Aliases: []string{"GO-2023-2102", "GHSA-m425-mq94-257g"},
		Severity: []Severity{
			{Type: "CVSS_V2", Score: "AV:N/AC:L/Au:N/C:N/I:N/A:C"},
			{Type: "CVSS_V3", Score: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"},
			{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"},
			{Type: "CVSS_V4", Score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"},
		},
		Affected: []AffectedPackage{{
			Package: &VulnerabilityPackage{Ecosystem: "Go", Name: "golang.org/x/net/http2"},
			Ranges: []AffectedRange{{
				Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}, {Limit: "0.17.0"}},
			}},
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ToOSV() = %#v; want %#v", got, want)
	}
}

func TestCVEToOSVVersions(t *testing.T) {
	tests := []struct {
		name     string
		versions []CVEVersion
		ranges   []AffectedRange
		exact    []string
	}{
		{
			name:     "exact affected and unaffected versions",
			versions: []CVEVersion{{Version: "v1.2.3", Status: "affected"}, {Version: "1.2.4", Status: "unaffected"}},
			exact:    []string{"1.2.3"},
		},
		{
			name: "inclusive upper bound",
			versions: []CVEVersion{{
				Version: "1.0.0", LessThanOrEqual: "1.2.3", Status: "affected", VersionType: "semver",
			}},
			ranges: []AffectedRange{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "1.0.0"}, {LastAffected: "1.2.3"}}}},
		},
		{
			name: "unbounded affected range",
			versions: []CVEVersion{{
				Version: "0", LessThan: "*", Status: "affected", VersionType: "semver",
			}},
			ranges: []AffectedRange{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}}}},
		},
		{
			name: "multiple release branches",
			versions: []CVEVersion{
				{Version: "0", LessThan: "1.20.10", Status: "affected", VersionType: "semver"},
				{Version: "1.21.0-0", LessThan: "1.21.3", Status: "affected", VersionType: "semver"},
			},
			ranges: []AffectedRange{
				{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}, {Limit: "1.20.10"}}},
				{Type: "SEMVER", Events: []RangeEvent{{Introduced: "1.21.0-0"}, {Limit: "1.21.3"}}},
			},
		},
		{
			name: "unsorted status changes",
			versions: []CVEVersion{{
				Version: "1.0.0", LessThan: "2.0.0", Status: "affected", VersionType: "semver",
				Changes: []CVEVersionChange{{At: "1.4.0", Status: "affected"}, {At: "1.2.0", Status: "unaffected"}},
			}},
			ranges: []AffectedRange{
				{Type: "SEMVER", Events: []RangeEvent{{Introduced: "1.0.0"}, {Limit: "1.2.0"}}},
				{Type: "SEMVER", Events: []RangeEvent{{Introduced: "1.4.0"}, {Limit: "2.0.0"}}},
			},
		},
		{
			name: "status changes at inclusive boundaries",
			versions: []CVEVersion{{
				Version: "1.0.0", LessThanOrEqual: "2.0.0", Status: "affected", VersionType: "semver",
				Changes: []CVEVersionChange{{At: "1.0.0", Status: "unaffected"}, {At: "2.0.0", Status: "affected"}},
			}},
			ranges: []AffectedRange{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "2.0.0"}, {LastAffected: "2.0.0"}}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cve := testCVE()
			cve.Containers.CNA.Affected[0].Versions = tt.versions
			before, _ := json.Marshal(cve)
			got, err := cve.ToOSV()
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Affected[0].Ranges, tt.ranges) ||
				!reflect.DeepEqual(got.Affected[0].Versions, tt.exact) {
				t.Fatalf("affected = %#v; want ranges %#v, versions %#v", got.Affected[0], tt.ranges, tt.exact)
			}
			after, _ := json.Marshal(cve)
			if string(before) != string(after) {
				t.Fatal("conversion mutated the CVE record")
			}
		})
	}
}

func TestCVEToOSVPackageURL(t *testing.T) {
	cve := testCVE()
	product := &cve.Containers.CNA.Affected[0]
	product.PackageName, product.CollectionURL = "", ""
	product.PackageURL = "pkg:golang/example.com/team%2Flibrary"
	got, err := cve.ToOSV()
	if err != nil {
		t.Fatal(err)
	}
	want := &VulnerabilityPackage{Ecosystem: "Go", Name: "example.com/team/library", PURL: product.PackageURL}
	if !reflect.DeepEqual(got.Affected[0].Package, want) {
		t.Fatalf("package = %#v; want %#v", got.Affected[0].Package, want)
	}
}

func TestCVEToOSVAliases(t *testing.T) {
	cve := testCVE()
	for _, reference := range []string{
		"https://pkg.go.dev/vuln/GO-2023-2102?tab=overview",
		"https://vuln.go.dev/ID/GO-2023-2102",
		"https://github.com/golang/net/security/advisories/GHSA-m425-mq94-257g/",
		"https://github.com/advisories/GHSA-m425-mq94-257g",
		"https://example.com/vuln/GO-2024-0001",
		"https://pkg.go.dev.evil.example/vuln/GO-2024-0001",
		"https://pkg.go.dev@evil.example/vuln/GO-2024-0001",
		"https://pkg.go.dev/vuln/not-an-id",
		"https://pkg.go.dev/vuln/GO-2024-0001/extra",
		"https://github.com/owner/repo/issues/GHSA-xxxx-xxxx-xxxx",
		"https://github.com/advisories/GHSA-invalid",
		"https://github.com/owner/repo/blob/main/GO-2024-0001",
		"https://[invalid",
	} {
		cve.Containers.CNA.References = append(cve.Containers.CNA.References, CVEReference{URL: reference})
	}
	got, err := cve.ToOSV()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"GO-2023-2102", "GHSA-m425-mq94-257g"}
	if !reflect.DeepEqual(got.Aliases, want) {
		t.Fatalf("aliases = %v; want %v", got.Aliases, want)
	}
}

func TestCVEToOSVErrors(t *testing.T) {
	tests := []struct {
		name   string
		change func(*CVE)
		match  string
	}{
		{"identifier", func(c *CVE) { c.CVEMetadata.CVEID = "GO-2023-2102" }, "invalid CVE ID"},
		{"rejected", func(c *CVE) {
			c.CVEMetadata.State = "REJECTED"
		}, "not PUBLISHED"},
		{"missing affected", func(c *CVE) { c.Containers.CNA.Affected = nil }, "no CNA affected"},
		{"unknown product identity", func(c *CVE) {
			c.Containers.CNA.Affected[0].CollectionURL = ""
		}, "cannot identify Go package"},
		{"non Go PURL", func(c *CVE) {
			c.Containers.CNA.Affected[0].PackageURL = "pkg:npm/library"
		}, "unsupported package URL"},
		{"conflicting PURL", func(c *CVE) {
			c.Containers.CNA.Affected[0].PackageURL = "pkg:golang/example.com/other"
		}, "differs from"},
		{"default affected", func(c *CVE) {
			c.Containers.CNA.Affected[0].DefaultStatus = "affected"
		}, "unsupported default status"},
		{"missing versions", func(c *CVE) { c.Containers.CNA.Affected[0].Versions = nil }, "no explicit versions"},
		{"custom versions", func(c *CVE) {
			c.Containers.CNA.Affected[0].Versions[0].VersionType = "custom"
		}, "unsupported version type"},
		{"free text version", func(c *CVE) {
			c.Containers.CNA.Affected[0].Versions[0].Version = "n/a"
		}, "unsupported semantic version"},
		{"partial semver", func(c *CVE) {
			c.Containers.CNA.Affected[0].Versions[0].LessThan = "1.2"
		}, "unsupported semantic version"},
		{"unknown status", func(c *CVE) {
			c.Containers.CNA.Affected[0].Versions[0].Status = "unknown"
		}, "unsupported version status"},
		{"reversed range", func(c *CVE) {
			c.Containers.CNA.Affected[0].Versions[0].Version = "3.0.0"
		}, "invalid range"},
		{"overlapping entries", func(c *CVE) {
			p := &c.Containers.CNA.Affected[0]
			p.Versions = append(p.Versions, CVEVersion{Version: "1.5.0", Status: "unaffected"})
		}, "overlaps"},
		{"out of bounds change", func(c *CVE) {
			c.Containers.CNA.Affected[0].Versions[0].Changes = []CVEVersionChange{{At: "3.0.0", Status: "unaffected"}}
		}, "outside version range"},
		{"duplicate changes", func(c *CVE) {
			c.Containers.CNA.Affected[0].Versions[0].Changes = []CVEVersionChange{
				{At: "1.5.0", Status: "unaffected"}, {At: "1.5.0+build", Status: "affected"},
			}
		}, "duplicate status changes"},
		{"empty CVSS vector", func(c *CVE) {
			c.Containers.CNA.Metrics = []CVEMetric{{CVSSV31: &CVECVSS{}}}
		}, "empty CVSS_V3 vector"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cve := testCVE()
			tt.change(&cve)
			got, err := cve.ToOSV()
			if err == nil || !strings.Contains(err.Error(), tt.match) {
				t.Fatalf("ToOSV() error = %v; want %q", err, tt.match)
			}
			if !reflect.DeepEqual(got, OSV{}) {
				t.Fatalf("conversion returned partial result on error: %#v", got)
			}
		})
	}
}

func testCVE() CVE {
	return CVE{
		CVEMetadata: CVEMetadata{CVEID: "CVE-2023-39325", State: "PUBLISHED"},
		Containers: CVEContainers{CNA: CVEContainer{Affected: []CVEAffected{{
			CollectionURL: "https://pkg.go.dev", PackageName: "example.com/library", DefaultStatus: "unaffected",
			Versions: []CVEVersion{{Version: "1.0.0", LessThan: "2.0.0", Status: "affected", VersionType: "semver"}},
		}}}},
	}
}
