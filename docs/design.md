# gocve: Go dependency vulnerability scanning and remediation

## 1. Problem Statement

Engineers need a lightweight, cross-platform tool that can discover Go modules
in a repository, identify known vulnerabilities in their dependencies, and
upgrade eligible dependencies to reported fixed versions. The same workflow
should work on a developer's machine and in automation, without requiring a
particular repository host, container runtime, or Azure DevOps (ADO) pipeline.


## 2. Current solutions

### Scanners

All the scanners except osv-scanner doesn't have support for remediation

| Scanner | Overview | Gaps / Cons |
| --- | --- | --- |
| **govulncheck** | Official Go CLI for source call-path and binary-symbol analysis. Uses the Go database and runs locally or in CI. | Observed issues when running on windows. Reports only GO vuln IDs<br />Reports only vulnerabilities that are used in the code.<br />Associated CVE ID detail needs to be queried by user. |
| **Trivy** | Scans container images, filesystems, Go manifests, and Go binaries, including direct and indirect third-party dependencies. | Missed reporting vulnerabilities for 3rd party modules. Ex: CVE-2026-111497<br /> |
| **Comet** | The author reports accurate findings in an ADO pipeline. | No local binary or automated remediation was available in the evaluated deployment. |
| **OSV-Scanner** | Cross-platform local CLI with Go scanning, OSV.dev advisory data, and experimental guided remediation. | Bulky and slow and observed gaps in detection |

### Remediatiors

Pipeline-based remediation tools typically requires committing configuration to the repository and waiting for a pipeline run to generate a pull request. Without a standalone tool for local validation, onboarding and tweaking becomes cumbersome.


| Remediator | Overview | Gaps / Cons |
| --- | --- | --- |
| **Dependabot** | Supports automatic PR generation by bumping up dependencies | No standalone installer. No support for go workspace and can generate PR for every package / module |
| **Renovate** | Similar to dependabot but supports multiple platforms and high configurable | Configuration / Onboarding is complex |

#### Notes
1. Dependabot: Go workspace support is added for Dependabot in https://github.com/Azure/azure-service-operator/pull/5780. This solution will be evaluated if it meets all requirements |
2. Renovate: Last evaluation was over 1 year ago and configuration was always picked from main branch making it hard to onboard or evaluate quickly.

## 3. Vulnerability Overview

### 3.1 Terminology

- **Vulnerability:** A security weakness in software. An **advisory** is a
  published record describing the weakness, affected software, and any known
  fixes or mitigations.
- **CVE (Common Vulnerabilities and Exposures):** A shared identifier and record
  system for publicly disclosed vulnerabilities. A `CVE-<year>-<number>` ID
  identifies an issue; it does not encode severity or prove that a particular
  application is exploitable.
- **GO ID / GHSA ID:** Identifiers for records in the Go vulnerability database
  and GitHub Security Advisories, respectively. Their formats are
  `GO-<year>-<entry>` and `GHSA-xxxx-xxxx-xxxx`. They can be aliases of a CVE ID,
  but not every advisory has a CVE.
- **OSV (Open Source Vulnerability):** A JSON interchange format for advisory
  IDs, aliases, affected packages and versions, severity, and references.
  **OSV.dev** is an aggregation service using that format; **OSV-Scanner** is a
  scanning tool. The format, service, and scanner are distinct.
- **NVD (National Vulnerability Database):** NIST's database of CVE records and
  enrichment, such as severity assessments and affected-product information.
  It is distinct from the CVE List.
- **Alias:** Another identifier for the same vulnerability. An issue may have
  GO, CVE, and GHSA records without representing three separate vulnerabilities.
  OSV's `related` and `upstream` relationships do not necessarily mean alias
  equivalence.



#### Reporting

![Vulnerability Reporting](.images/vuln-reporting.png)

#### Severity and CVSS

The **Common Vulnerability Scoring System (CVSS)** is maintained by FIRST. It
represents technical vulnerability characteristics using a vector and a score
from 0.0 to 10.0. A v3.1 vector encodes factors including attack vector,
complexity, privileges, user interaction, scope, and confidentiality, integrity,
and availability impact. It is not a probability of exploitation or a complete
assessment of business risk. See the [v3.1][cvss-v3] and [v4.0][cvss-v4]
specifications.

CVSS assessments can be published in CVE records, NVD enrichment, and GitHub
advisories. They are **not guaranteed in every CVE record**, and different
assessors or versions can produce different scores. A CVE ID alone cannot be
converted into a score.

For CVSS v3.x and v4.0, the qualitative bands are:

| Score | Rating |
| --- | --- |
| 0.0 | NONE |
| 0.1-3.9 | LOW |
| 4.0-6.9 | MEDIUM |
| 7.0-8.9 | HIGH |
| 9.0-10.0 | CRITICAL |
| No assessment | UNKNOWN, not a CVSS score |

### 3.2 Vulnerability databases and their distinctive details

These systems are related, but they are not interchangeable databases or
independent votes on whether an issue exists. The details below describe their
distinctive roles and strengths, not fields that are necessarily exclusive to
one source: databases can import and enrich each other's records.

| Database / service | Role and typical identifier | Distinctive details and limitations |
| --- | --- | --- |
| **GitHub Advisory Database / GHSA** | Package-aware advisories using `GHSA-xxxx-xxxx-xxxx`, also available in OSV format. | Reviewed advisories map issues to supported ecosystems, including Go, with affected/patched versions and available CVSS assessments. Can carry CVE and GO aliases. Review status and data completeness matter. |
| **Go vulnerability database** (`vuln.go.dev`) | Go-specific advisory database using OSV JSON. Entries use `GO-<year>-<entry>`. | Go module paths, version ranges, fixed boundaries, aliases, and often affected import paths/symbols and OS/architecture constraints. Distinguishes reviewed and unreviewed records. Deliberately avoids severity labels. |
| **CVE Program / CVE List** | Common identifiers and records published by CNAs. IDs use `CVE-<year>-<number>`. | Shared identity, descriptions, affected products/versions, and references across ecosystems. Records can include CVSS assessments, but precise Go module mapping and scores are not guaranteed. |
| **NVD** | NIST's vulnerability database. Reuses CVE IDs rather than assigning a separate NVD ID. | Adds enrichment such as CVSS, CWE classifications, and CPE applicability. Product-oriented information is useful for context but is not a native Go module/version index. Enrichment availability and timing vary. |
| **OSV.dev** | Aggregates advisories and exposes package/version and ID lookup APIs. | A common API and format across source databases, preserving GO, CVE, GHSA, and other source identifiers. Some records use `OSV-...`; records do not all receive a new OSV-prefixed ID. Available metadata depends on the source record. |


## 4. Goals

These are draft goals inferred from the repository, not finalized acceptance
criteria.

| Goal | Current implementation |
| --- | --- |
| Run locally across platforms with minimal setup. | Release configuration targets Windows, Linux, and macOS on AMD64 and ARM64, with CGO disabled. Prebuilt scans do not require a local Go installation; remediation does. |
| Support repositories with multiple modules and workspaces. | Recursively discovers `go.mod` and `go.work`, associates discovered modules with workspaces, and supports directory-name exclusions. |
| Produce understandable, deduplicated findings. | Correlates aliases per dependency version and reports an identifier, severity, installed version, and candidate fixed version. |
| Support a repeatable remediation workflow. | Downloads and requests reported fixed versions through Go commands, tidies modules, and synchronizes affected workspaces. Verification remains a separate user step. |

Lightweight means a focused interface and no requirement to install another
scanner, run a container, or download a full vulnerability database.

### Current non-goals

- Reachability analysis, exploit prediction, or organization-specific risk scoring.
- Scanning container layers, operating-system packages, or non-Go ecosystems.
- Detecting or upgrading the Go standard library or toolchain.
- Source-code patches, automatic major-import-path migrations, or compatibility
  fixes for an upgraded dependency.
- Hosting an advisory database, offline scanning, automatic pull requests, or
  replacing enterprise security governance.

Known follow-up areas are recorded in [TODO.md](../TODO.md), including toolchain
support, replacement handling, tests, and error-handling policy.

## 5. Usage

The [README](../README.md) is the authoritative CLI reference. The high-level
workflow is:

1. **Install:** Download the appropriate release archive and put the executable
   on `PATH`, or install with Go:

   ```powershell
   go install github.com/bgriddaluru/gocve@latest
   ```

2. **Scan:** Run from the repository root or specify a path:

   ```powershell
   gocve scan --path "C:\src\myrepo" --skip-dirs vendor,testdata
   ```

3. **Review and prepare:** Inspect findings, commit or back up existing changes,
   and ensure a compatible Go toolchain is on `PATH`.

4. **Remediate:** Scan and attempt eligible upgrades:

   ```powershell
   gocve remediate --path "C:\src\myrepo"
   ```

5. **Verify:** Review dependency-file changes, run the target project's tests
   from each affected module directory, and scan again:

   ```powershell
   go test .\...
   gocve scan
   ```

Both commands support `--json-output` for a separate report file.
`--ignore-unfixed` and `--ignore-unknown-severity` filter findings; they do not
make the excluded vulnerabilities safe. Remediation already skips findings
without a fixed version or with `UNKNOWN` severity. It has no confirmation
prompt, automatic rollback, test run, or post-upgrade scan.

## 6. Design

### 6.1 Advisory data access

#### Primary: OSV.Dev

OSV.dev is an open source aggregated vulnerability database and service. It fits the requirement of being  lightweight, repository-focused workflow for the following reasons:

- **Aggregated advisory data:** It brings together records from sources
  including the Go vulnerability database and GitHub Advisory Database, as well
  as converted CVE/NVD data. gocve can retrieve complementary source records
  through one service instead of maintaining separate database integrations.
- **Native dependency queries:** `POST /v1/query` accepts a package ecosystem,
  module path, and version. This matches the dependency inventory gocve reads
  from module requirements, without first mapping modules to CPE product names.
- **Batch lookups:** `POST /v1/querybatch` accepts multiple dependencies in a
  JSON request and returns results in input order. gocve uses this endpoint to
  avoid issuing a separate discovery request for every dependency. It still
  follows pagination and retrieves full advisory details separately.
- **Consistent records and aliases:** `GET /v1/vulns/{id}` retrieves available
  records in the OSV schema, preserving source IDs, aliases, affected ranges,
  and severity assessments when supplied. This supports correlating GO, CVE,
  and GHSA views without implementing a parser for each source format.
- **No Rate Limiting**: No rate limiting on queries.
- **OSV Format**: Provides vulnerability data in OSV format

#### Secondary: CVEList5 and GoVulnDB

Some CVE details are not populated in osv.dev. So these details are queried from 

**CVE List 5** - CVE cache of the official CVE List in CVE JSON 5 format

**Go Vulnerability DB** - Go package vulnerabilities

### 6.2 Architecture

![Architecture](.images/gocve-architecture.png)

### 6.3 Vulnerability Discovery

#### vulnDiscovery

Only OSV.dev is currently used for vulnerability discovery, through
`POST https://api.osv.dev/v1/querybatch`. It matches Go module paths and
installed versions to vulnerability IDs. Results can be paginated even for a
single module; the client follows continuation tokens and combines all pages.

#### vulnDetail

Vulnerability details come from OSV.dev, the Go vulnerability database, and
CVE List V5:

| Provider | Endpoint |
| --- | --- |
| OSV.dev | `GET https://api.osv.dev/v1/vulns/{id}` |
| Go vulnerability database | `GET https://vuln.go.dev/ID/{id}.json` |
| CVE List V5 | `GET https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{id}.json` |

Each detail lookup tries OSV.dev first. If it fails, `GO-` IDs fall back to the
Go database and `CVE-` IDs to CVE List V5; other IDs have no fallback.
The CVE bucket replaces the final three digits of the numeric ID with `xxx`.
Records are returned in the OSV model for Advisory to enrich findings with
aliases, affected ranges, fixed versions, and severity.

### 6.4 Remediation steps

The [remediator](../pkg/workflow/remediate.go) performs these steps:

1. Discover module manifests and their associated workspaces.
2. Scan each module and apply the configured finding filters.
3. Skip dependencies without a reported fixed version, or excluded by configured
   severity and vulnerability-ID filters; record skip reasons.
4. For each eligible dependency, run `go mod download <module>@<fixed-version>`
   followed by `go get <module>@<fixed-version>`, using its summary fixed version.
5. Record each successful upgrade request in the report.
6. Run `go mod tidy` in the module directory only if an upgrade succeeded.
7. Run `go work sync` in the associated workspace, if any, after updating the module.
