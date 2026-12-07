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

#### 



### 6.2 Architecture and ownership

```text
CLI: scan / remediate
        |
        v
Discover modules and workspaces; parse go.mod requirements
        |
        v
OSV batch query: module path + version + ecosystem "Go"
        |
        v
Fetch advisory details; collect aliases; deduplicate per dependency
        |
        v
Enrich: GO record -> fixed version; CVE record -> severity
        |
        +--> Apply filters -> table and optional JSON scan report
        |
        +--> Remediate eligible findings with Go commands
                 |
                 v
             Tidy / workspace sync / read resolved versions
                 |
                 v
             Optional JSON remediation report

User verification: review changes -> tests -> another scan
```

| Component | Responsibility |
| --- | --- |
| [cmd](../cmd/root.go) | Cobra commands, shared flags, configuration, cancellation, and command errors. |
| [Go module utilities](../pkg/gomod/module_discovery.go) | Repository traversal and workspace association; [dependency parsing](../pkg/gomod/packages.go) reads requirements. |
| [Scanner](../pkg/scan/scan.go) | Coordinates per-module scans, filters findings, and prints tables. |
| [Advisory layer](../pkg/advisory/advisory.go) | Provider abstraction, alias grouping, fixed-version enrichment, and severity enrichment. |
| [OSV provider](../pkg/advisory/provider/osvdev/package_query.go) | Batched package queries, pagination, and [advisory detail lookups](../pkg/advisory/provider/osvdev/vuln_query.go). |
| [Cache](../pkg/cache/cache.go) | In-memory advisory-detail records keyed by requested ID and fully enriched module results keyed by `name@version`, reused during the scan. Module results are cached before filtering, including modules with no vulnerabilities; only uncached module versions are sent to discovery. No persistent database or offline mode. |
| [Fixed-version helper](../pkg/osvutils/fixedversion/fixedversion.go) | Matches Go semantic-version intervals to the installed version. |
| [Severity helper](../pkg/osvutils/severity/severity.go) | Parses supported CVSS vectors and derives a rating. |
| [Remediator](../pkg/remediate/remediate.go) | Runs Go commands and records successful upgrade requests, skips, and failures. |
| [Report models](../pkg/models/reports.go) and [report writer](../cmd/report.go) | Define machine-readable results and persist them separately from console output. |

### 6.3 Module discovery and dependency inventory

The tool walks the requested root recursively. Directory exclusions match
directory names, not advisory IDs or package names. It discovers module files,
parses workspace `use` entries, and associates modules encountered under the
root with their workspace. It does not separately traverse an external module
just because a workspace references it.

For each discovered module, it parses direct and indirect `require` entries
from `go.mod`. In the API, a Go **module path** is the package identity; it is not
an arbitrary imported subpackage path.

This approach avoids building the application or invoking another scanner.
The trade-off is that the inventory is not obtained from a fully resolved
`go list` build graph. It does not evaluate function reachability, build tags,
or whether a vulnerable symbol applies to a particular target OS/architecture.
Go runtime/toolchain versions are not added as `stdlib` or `toolchain` queries.

Replacement support is incomplete: the parser has limited handling for
version-qualified `replace` entries, but does not generally resolve replacement
module identities, local replacements, or workspace replacements. These cases
must not be treated as reliable effective dependency inventories.

### 6.4 OSV.dev APIs and payloads

The service base URL is `https://api.osv.dev`. The three relevant stable APIs are:

| Endpoint | Request | Response and use |
| --- | --- | --- |
| `POST /v1/query` | One package identity plus version, or a supported commit query. | Full matching vulnerability objects, optionally with `next_page_token`. Useful for exploration; gocve does not currently use this endpoint. |
| `POST /v1/querybatch` | A `queries` array of package/version or commit queries. | One result per input, in the same order. Matches contain IDs and modification timestamps, not full advisory details. This is gocve's discovery endpoint. |
| `GET /v1/vulns/{id}` | A specific vulnerability identifier in the URL. | One full OSV record for that identifier. Used for aliases, affected ranges, and severity. |

References: [single query][osv-query], [batch query][osv-batch],
and [ID lookup][osv-vuln]. Other OSV experimental APIs are outside this design.

#### Package/version query

The following illustrative batch uses a public dependency. A single-query
request uses the inner query object without the `queries` wrapper.

```json
{
  "queries": [
    {
      "package": {
        "name": "gopkg.in/yaml.v3",
        "ecosystem": "Go"
      },
      "version": "v3.0.0"
    }
  ]
}
```

`package.name` is the module path, `ecosystem` is case-sensitive, and `version`
is the installed version. The API also supports package URLs and commit
queries, but gocve sends module names and versions. Do not combine a versioned
package URL with a top-level `version`.

A representative, shortened batch response is:

```json
{
  "results": [
    {
      "vulns": [
        {
          "id": "GO-2022-0603",
          "modified": "2026-02-04T03:15:39.976408Z"
        },
        {
          "id": "GHSA-hp87-p4gw-j4gq",
          "modified": "2026-09-10T03:49:23.552237462Z"
        }
      ]
    }
  ]
}
```

An empty result object can mean no matches for that input. If it contains a
`next_page_token`, however, the client must continue even if that page has no
vulnerabilities.

The current client:

1. Omits dependency entries with a blank path or version.
2. Splits queries into batches of at most 1,000 dependencies. This is the
   client's batching choice, not a statement of the service's query-count limit.
3. Validates that response count matches query count.
4. Fetches subsequent pages only for inputs with continuation tokens, retaining
   the original input/result association.
5. Fetches advisory details separately and caches successful detail responses.

OSV documents pagination based on result volume: an individual query returning
more than about 1,000 vulnerabilities or a batch exceeding about 3,000 results.
Those are service pagination thresholds, not the client's batch-size setting,
and may change.

#### Advisory details

For example, `GET /v1/vulns/GO-2022-0603` returns a Go advisory whose relevant
fields include the following excerpt:

```json
{
  "id": "GO-2022-0603",
  "modified": "2026-02-04T03:15:39.976408Z",
  "aliases": ["CVE-2022-28948", "GHSA-hp87-p4gw-j4gq"],
  "affected": [
    {
      "package": {
        "name": "gopkg.in/yaml.v3",
        "ecosystem": "Go"
      },
      "ranges": [
        {
          "type": "SEMVER",
          "events": [
            {"introduced": "0"},
            {"fixed": "3.0.0-20220521103104-8f96da9f5d5e"}
          ]
        }
      ]
    }
  ]
}
```

Other useful OSV fields include `summary`, `details`, `references`,
`published`, `withdrawn`, `severity`, and source-specific metadata. An affected
entry may include package-specific severity and Go import/symbol information.
The [OSV models](../pkg/models/osv_schema.go) preserve these fields, but parsing
them does not mean every field is used in matching, filtering, or reporting.

### 6.5 Correlating GO, CVE, and GHSA records

Use declared OSV `aliases` to connect identifiers, not similar descriptions,
numeric suffixes, or matching years. The example above links:

```text
GO-2022-0603 <-> CVE-2022-28948 <-> GHSA-hp87-p4gw-j4gq
```

These identifiers refer to the same issue, but their records can differ in
metadata and in how fixes are represented. `related` and `upstream` are
different OSV relationships and must not automatically be interpreted as
equivalence.

The current [advisory layer](../pkg/advisory/advisory.go):

1. Fetches details for each matched advisory and collects its declared aliases.
2. Builds an undirected alias graph for each module-path/installed-version pair.
3. Merges connected findings, including connections through shared or transitive
   aliases present in that collected graph.
4. Chooses a display ID by priority: CVE, then GO, then GHSA, then other IDs.
   Lexicographic ordering makes selection deterministic within a priority.
5. Retains the collected IDs in the finding's alias list.
   Groups are returned in first-seen input order.

The graph is based on collected records; the client does not recursively fetch
every alias of every alias. Findings in different dependency versions or
different repository modules remain separate.

The chosen display ID is a reporting convention, not a decision that its record
is authoritative for every field. For enrichment, the implementation selects
the first GO ID and first CVE ID from the group. It uses the GO record's
affected ranges and the CVE record's top-level severity. Multiple GO/CVE records
in one group are not comprehensively reconciled.

### 6.6 CVSS, severity, and source selection

CVSS concepts and severity bands are introduced in the
[Vulnerability Overview](#3-vulnerability-overview). In OSV, `severity[].type`
identifies the scoring scheme and `severity[].score` normally contains a vector
string, not a numeric string such as `"7.5"`.

The current [severity helper](../pkg/osvutils/severity/severity.go):

- Supports CVSS v2, v3.0, v3.1, and v4.0 vectors.
- Uses base scores for v2/v3 and the supplied v4 vector, including any threat
  or environmental metrics present. It does not infer local environmental data.
- Selects the highest numeric score among the supplied CVSS assessments. This
  is a tool policy, not a claim that scores across CVSS versions are equivalent.
- Applies the v3 qualitative scale to v2 scores as an explicit normalization;
  the native v2 scale differs.
- Has an Ubuntu-priority fallback when no CVSS assessment is supplied. This is
  a helper capability, not a separate Ubuntu provider in the Go scan workflow.
- Returns UNKNOWN for an empty assessment list. Invalid vectors or unsupported
  assessment types return errors rather than silently becoming UNKNOWN.

Console and JSON findings currently expose the resulting rating, not the
numeric score, vector, assessor, or CVSS version.

#### Verified example: a CVE alias does not guarantee severity

The public records reviewed on 2026-11-30 illustrate why source selection
matters:

| Record for the same issue | Relevant data in the reviewed OSV response |
| --- | --- |
| [GO-2022-0603][example-go] | Go affected range and a fixed pseudo-version; no top-level severity. |
| [CVE-2022-28948][example-cve] | Aliases and vulnerability details; no top-level severity. |
| [GHSA-hp87-p4gw-j4gq][example-ghsa] | Fixed release `3.0.1` and a CVSS v3.1 vector. |

The GHSA record contains:

```json
{
  "severity": [
    {
      "type": "CVSS_V3",
      "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
    }
  ]
}
```

This vector has a base score of **7.5 (HIGH)**. The current tool nevertheless
derives UNKNOWN for this group's severity because it reads the CVE record's
severity and does not fall back to the GHSA record. Consequently, remediation
skips the finding even though an aliased record provides severity and fixes.
Public records can change; this is a dated data example, not a permanent test
fixture or a claim that every OSV CVE record lacks severity.

**Proposed improvement, not current behavior:** preserve assessment provenance
and evaluate severity across appropriate aliased records, including GHSA when
the selected CVE record has none. Define how to handle conflicting assessments
before adding a direct NVD integration. Missing data must remain visible rather
than being treated as low risk.

### 6.7 Selecting a candidate fixed version

An OSV semantic-version range describes affected intervals. `introduced` is
inclusive; `fixed` is exclusive, meaning that the fixed version is not in that
affected interval. `"introduced": "0"` means all versions before the next
boundary. `last_affected` is an inclusive affected endpoint, not a fixed
version, and `limit` is also not a published fix.

The [fixed-version helper](../pkg/osvutils/fixedversion/fixedversion.go) reads
the selected GO record and:

1. Matches the exact module name and `Go` ecosystem.
2. Examines `SEMVER` ranges containing the installed version.
3. Chooses the earliest corresponding fixed boundary across matching intervals.
4. Returns no candidate when no applicable fixed boundary is available.

Comparisons use Go semantic-version utilities, not string ordering. The advisory
layer adds a leading `v` to a selected version for Go commands. A candidate may
be a pseudo-version rather than a tagged release.

This is a candidate for one advisory, not a repository-wide safe-version plan.
Currently there is no fallback to GHSA affected ranges when GO fix data is
absent, no aggregate solver for all vulnerabilities in one dependency, and no
automatic import-path migration for major-version changes.

### 6.8 Remediation sequence and safety

The [remediator](../pkg/remediate/remediate.go) rediscovers the repository layout
and scans each module before modifying it.

1. Apply the configured finding filters.
2. Skip findings without a reported fixed version or with UNKNOWN severity.
3. For each eligible finding, run these commands in the module directory:

   ```text
   go mod download <module>@<fixed-version>
   go get <module>@<fixed-version>
   ```

4. Record each successful upgrade request.
5. Run `go mod tidy` after processing a module, including when it had no
   eligible upgrades. Remediation can therefore change files even without a
   recorded dependency upgrade.
6. If an upgrade succeeded in a workspace member, run `go work sync` in its
   associated workspace directory.
7. Read dependency versions back from `go.mod` after processing, including tidy
   and workspace synchronization, for the change report.

Go's version selection and workspace synchronization can modify other
dependencies and produce a resolved version different from the requested one.
Reports distinguish the scanned previous version, requested version, and
post-processing resolved version. A requirement removed by tidy is reported as
removed; a failure to read versions is an error, not proof of removal.

**Current safety boundary:** this is a mutating, non-transactional workflow.
It stops on processing errors, preserves earlier recorded successes, and does
not roll back files already changed. Failed Go commands can also leave edits.
Several findings for one dependency are processed individually rather than as
one consolidated upgrade plan.

A successful command means that processing completed, not that the application
builds, every advisory was fixed, or the deployment is safe. The user must
review all changes, run tests, and scan again. The tool does not automatically
perform those verification steps.

### 6.9 Reporting and automation contract

Tables remain enabled when JSON output is requested. The separate JSON file is
the structured automation interface, not redirected console output. Full
examples and field descriptions are in the [README](../README.md).

Both report types include `schema_version`, `command`, `completed`, and
`errors`. Errors carry a processing stage and relevant module/package context.
Scan reports contain per-module findings, including successfully scanned modules
with no findings. Remediation reports contain grouped successful upgrade
requests and skipped findings. Changes made indirectly by Go are not fully
enumerated.

With `--json-output`, the command first replaces the destination with an
incomplete report, validating the destination before scanning or remediation.
Final output is written through a temporary file in the same directory and
renamed into place. The parent directory must exist and an existing destination
is overwritten. Use a dedicated report path, never a project input file.

- Execution errors return a nonzero exit code and, when report writing
  succeeds, preserve partial results with `completed: false`.
- A report-writing failure is itself a command error; an existing report must
  not be assumed to represent the latest run.
- A successful scan exits zero even when vulnerabilities are found.
- `completed: true` means execution completed, not zero findings or verified
  remediation. Ignore flags can hide findings from the report.

A CI vulnerability gate must inspect the findings and apply its own policy;
it cannot use a zero exit code alone as a clean security verdict.

### 6.10 Operational considerations and limitations

- **Network and disclosure:** Scanning sends dependency module paths and
  versions to the public OSV API, not source contents. This can include private
  module names; there is no automatic private-module exclusion. Use only where
  that metadata disclosure is approved. Remediation also uses the configured
  Go module proxy, checksum, and download infrastructure.
- **Availability:** OSV requests are cancellation-aware, but the client has no
  configured HTTP timeout or retry/backoff policy. Detail lookups use an
  in-memory cache only; results can change as advisories are updated.
- **Missing records:** A detail lookup returning HTTP 404 currently becomes an
  empty record. Other HTTP and decode failures propagate as errors. Empty
  enrichment can leave UNKNOWN severity or no fixed version; it is not proof
  that the original finding was invalid.
- **Inventory completeness:** Requirements-only scanning, incomplete replacement
  handling, and workspace members outside the traversal root limit coverage.
  Directory-walk errors for individual entries are currently skipped, so a
  completed report is not a proof that every directory was inspected.
- **Advisory interpretation:** Models preserve withdrawn status, package-level
  severity, and review metadata, but the current enrichment does not explicitly
  evaluate all of them. Only top-level severity from the selected CVE record is
  scored. More records in OSV do not automatically mean complete enrichment.
- **Scope and verification:** No toolchain or standard-library scan,
  reachability assessment, aggregate safe-version plan, automatic rollback,
  test execution, or post-remediation scan is implemented.
