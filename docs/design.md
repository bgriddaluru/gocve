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
| **govulncheck** | Official Go CLI for source call-path and binary-symbol analysis. Uses the Go database and runs locally or in CI. | Observed issues when running on windows. Reports only GO vuln IDs. Associated CVE ID detail needs to be queried by user. |
| **Trivy** | Scans container images, filesystems, Go manifests, and Go binaries, including direct and indirect third-party dependencies. | Oobserved missing third-party CVEs. |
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

Sources: [govulncheck documentation][govulncheck],
[Go severity policy][go-security], [Trivy Go coverage][trivy-go],
[OSV-Scanner installation][osv-install], and
[OSV-Scanner guided remediation][osv-fix].

### Interpreting differences between reports

- **govulncheck:** Its source analysis uses a particular Go build configuration
  and vulnerable-function information to reduce noise. A dependency-version
  scanner may report an advisory that does not affect reachable application
  code. Conversely, static analysis has documented limitations, including
  reflection. Neither report should be interpreted without its analysis scope.
- **Trivy:** It explicitly supports third-party Go modules. For modern Go
  manifests it reads direct and indirect requirements from `go.mod`; database
  coverage, scan target, detected version, configuration, and advisory timing
  can all affect results. Its documented main-module and binary limitations
  also matter. Reproduce the author's missing findings with a pinned scanner
  version, advisory IDs, and input revision before attributing a cause.
- **OSV-Scanner:** Calling OSV.dev's API does not require installing the scanner
  or hosting the database. gocve reuses this API rather than building a new
  vulnerability database. Its narrower Go-specific interface is a design
  choice, not evidence that OSV-Scanner requires containers or cannot run
  locally.

### Microsoft proprietary and hosted solutions

Comet is included because it is part of the author's engineering experience.
No authoritative public documentation was located for the exact tool and
deployment described. An owner-approved internal reference and an evaluation
date are needed before treating its installation, coverage, or remediation
constraints as established product facts.

Separately, Microsoft's publicly documented
[GitHub Advanced Security dependency scanning for Azure DevOps][ado-scanning]
provides pipeline-based detection, alerts, and remediation guidance. Its
documentation also describes Copilot Autofix for supported dependency alerts.
It should not be assumed to be the same product as Comet, nor should a
no-remediation observation about Comet be generalized to all Microsoft tooling.
The relevant distinction for gocve is an independent, local Go CLI rather than
a hosted alert-management workflow.

**Positioning:** gocve offers a focused Go-module scan-and-upgrade workflow.
It complements reachability analysis and enterprise scanners; it is not
currently demonstrated to have more complete detection or lower resource usage
than those tools. A future comparison should use the same dependency inputs,
database timestamps, and treatment of aliases, and measure detection, upgrade
success, binary size, runtime, and memory separately.

## 3. Vulnerability Overview

### 3.1 Terminology

- **Vulnerability:** A security weakness in software. An **advisory** is a
  published record describing the weakness, affected software, and any known
  fixes or mitigations.
- **CVE (Common Vulnerabilities and Exposures):** A shared identifier and record
  system for publicly disclosed vulnerabilities. A `CVE-<year>-<number>` ID
  identifies an issue; it does not encode severity or prove that a particular
  application is exploitable.
- **CNA (CVE Numbering Authority):** An organization authorized to assign CVE
  identifiers and publish records within its scope.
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

See the [CVE record format][cve-schema], [OSV schema][osv-schema],
[Go database specification][go-db], [GitHub advisory documentation][ghsa],
and [NVD explanation][nvd-faq].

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
| **Go vulnerability database** (`vuln.go.dev`) | Go-specific advisory database using OSV JSON. Entries use `GO-<year>-<entry>`. | Go module paths, version ranges, fixed boundaries, aliases, and often affected import paths/symbols and OS/architecture constraints. Distinguishes reviewed and unreviewed records. Deliberately avoids severity labels. |
| **CVE Program / CVE List** | Common identifiers and records published by CNAs. IDs use `CVE-<year>-<number>`. | Shared identity, descriptions, affected products/versions, and references across ecosystems. Records can include CVSS assessments, but precise Go module mapping and scores are not guaranteed. |
| **NVD** | NIST's vulnerability database. Reuses CVE IDs rather than assigning a separate NVD ID. | Adds enrichment such as CVSS, CWE classifications, and CPE applicability. Product-oriented information is useful for context but is not a native Go module/version index. Enrichment availability and timing vary. |
| **GitHub Advisory Database / GHSA** | Package-aware advisories using `GHSA-xxxx-xxxx-xxxx`, also available in OSV format. | Reviewed advisories map issues to supported ecosystems, including Go, with affected/patched versions and available CVSS assessments. Can carry CVE and GO aliases. Review status and data completeness matter. |
| **OSV.dev** | Aggregates advisories and exposes package/version and ID lookup APIs. | A common API and format across source databases, preserving GO, CVE, GHSA, and other source identifiers. Some records use `OSV-...`; records do not all receive a new OSV-prefixed ID. Available metadata depends on the source record. |

See the [Go database specification][go-db], [CVE record format][cve-schema],
[NVD explanation][nvd-faq], [GitHub advisory documentation][ghsa], and
[OSV data sources][osv-data].

#### Go vulnerability database details

The `vulndetail/provider/govulndb` client implements the vulnerability-detail
provider interface using `GET https://vuln.go.dev/ID/{GO-ID}.json`. The
[official API specification][go-db] also documents `.json.gz` responses and the
`/index/db.json`, `/index/modules.json`, and `/index/vulns.json` endpoints.
Individual records are already OSV, so the client decodes directly into the
existing model without a separate Go database model or conversion.

The provider validates GO IDs and honors request contexts. The advisory layer
caches successful vulnerability-detail lookups by requested ID, including
records returned by fallback providers; providers do not access the cache.
HTTP failures (including 404), invalid JSON, mismatched IDs, and withdrawn
records return errors and are not cached. Module identities, aliases, and
affected/fixed version events are preserved. In particular, standard-library
and Go command entries use `stdlib` and `toolchain`, respectively.
Missing severity remains absent; the provider does not invent a CVSS score or
follow aliases to another source. Extra OSV fields outside the current model
are ignored. Provider selection remains unchanged, with OSV.dev as the default.

#### CVE-to-OSV normalization

The `vulndetail/provider/cvelistv5` client implements the vulnerability-detail
provider interface using raw JSON from the official CVE List repository:
`https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{id}.json`.
The bucket replaces the final three numeric ID digits with `xxx`, preserving
leading zeros (for example, `CVE-2014-0160` uses `2014/0xxx`).
The client validates IDs, honors request contexts, and converts records to OSV.
Successful results are cached by the advisory layer, not the provider. HTTP failures,
including 404, and decoding/conversion failures return errors; unlike the
existing OSV.dev provider, a missing record is not an empty successful result.
The default provider remains OSV.dev; this client is not yet wired into selection.

`models.CVE.ToOSV` converts the subset of CVE JSON 5.x represented by
`models.OSV`; it does not fetch records or change the configured provider.
The model retains only CVE ID/state, affected package/version data, CVSS vectors,
and reference URLs. ID/state are needed to identify records and reject withdrawn
entries. It uses CNA affected entries and collects CVSS v2/v3/v4 vectors from
both CNA and ADP containers. Existing severity utilities derive numeric scores
and ratings from these vectors. Other metrics, such as SSVC, are not converted.

Only Go package identities are supported: `packageName` with a recognized Go
collection URL (`https://pkg.go.dev` or `https://golang.org/pkg`), or a
versionless `pkg:golang/` PURL. Package/import paths are preserved, not guessed
to be module roots. Product names are not used to invent package identities.
Recognized GO/GHSA advisory references are treated as aliases:
recognized URLs are `pkg.go.dev/vuln/GO-...`, `vuln.go.dev/ID/GO-...` (with or
without `.json`), and GitHub global or repository security advisory URLs.
Aliases from CNA/ADP references are deduplicated; arbitrary links are ignored.
References alone do not guarantee that advisories describe the same issue.

Explicit affected versions and semver ranges are converted, including inclusive
upper bounds, unbounded ranges, and sorted status changes. Exclusive boundaries
become OSV `limit` events and inclusive boundaries become `last_affected`;
neither is promoted to a reported fix. Disjoint affected intervals remain
separate OSV ranges. Rejected records, unknown version statuses, overlapping
version entries, default-affected products, and unsupported identities/version
schemes return errors rather than incomplete successful results. Missing CVSS
data remains absent. Descriptions, provider metadata, and applicability
constraints are not retained, and reference URLs are used only for aliases.

**Why consult multiple record views?** They contain complementary information:
Go-specific affected ranges and symbols can be more actionable for Go modules,
while an aliased CVE or GHSA record may supply severity. Different curation
policies, publication times, and mappings can also produce differences in
coverage. Aliases help connect these views; they do not guarantee that every
source has every field or has synchronized the latest update.

The Go project's [severity-policy FAQ][go-severity] confirms that the Go database
deliberately does not assign labels such as LOW or CRITICAL because impact
depends heavily on application context. Missing severity means **unknown**,
not LOW and not zero.

### 3.3 Sample CVEs and scenarios

To be filled in by the author with sample CVEs illustrating different scenarios.

1. [GO-2026-6888](https://pkg.go.dev/vuln/GO-2026-6888) - Have associated CVE. 
2. [GO-2026-5932](https://pkg.go.dev/vuln/GO-2026-5932) - No associated CVE. So severity is unknown.
3. [GO-2026-6974](https://pkg.go.dev/vuln/GO-2026-6974) - Govulncheck didn't report it our repo because the affected code path was not called. However scanners like trivy still reports it because the pacakge version is reported as affected.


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

#### Database options

The databases serve different purposes. The Go database and GitHub Advisory
Database provide ecosystem-specific package and version information. The CVE
List provides common vulnerability identities, while NVD adds product-oriented
enrichment. OSV.dev aggregates advisory records from multiple sources and
provides a common interface for looking them up.

A scanner can either download advisory data and match dependencies locally or
send dependency identities to a provider's query API. The comparison below
describes provider capabilities, not integrations already implemented in gocve.
Package queries mean Go module paths and installed versions, not searches for
an already-known CVE identifier.

| Provider | Database download | Single-package query | Multi-package query |
| --- | --- | --- | --- |
| **Go vulnerability database** | `https://vuln.go.dev/vulndb.zip` contains indexes and OSV records. | No dedicated package/version endpoint; use the module index and match advisory ranges locally. | Match multiple dependencies locally against the same index and records. |
| **GitHub Advisory Database / GHSA** | Public Git repository of OSV JSON records. | REST `/advisories` with `ecosystem=go` and `affects=package@version`. | Multiple `affects` filters, up to 1,000 packages subject to URL-length limits. |
| **CVE Program / CVE List** | Git repository, daily baseline ZIPs, and hourly delta ZIPs. | No OSV-style matching service; implement package identification and version matching locally. | Requires client-side indexing and matching across downloaded records. |
| **NVD** | Compressed JSON feeds with recent/modified updates. | Product/CPE searches, not native Go module/version matching. | Supports multiple known CVE IDs, not a native multi-package query. |
| **OSV.dev** | Full-database or per-ecosystem ZIP, including Go; modification indexes support updates. | Native matching through `POST /v1/query`. | Native matching through `POST /v1/querybatch`. |

#### Why OSV.dev is chosen

OSV.dev fits gocve's lightweight, repository-focused workflow for the following
reasons:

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
- **Minimal local setup:** Online queries do not require installing another
  scanner or downloading and maintaining a complete advisory database.
  Published data exports also provide an option for a future offline design;
  gocve does not currently implement that mode.

The alternatives remain useful. The Go database is a strong source of
Go-specific ranges and symbol information, but a direct integration would need
client-side version matching and a separate severity source. CVE and NVD are
useful for identity and enrichment rather than native Go dependency discovery.
GitHub is a viable package-query provider, including multi-package queries,
but supplies its advisory view rather than OSV.dev's aggregation across
sources. Its API returns a combined, paginated list that clients must associate
with their input dependencies.

The choice is therefore based on aggregation, package-aware APIs, and reduced
integration work, not a claim that OSV.dev is always more accurate or faster
than the alternatives.

#### Current integration and trade-offs

OSV.dev is gocve's only configured network advisory provider. The tool looks up
different source records through that service; it does not independently call
the Go database, CVE Services, NVD, or GitHub APIs.

Aggregation does not guarantee complete or synchronized metadata. gocve still
needs alias correlation and source-selection logic, and currently has no
direct-NVD fallback when an OSV record lacks a CVSS assessment. Online scanning
also requires service availability and discloses dependency module paths and
versions to OSV.dev. These trade-offs remain even though local database
maintenance is avoided.

Sources: [OSV exports][osv-data], [OSV query][osv-query] and
[batch query][osv-batch], [Go database API and download][go-db],
[GitHub advisory API][ghsa-api] and [data repository][ghsa-data],
[NVD API][nvd-api] and [feeds][nvd-feeds], and
[CVE List downloads][cve-downloads].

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

### 6.11 Open design decisions

These are follow-up decisions, not changes introduced by this document:

1. Finalize goals and measurable lightweight-tool budgets.
2. Reproduce the author's Trivy report differences and attach an approved
   reference for the evaluated Comet deployment.
3. Define severity-source precedence, provenance reporting, and fallback
   behavior when CVE data lacks CVSS but GHSA data has it.
4. Decide whether UNKNOWN severity should continue to block otherwise fixable
   upgrades. Unknown is missing information, not evidence of low impact.
5. Resolve effective dependency identities for replacements/workspaces and add
   standard-library and toolchain handling.
6. Consolidate findings into one verified target per dependency, including
   multi-CVE groups, fix disagreements, and compatibility constraints.
7. Define stricter completeness/error semantics, timeouts, retries, dry-run or
   rollback expectations, and optional post-upgrade verification.

### 6.12 References

Public capabilities and example records were reviewed on 2026-11-30. Upstream
documentation and advisory data evolve.

- [govulncheck command documentation][govulncheck]
- [Go vulnerability management and severity rationale][go-security]
- [Go vulnerability database API and schema][go-db]
- [Trivy Go coverage and data sources][trivy-go]
- [OSV-Scanner installation][osv-install]
- [OSV-Scanner experimental guided remediation and supported ecosystems][osv-fix]
- [OSV.dev database exports and update indexes][osv-data]
- [Microsoft dependency scanning for Azure DevOps][ado-scanning]
- [CVE JSON record format][cve-schema]
- [CVE List database downloads and deltas][cve-downloads]
- [NVD CVE enrichment FAQ][nvd-faq]
- [NVD vulnerability APIs][nvd-api]
- [NVD database feeds][nvd-feeds]
- [GitHub Advisory Database concepts][ghsa]
- [GitHub global advisory API and package filters][ghsa-api]
- [GitHub Advisory Database OSV records][ghsa-data]
- [OSV schema][osv-schema]
- [OSV single-package query API][osv-query]
- [OSV batch query API and pagination][osv-batch]
- [OSV advisory lookup API][osv-vuln]
- [FIRST CVSS v3.1 specification][cvss-v3]
- [FIRST CVSS v4.0 specification][cvss-v4]
- Example records: [GO-2022-0603][example-go],
  [CVE-2022-28948][example-cve], and [GHSA-hp87-p4gw-j4gq][example-ghsa].

[govulncheck]: https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck
[go-security]: https://go.dev/doc/security/vuln/
[go-severity]: https://go.dev/doc/security/vuln/
[go-db]: https://go.dev/doc/security/vuln/database
[trivy-go]: https://trivy.dev/docs/latest/coverage/language/golang/
[osv-install]: https://google.github.io/osv-scanner/installation/
[osv-fix]: https://google.github.io/osv-scanner/experimental/guided-remediation/
[osv-data]: https://google.github.io/osv.dev/data/
[ado-scanning]: https://learn.microsoft.com/en-us/azure/devops/repos/security/github-advanced-security-dependency-scanning?view=azure-devops
[cve-schema]: https://github.com/CVEProject/cve-schema/blob/main/schema/CVE_Record_Format.json
[cve-downloads]: https://github.com/CVEProject/cvelistV5#how-to-download-the-cve-list
[nvd-faq]: https://nvd.nist.gov/general/faq-sections/cve-faqs
[nvd-api]: https://nvd.nist.gov/developers/vulnerabilities
[nvd-feeds]: https://nvd.nist.gov/vuln/data-feeds
[ghsa]: https://docs.github.com/en/code-security/concepts/vulnerability-reporting-and-management/github-advisory-database
[ghsa-api]: https://docs.github.com/en/rest/security-advisories/global-advisories
[ghsa-data]: https://github.com/github/advisory-database
[osv-schema]: https://ossf.github.io/osv-schema/
[osv-query]: https://google.github.io/osv.dev/post-v1-query/
[osv-batch]: https://google.github.io/osv.dev/post-v1-querybatch/
[osv-vuln]: https://google.github.io/osv.dev/get-v1-vulns/
[cvss-v3]: https://www.first.org/cvss/v3.1/specification-document
[cvss-v4]: https://www.first.org/cvss/v4.0/specification-document
[example-go]: https://api.osv.dev/v1/vulns/GO-2022-0603
[example-cve]: https://api.osv.dev/v1/vulns/CVE-2022-28948
[example-ghsa]: https://api.osv.dev/v1/vulns/GHSA-hp87-p4gw-j4gq