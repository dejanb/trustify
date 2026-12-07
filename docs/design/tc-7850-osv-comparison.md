# TC-7850: how OSV handles Lightwell and upstream relationships

Implementation checklist:
[TC-7850 upstream-table implementation plan](tc-7850-upstream-implementation-plan.md).

Checked on 2026-12-03 using current OSV.dev source, public website pages, and
seven live package queries through `POST https://api.osv.dev/v1/querybatch`.
Source inspection is pinned to OSV.dev commit
`578e626ac5005dea633814767d3b0b0f7f85e8ab`; this is not a claim that the live
service advertises that deployment revision. No Trustify implementation changed.

## Findings

OSV.dev preserves each source record under its own identifier, stores upstream
relationships separately from aliases, and matches package records within their
ecosystem. It does not replace the RHLW record with its CVEs in package query
responses. Its website shows both directions of the relationship.

This supports retaining Trustify's source keys and upstream table. It does not
establish that a generic upstream-to-CVE rename on every API is OSV's behavior.
A CVE-centric remediation view is a Trustify policy built on that relationship.

## Record and relationship storage

The public record is available as a
[human-readable page](https://osv.dev/vulnerability/RHLW-2026-25b237f54b4f9d3d)
and through the
[record API](https://api.osv.dev/v1/vulns/RHLW-2026-25b237f54b4f9d3d).
The API returned:

```text
id: RHLW-2026-25b237f54b4f9d3d
aliases: []
upstream:
  CVE-2026-13769
  CVE-2026-18654
  GHSA-hqvf-45jj-mccq
  GHSA-wfp6-f47h-hxc3
affected package:
  ecosystem: Red Hat Lightwell:PyPI
  name: awscli
  purl: pkg:pypi/awscli
```

The stored full record and its matching index are distinct. The current
[Datastore model definitions](https://github.com/google/osv.dev/blob/578e626ac5005dea633814767d3b0b0f7f85e8ab/go/internal/database/datastore/models.go#L27)
include:

- `Vulnerability`: source identity and `AliasRaw`, `RelatedRaw`, `UpstreamRaw`.
- `AffectedVersions`: `VulnID`, `Ecosystem`, `Name`, versions, and range events.
- `AliasGroup`: identifiers treated as aliases.
- `UpstreamGroup`: source `VulnID`, `UpstreamIDs`, and an upstream hierarchy.

The [relations worker](https://github.com/google/osv.dev/blob/578e626ac5005dea633814767d3b0b0f7f85e8ab/go/cmd/relations/upstream.go#L32)
computes transitive upstream relationships. This is a directed graph, not an
alias equivalence class. These storage facts come from source inspection, not
direct access to OSV's database.

## Matching retains the ecosystem

In
[`MatchPackages` / `buildVersionMatcher`](https://github.com/google/osv.dev/blob/578e626ac5005dea633814767d3b0b0f7f85e8ab/go/internal/database/datastore/vulnerability_matching.go#L167),
OSV selects matching package names and filters `AffectedVersions.ecosystem` by
the requested ecosystem before evaluating versions. A plain PURL query is parsed
into an ecosystem/name/version query.

The
[Lightwell ecosystem implementation](https://github.com/google/osv.dev/blob/578e626ac5005dea633814767d3b0b0f7f85e8ab/go/osv/ecosystem/red_hat_lightwell.go)
delegates version ordering to the native Maven or Python implementation. Sharing
a version comparator does not remove the ecosystem filter.

The important distinction is therefore:

```text
PyPI / awscli
Red Hat Lightwell:PyPI / awscli
```

The same `pkg:pypi/awscli` value in a record does not make an ordinary PyPI query
search all downstream ecosystems.

## Live results for the example

All seven query results were complete: no next-page tokens were returned.
“Upstream records” below means the five IDs listed after the table; it does not
mean five distinct flaws.

| Query identity | Version | Result IDs |
| --- | --- | --- |
| `PyPI / awscli` | `1.42.47` | Five upstream records; no RHLW record |
| `PyPI / awscli` | `1.42.47+rhlw.1` | The same five upstream records; no RHLW record |
| `Red Hat Lightwell:PyPI / awscli` | `1.42.47` | `RHLW-2026-25b237f54b4f9d3d` |
| `Red Hat Lightwell:PyPI / awscli` | `1.42.47+rhlw.1` | No affected records |
| `Red Hat Lightwell:PyPI / awscli` | `1.42.46` | `RHLW-2026-25b237f54b4f9d3d` |
| `Red Hat Lightwell:PyPI / awscli` | `1.45.26+rhlw.1` | No affected records |
| `pkg:pypi/awscli@1.42.47+rhlw.1` | Embedded in PURL | The same five upstream records; no RHLW record |

The five upstream record IDs were:

```text
GHSA-747p-wmpv-9c78
GHSA-hqvf-45jj-mccq
GHSA-wfp6-f47h-hxc3
PYSEC-2026-3548
PYSEC-2026-3627
```

The live database contains more records than Trustify's reduced S19 fixture.
These numbers should not be compared directly with S19's two-CVE expectation.

The older `1.42.46` version matches the Lightwell record's `introduced: 0`
range. OSV does not restrict that match to `backport_base_version`. Returning no
affected records for the fixed build is not a separate positive VEX `fixed`
statement or a guarantee about every possible vulnerability.

The public record API had also expanded the source's `versions: ["1.42.47"]`
to 2,297 affected version strings. Its range and Lightwell metadata remained
available. A consumer must not treat the enriched versions list as a list of
same-base replacement targets.

Example read-only request from the checked batch:

```sh
curl --silent --show-error \
  -H 'Content-Type: application/json' \
  --data '{"package":{"name":"awscli","ecosystem":"Red Hat Lightwell:PyPI"},"version":"1.42.47"}' \
  https://api.osv.dev/v1/query
```

The API contract is documented at
[`POST /v1/query`](https://google.github.io/osv.dev/post-v1-query/).
The probe executed the equivalent cases through `querybatch`, whose results
contain matching record IDs. The matching code and response hydration retain
those IDs rather than replacing them with upstream CVEs.

## Website navigation

The [RHLW page](https://osv.dev/vulnerability/RHLW-2026-25b237f54b4f9d3d)
keeps RHLW as its main identity and lists the two CVEs and two GHSAs under
**Upstream**.

The [CVE-2026-13769 page](https://osv.dev/vulnerability/CVE-2026-13769)
separately shows GHSA/PYSEC aliases and **Downstream** relationships, including
12 RHLW advisories in the inspected page. The GHSA page also exposes downstream
relationships.

The
[reverse lookup](https://github.com/google/osv.dev/blob/578e626ac5005dea633814767d3b0b0f7f85e8ab/go/internal/database/datastore/relations.go#L130)
queries `UpstreamGroup.upstream_ids` for the upstream identifier. The
[website handler](https://github.com/google/osv.dev/blob/578e626ac5005dea633814767d3b0b0f7f85e8ab/go/internal/website/vulnerability.go)
loads upstream and downstream hierarchies separately from the vulnerability
record. This is a direct precedent for using Trustify's existing upstream table
to expose Lightwell advisories on a CVE page without rekeying stored statuses.

## OSV-Scanner explicitly separates upstream from aliases

[OSV-Scanner PR #3147](https://github.com/google/osv-scanner/pull/3147), merged
2026-10-12, removed upstream IDs from its alias-grouping input. The stated reason
is that treating upstream as aliases is incorrect and can hide vulnerabilities.
Current `internal/grouper/grouper_models.go` uses the record ID and aliases,
without appending upstream IDs. There remains a separate legacy USN-related-ID
exception; this is not generic upstream grouping.

Why this matters for a multi-CVE bundle:

```text
RHLW points to CVE-A and CVE-B.

Alias merging:
  RHLW = CVE-A = CVE-B
  Incorrectly collapses distinct flaws into one group.

CVE-centric remediation expansion:
  CVE-A has a fix offered by RHLW.
  CVE-B has a fix offered by RHLW.
  Preserves two flaws and the common source advisory.
```

These are different operations. The scanner fix is a warning against the first,
not proof that the second is invalid. OSV-Scanner itself was source-reviewed;
no local scanner execution or claim about automatic Lightwell detection was
made in this investigation.

## Consequences for TC-7850

1. Retaining RHLW source records is consistent with OSV. Calling their mere
   existence a storage-model error was too categorical.
2. Keep using `advisory_vulnerability_upstream` for CVE detail/navigation and
   finding-to-remediation traversal. No rekeying is needed for those links.
3. A CVE-centric Lightwell view can expand a bundle into separate addressed CVEs,
   preserving the original advisory and assessment provenance. It is not a
   generic alias rule for all OSV downstream records.
4. Separate catalog/source-record counts from underlying-flaw counts. OSV's
   package API returns matching records; it does not supply Trustify's desired
   cross-source CVE verdict/count policy.
5. Applicability still needs explicit work: Trustify's base-PURL matching loses
   an ecosystem distinction that OSV retains. The live ordinary-PyPI query also
   demonstrates that OSV does not automatically suppress upstream reports for a
   patched Lightwell build.
6. OSV supplies useful storage, matching, and navigation precedents, but not an
   existing vendor-remediation verdict algorithm we can copy wholesale. The
   chosen Trustify resolution and presentation policy must be tested on both
   0.7 and main.

The read-only probe and raw responses were saved locally under
`/private/tmp/tc7850-osv-research/`; the probe script is
`/private/tmp/tc7850-osv-probe.py`.
