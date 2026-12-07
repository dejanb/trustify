# TC-7850: implementation plan using the upstream table

Status: ready for implementation; no production changes made by this plan.

This is the current implementation plan from the TC-7850 discussion. It replaces
the earlier suggestions to rekey Lightwell ingestion or introduce a new scope
schema as a prerequisite. The reviews remain useful evidence, but their storage
redesign and suffix-filter proposals are not instructions for this work.

Priority: implement and validate on **release/0.7.z first**, then port the same
read-model behavior to main.

Verified baselines on 2026-12-03:

- `origin/release/0.7.z`: `fd57d32862fea8b7e9235642efd16ce88cb73c9f`.
- Existing work: `../trustify-tc-7850`, branch `tc-7850-lightwell-vulns`, including
  its uncommitted code and S19 fixtures. Preserve that work while revising it.
- Freshly fetched `origin/main`: `edd88620506b74dc608565ed970e00f6e9291557`.
  The local main checkout is behind; port against the fetched branch. Changes
  since the OSV comparison do not change the inspected upstream-table behavior.

Background:
[first-principles review](tc-7850-first-principles.md),
[OSV comparison and live queries](tc-7850-osv-comparison.md).

## 1. Objective and boundaries

Use `advisory_vulnerability_upstream` to associate a Lightwell remediation bundle
with its addressed CVEs consistently across Trustify's CVE-centric read paths.
For upstream `awscli@1.42.47`, show the two CVEs with the Lightwell advisory and
its fix; do not count the RHLW bundle as a third flaw in that view.

Keep:

- Ingested advisory, vulnerability, status, score, and remediation identifiers.
- The RHLW source record, its own detail lookup, and its original document.
- Directional upstream relationships, distinct from alias equivalence.
- Existing status resolution and recommendation selection on source identities.

This plan does **not** change vendor/repository matching, infer a new status from
an upstream link, globally merge downstream records, or implement an “Applied”
verdict policy. Those remain separate applicability/resolution work, including
TC-7423. No schema migration or ingestion rekeying is planned.

The native vulnerability catalog remains a catalog of stored records. Its total
is not redefined as the number of underlying CVEs. A CVE-only catalog would need
an explicit API/product contract; do not silently hide native RHLW/DSA/USN records.

## 2. Contract: retain two identities

An internal mapping carries:

```text
source_key:
  advisory_id
  source_vulnerability_id
reported_vulnerability_id
```

Example:

| Advisory | Source vulnerability | Reported vulnerability |
| --- | --- | --- |
| GHSA-wfp6-f47h-hxc3 | CVE-2026-13769 | CVE-2026-13769 |
| GHSA-hqvf-45jj-mccq | CVE-2026-18654 | CVE-2026-18654 |
| RHLW-2026-25b237… | RHLW-2026-25b237… | CVE-2026-13769 |
| RHLW-2026-25b237… | RHLW-2026-25b237… | CVE-2026-18654 |

Use the **source key** for association, score, status, context, and fix-version
lookups. Use the **reported ID** for CVE-centric grouping, search, and distinct
counts. The advisory identifier in the response continues to identify the
source of the assessment and remediation.

Never overwrite a source `vulnerability_id` and then try to load an
`advisory_vulnerability` row under the reported CVE: that stored association may
not exist. Never persist a fake association merely to satisfy a read path.

## 3. Projection policy

Implement one policy with these ordered rules:

1. A source already keyed on a CVE keeps its own ID, even if it lists a different
   CVE in `upstream`.
2. An eligible Lightwell bundle with direct upstream CVE links expands to those
   distinct CVE IDs, sorted deterministically.
3. Otherwise retain the source ID. Do not drop an assessment because its target
   vulnerability metadata is missing or its upstream entries are GHSA-only.

Eligibility is explicit: `advisory.labels["type"]` is `osv`, its `document_id`
uses the registered `RHLW-` namespace, and the source vulnerability ID equals
that document ID. The OSV loader supplies `osv.id` as both the advisory identifier
and `AdvisoryInformation.id`; `Graph::ingest_advisory` stores the latter as
`document_id`. Pin those values in a fixture regression. Native records with CVE
aliases keep rule 1. This identifies a producer's remediation bundle; it is not
evidence of package applicability.

Do not generalize eligibility to every non-CVE record with upstream links.
In particular, the main port must preserve ordinary Debian/Ubuntu/GHSA behavior.
Retain GHSA links as source relationships, but do not guess their CVE aliases or
recursively traverse arbitrary upstream chains in this change. The Lightwell
fixtures provide their CVE targets directly.

The report's existing non-CVE/upstream behavior is the compatibility baseline.
Confirm its observable behavior is preserved on 0.7. If main has acquired a
broader report policy when the port starts, preserve that separately from the
explicit Lightwell finding policy rather than silently narrowing or broadening
unrelated records.

## 4. Query and assembly design

Extend/rework the branch's
`modules/fundamental/src/vulnerability/upstream.rs` into the shared mapping
module for fundamental read paths. Keep source classification and mapping in
one place. SQL expressions used by count/filter queries must implement the same
policy and be covered by parity tests; a Rust response helper alone is not enough.

The logical mapping relation has two parts:

```text
eligible (advisory, source) -> each direct upstream CVE
all other (advisory, source) -> source ID
```

Use a disjoint union or a guarded left join with fallback. Join on **both**
`advisory_id` and `source_vulnerability_id`, not merely the advisory. Deduplicate
the mapping before it multiplies source rows. A CVE-keyed subject must not join
to replacement upstream IDs.

For already bounded, unpaginated details, batch-load mapping and target metadata
for the source rows in that response. Keep bind parameters chunked. Do not load
the entire upstream table, introduce a per-status lookup, or read raw documents
from object storage on every request.

For SQL filters, aggregates, and paginated collections, apply the mapping before
filtering on the reported ID, computing distinct totals, and paging. Status
resolution still uses source identities before report projection. These are
different stages, not a requirement to project before every operation.

Metadata rules:

- Load a reported CVE's own head/description when available.
- Without a stored CVE row, return a minimal, non-normative head with its ID and
  unknown metadata. Do not copy the bundle title, dates, CWEs, or base severity
  into a fabricated CVE head, and do not create a database row during a read.
- Keep directly attributable CVE scores. Do not clone a bundle-level CVSS score
  into each projected CVE's score collection. Such bundle scores remain on the
  native source record. Projected severity is the CVE's own available severity,
  otherwise unknown; ordinary direct-assessment score behavior stays unchanged.
- Keep fixes, packages, and contexts attached to their original source key and
  package/context scope when expanding a row.

Avoid two copies of the existing ~50-line SBOM/PURL post-pass. Share identity and
metadata loading; let each DTO adapter retain its own package/status structure.

## 5. Endpoint behavior

All paths below are mounted under `/api`.

| Surface | Planned behavior |
| --- | --- |
| `/v3/sbom/{id}` and `/v3/sbom/{id}/advisory` | Project eligible Lightwell statuses to separate addressed CVEs; retain advisory/status/context attribution |
| `/v3/sbom` severity totals | Count distinct reported flaws using the same identity policy as SBOM details, with the existing affected-status semantics |
| `/v3/purl/{key}` qualified-PURL details | Apply the shared mapping to statuses and their fix versions |
| `/v3/purl/{key}` versioned-PURL details | Cover the separate `VersionedPurlAdvisory` assembler; do not assume the qualified path handles it |
| Base-PURL details | Keep the existing versions collection; there is no advisory-status collection to rename here |
| `/v2/purl/recommend`, `/v3/purl/recommend` | Preserve winner selection and source assessments; expand eligible reported IDs without merging statuses or sources |
| `/v3/purl/recommend/report` | Preserve resolve-before-project ordering and package selection; use the shared mapping for addressed IDs and report counts |
| `/v2/vulnerability/analyze`, `/v3/vulnerability/analyze` | Use reported IDs consistently, retaining original keys for source-data assembly |
| `/v3/vulnerability/{CVE}` | Include direct advisory associations plus eligible downstream Lightwell associations, loading each through its original key |
| `/v3/advisory/{Lightwell key}` | Its addressed-vulnerability collection uses the same CVE mapping; raw download preserves the original source record |
| Native `/v3/vulnerability` list and `/v3/vulnerability/{RHLW ID}` | Keep source records addressable; no blanket source-ID removal or alias merging |

For CVE navigation, discover downstream associations through
`upstream_id = requested_CVE`, then load their actual `(advisory, source)` rows.
Union with direct associations and deduplicate by source association. Preserve
deprecation filtering and deterministic ordering. Do not feed a synthesized
Lightwell/CVE join into an existing loader that assumes a direct FK relationship.

If a requested CVE has no stored row but is a target of an eligible upstream
association, build the same minimal read-only head and expose its associations.
A nonexistent ID with no direct or eligible upstream reference still returns 404.

Advisory addressed-vulnerability counts must agree with that advisory's mapped
collection. Native catalog totals continue to count native records. Audit
`has_fix_versions` so a stored CVE can discover an indirect Lightwell fix through
the relation without rewriting the native catalog's membership. Include the
same deprecation and eligibility filters in its SQL `EXISTS` query.

## 6. Implementation sequence on 0.7

### Work package A: characterization and shared mapping

Files:

- `modules/fundamental/src/vulnerability/upstream.rs` (exists in the WIP).
- `modules/fundamental/src/vulnerability/mod.rs`.
- `modules/fundamental/src/purl/endpoints/test.rs`.

Replace inconsistent `display_ids`/`display_heads` decisions with one policy.
Introduce private mapping/source-key types as needed, with explicit producer
eligibility. Add tests for CVE-keyed sources, multiple CVEs, duplicate links,
GHSA-only links, missing target rows, multiple subjects per advisory, and ordinary
non-Lightwell downstream records. Establish a fixture-level parity test between
Rust projection and the SQL identity relation.

### Work package B: details, recommendations, and analyze

Files:

- `modules/fundamental/src/sbom/model/details.rs`.
- `modules/fundamental/src/purl/model/details/purl.rs`.
- `modules/fundamental/src/purl/model/details/versioned_purl.rs`.
- `modules/fundamental/src/purl/service/mod.rs`.
- `modules/fundamental/src/vulnerability/service/mod.rs`.
- Corresponding `sbom/endpoints/test.rs`, `purl/endpoints/test.rs`,
  `vulnerability/service/test.rs`, and `vulnerability/endpoints/test.rs`.

Reuse the WIP's useful batching and fixtures, but replace its duplicated
post-passes and bundle-metadata fallback. Thread the original keys through
analyze's intermediate data and through fixes/remediation assembly. Keep source
statuses separate; do not create a new cross-vendor precedence rule.

### Work package C: SQL counts and filters

Files:

- `modules/fundamental/src/sbom/model/raw_sql.rs`.
- `modules/fundamental/src/vulnerability/service/mod.rs`.
- `modules/fundamental/src/vulnerability/upstream.rs` (the SQL form of the policy).
- `modules/fundamental/tests/lightwell.rs`, and the parity test beside the policy.

Map identities before severity aggregation. Preserve the source key for score
joins while following the metadata rules above. Check count/list parity, status
and identifier filters, `has_fix_versions`, and pagination including `limit=0`.
Use the existing limiter/cache; include all new filtering inputs in cache keys.

### Work package D: advisory/CVE navigation

Files:

- `modules/fundamental/src/vulnerability/model/details/mod.rs`.
- `modules/fundamental/src/vulnerability/model/details/vulnerability_advisory.rs`.
- `modules/fundamental/src/advisory/model/details/mod.rs`.
- `modules/fundamental/src/advisory/model/details/advisory_vulnerability.rs`.
- `modules/fundamental/src/vulnerability/service/mod.rs`.
- Corresponding advisory/vulnerability service and endpoint test files.

Refactor the relevant assemblers to accept the explicit source association and
reported head. Preserve package/context restrictions in status queries and SBOM
backlinks; do not broaden applicability by requesting every row of an advisory.
Keep the existing response shapes where they can express the contract. If a
public field is necessary to distinguish an indirect relationship, document it
as an additive API change and regenerate OpenAPI before calling this complete.

### Work package E: scenario and release validation

Files:

- `modules/fundamental/src/correlation/test.rs`.
- `etc/test-data/scenarios/S19_lightwell_crossbranch_awscli/`.
- The implementation/review documentation.

Extend S19 beyond its current report and `include_resolved=true` checks. Add
default-view, qualified/versioned PURL, analyze, count, and navigation assertions
using shared expectations. Annotate the reporter's original README discrepancies;
do not silently turn observed behavior into a new domain requirement.

All seven `sbom_*.cdx.json` fixtures are currently ignored by `.gitignore`.
Ensure the implementation deliberately includes them and verify the scenario
from a clean checkout. Do not add an unrelated repository-wide ignore exception.

Deliver A-E as reviewable commits/changes in the same implementation series;
tests and SQL parity are release requirements, not optional later cleanup.

## 7. Regression cases and acceptance

| Case | Acceptance for this implementation |
| --- | --- |
| S19 upstream awscli `1.42.47` | C1/C2 appear with GHSA and Lightwell provenance; LW fix on both; affected flaw count is two; no third RHLW flaw in the CVE-centric result |
| Ordinary CVE-keyed record with different upstream CVE | Its identifier is unchanged on every touched path |
| Two CVEs in one RHLW bundle | Two distinct flaw identities, never a single alias-equivalence group |
| CVE document absent | Fix and relationship remain visible using minimal target metadata; no invented CVE attributes and no write during reads |
| GHSA-only upstream | Existing own-ID fallback remains; no guessed alias resolution |
| Non-Lightwell downstream record | Native identity and assessments unchanged by the Lightwell policy |
| Deprecated advisory revision | Same exclusion behavior in details, downstream associations, fixes, and counts |
| Multiple packages/contexts in a bundle | No cross-package/context fix leakage |
| Counts, filters, and pagination | Same mapped identity policy; no deduplication after paging and no cached total under an incomplete key |
| CVE and advisory navigation | Indirect association works in both directions while original RHLW detail/download remains accessible |
| Netty Red Hat winner | Red Hat's Fixed assessment and selected report package remain unchanged after Lightwell ingestion |
| Existing populated upstream links | Correct read behavior without reingestion or changed stored status keys |

The netty test must not be weakened into “some Fixed row exists” if the selected
report outcome changes. Assert the Red Hat advisory's assessment and stable
report membership explicitly. Conversely, do not require the known unrelated
Lightwell Affected row merely to justify a projection test. This work does not
promise to remove the pre-existing vendor-blind match from assertion-list APIs;
document any surviving conflicting source assessment.

For `1.42.46` and already patched `1.45.26+rhlw.1`, test identity, provenance,
and current selection behavior without claiming that upstream projection adds
same-base eligibility or an Applied verdict. Those semantics require the
separate applicability/resolution work. New failures that alter an existing
winner or hide a source assessment still block release.

## 8. Existing data and query cost

No rekeying, deletion, or replacement of stored RHLW records is required.
The mapping works immediately where upstream links already exist.

Audit old Lightwell advisories with no upstream links. Missing CVE links alone
are not proof of incomplete ingestion: GHSA-only upstream is valid. Inspect the
retained source before deciding a record needs a backfill. If needed, implement
an idempotent, separately registered data migration that only restores missing
relationships using the existing schema; ordinary duplicate uploads return early
and must not be presented as a backfill mechanism.

Use bulk queries and chunk large inputs. Check `EXPLAIN` for the reverse lookup
on `upstream_id` and for the mapped severity query with realistic data sizes.
The source-oriented primary key may not serve reverse lookups efficiently. Add
an index migration only if required by the access pattern; an index is not a
prerequisite to changing the domain model. Avoid a new materialized mapping or
view migration unless measurements justify it; a shared query relation can use
the existing table directly.

## 9. Main port

Recheck main and TC-7547 PR #2904 before starting the port; do not assume its
status or conflict shape from the old handoff. Port behavior and fixtures rather
than cherry-picking response post-passes mechanically.

Main differences already verified:

- OSV fixes are `VendorFix` remediations associated with affected assertions,
  rather than 0.7's ingested exact Fixed statuses.
- Report candidate selection uses `CorrelationService::prepare_purl_candidates`
  and `query_prepared_purl_candidates` in
  `modules/fundamental/src/purl/service/mod.rs`.
- Native correlation results are materialized by
  `modules/correlation/src/service/projection.rs`; filters and counts read
  stored vulnerability identities and generations.

For the report, preserve candidate selection and native resolved outcomes, then
batch-map each winning `(advisory, source subject)` to its addressed CVEs for
report grouping/counts. Load links by that pair, not by the winning advisory alone.
Keep a candidate's source status/remediation references through this step.
Reuse the fundamental mapping module for the other surfaces in section 5.

**Native correlation is not silently redefined as a CVE-only API.** It can retain
RHLW verdict identities with `VulnerabilityRef.upstream`, consistent with OSV's
source-record model. Verify that relation and the console's links still work.
Native verdict counts and CVE-centric SBOM/report counts describe different
collections; document that distinction instead of forcing equal numbers.

If a later requirement asks the materialized correlation API itself to return
CVE-centric verdicts, it needs a separate explicit contract for combining
multiple source assessments. Such a change must cover
`modules/correlation/src/service/mod.rs`, `pagination.rs`, `projection.rs`,
stored keys/counts, resolver-version invalidation, refresh, and the API/UI
models. A rename after reading one page is not an acceptable implementation.
That native-verdict redesign is not required for the port described here.

Run the same Lightwell identity/navigation tests on main, plus native-correlation
regressions proving ordinary downstream identities and report winners remain
unchanged. A passing 0.7 test suite is not evidence that the main port works.

## 10. Validation and completion

The following are **planned checks**, not checks run while writing this plan.
From the applicable implementation worktree:

```sh
cargo test -p trustify-module-fundamental --lib lightwell -- --test-threads=1
cargo test -p trustify-module-fundamental --lib s19_lightwell -- --test-threads=1
cargo test -p trustify-module-fundamental --lib upstream -- --test-threads=1
cargo test -p trustify-module-ingestor lightwell -- --test-threads=1
cargo test -p trustify-module-fundamental --lib -- --test-threads=1
cargo xtask precommit
```

Also run each new navigation, count/filter, and non-Lightwell regression by its
actual test name; the filters above may not select all of them. On main run the
relevant `trustify-module-correlation` service, projection, and report tests.
If an index/data migration is added, run
`cargo test -p trustify-migration --test tests` and its specific regression.
Use current package/test names from each branch.

`precommit` does not run tests and requires a container runtime for OpenAPI
validation. Report actual results, environmental failures, and any skipped
validation. Regenerate contracts through their generators if annotations/models
change; inspect all resulting diffs. Finish with formatting, whitespace checks,
and Git status, preserving unrelated work.

Completion requires the endpoint matrix, metadata policy, SQL/count parity,
fixture inclusion, existing-data audit, and main-port regressions to be accounted
for. The release notes must say this fixes upstream correlation/presentation and
navigation; they must not claim vendor matching or Applied resolution is fixed.

## 11. Documentation status

Use this file as the implementation checklist. The earlier first-principles
review and OSV comparison explain why this approach was selected. The old WIP
handoff and HTML review describe previous implementations/proposals and are not
the current specification.

Writing this plan changed documentation only. Production tests and the planned
implementation checks above have not been rerun for this documentation change.

## 12. Implementation status

### A — landed

`11c3b0dc fix(fundamental): report remediation bundles under the CVEs they address`.

One policy in `vulnerability/upstream.rs`: `Statement` (structural eligibility),
`display_ids` (the only fallback), `SourceKey`, and `Mapping::load`/`reported_cves`.
`purl/service/mod.rs` lost its inline, ungated upstream query and its
`starts_with("CVE-")` check; `StatusInfo.upstream` now carries only the CVEs an
eligible bundle is reported under.

Two deviations, both because `pub(crate)` dead code is a `clippy`/precommit error
and must not land before its consumer:

1. `load_heads`/`reported_heads` moved to B, where the details DTOs consume them;
   the minimal-head metadata rule is implemented and tested there.
2. The Rust↔SQL parity test moved to C, alongside the SQL it must mirror.

### B — landed

One projection helper per assembler, identical in shape: build the mapping from
the `(advisory, vulnerability)` pairs already assembled, return the input
unchanged when nothing expands, otherwise replace each status head through
`Mapping::reported_heads`.

- `sbom/model/details.rs` (`SbomDetails::from_entity`).
- `purl/model/details/purl.rs` (`PurlAdvisory::from_entities`).
- `purl/model/details/versioned_purl.rs` (`VersionedPurlAdvisory::from_entities`;
  `VersionedPurlStatus` gained `Clone` for the copy-not-move projection).
- `purl/service/mod.rs` (`assemble_recommend_entry`): statuses are expanded to
  `(reported id, status)` pairs and then sorted and grouped by the reported id, so
  a bundle forms one row per CVE instead of a row of its own. This is mapping
  *before* grouping, not a response post-pass.

Metadata policy: an expanded subject is described by each CVE's stored head; a
CVE with no stored row is reported by identifier alone. No bundle title, dates,
CWEs or scores are copied — asserted in
`vulnerability::upstream::test::expanded_subject_does_not_borrow_bundle_metadata`.

Analyze (`vulnerability/service/mod.rs`) needs no projection: it builds every
status head from the vulnerability it was queried by, so a bundle's range is only
reachable under the bundle's own ID. Making analyze answer for a CVE is the
reverse traversal in D, not an identity fix here.

`lightwell_preserves_redhat_recommendations` was rewritten to the plan §7
contract: the Red Hat assessment is asserted by advisory, and no vulnerability ID
starting with `RHLW-` may be listed. It no longer looks the CVE up positionally,
which stopped working once a CVE could be reported by more than one advisory.

New `modules/fundamental/tests/lightwell.rs` uses the S19 fixtures (now in the
working tree, all seven `*.cdx.json` git-ignored) to assert identity and metadata
in SBOM details, qualified and versioned PURL details, and to pin the counting
contract: the stored `RHLW-…` record stays addressable and stays in the native
catalog list, while an addressed CVE only appears there if it has its own
document.

### C — landed

B moved identity in the Rust assemblers. Two paths never reach them: the SBOM
list's severity counts are aggregated in one hand-written SQL query over
`purl_status.vulnerability_id`, and `has_fix_versions` is an inline SQL predicate
over the same column. Both still keyed on the stored record, so a bundle was one
finding in the list while its CVEs were two findings in the details, and a CVE
whose only fix is a bundle did not pass `has_fix_versions` at all.

Measured on S19 with one bundle ingested, before C:

```text
details    {CVE-2026-13769, CVE-2026-18654}
list        {medium: 1}
has_fix    [RHLW-2026-25b237f54b4f9d3d]
```

And after: `{medium: 2}` and `[CVE-2026-13769, RHLW-2026-25b237f54b4f9d3d]`. With all
26 S19 bundles ingested, the same base PURL matches every one of them (the
vendor-blind match of TC-7423); the list counted 26 findings and now counts 2 CVEs.

The SQL form of the policy lives next to the Rust one, in
`vulnerability/upstream.rs`:

- `eligibility(link, document)` — the three structural conditions, and the CVE-only
  upstream filter, in one string.
- `reported_identity_cte()` — a CTE of `(advisory_id, vulnerability_id, reported_id)`.
- `reported_under(assessment, vulnerability)` — a self-contained `EXISTS` predicate.

`raw_sql::batch_severity_counts_sql` gains the CTE and an `affected_reported` step
that resolves the reported ID before aggregation; `scored` then partitions by
`reported_id` while joining `advisory_vulnerability_score` on the *source* pair, so
a score keeps its provenance. (F later restricted that join to a subject that is
its own source, because a bundle's vector is not a statement about the CVEs it
addresses; see the review findings below.) `vulnerability/service/mod.rs` uses
`reported_under` in its `has_fix_versions` expression.

No cache-key change: C adds no query input. It changes what existing inputs mean.

Tests:

- `vulnerability::upstream::test::sql_identity_matches_the_policy` — the parity test
  deferred from A. It ingests the three real RHLW imports, loads the mapping for
  every stored link through both `Mapping::load` and the CTE, and asserts identical
  `(advisory, vulnerability) -> [reported]` maps, plus that every reported
  identifier is a CVE. It lives in `upstream.rs` rather than in an endpoint test
  because the SQL builders are `pub(crate)`.
- `tests/lightwell.rs::counts_and_filters_follow_the_reported_identity` — the same
  fixture as B: the list's severity counts sum to the number of distinct
  identifiers the details report, `has_fix_versions` contains the CVE that only a
  bundle fixes, and still contains the stored record (the accepted counting
  contract) but not a CVE with no document.

### D — landed

A and C fixed what a CVE *answers with*; D makes the CVE *askable* and makes the
advisory side report the same identities.

**CVE → associations.** `upstream::associations` is now
`stated_by ∪ addressed_by`: the assessments that state the identifier, plus the
eligible bundles that address it. `addressed_by` is the mapping path A already
had, gated by `Statement::is_remediation_bundle`, so only a bundle whose own
record is the flaw (structural eligibility, `+ osv`) can answer for a CVE.

**No stored row is not a 404.** `VulnerabilityService::fetch_vulnerability` still
prefers the stored row. When there is none, it resolves through *`addressed_by`
only* — never the union. `delete_vulnerability` removes the `vulnerability` row
but leaves `advisory_vulnerability` behind, so a `stated_by`-aware fallback would
resurrect a deleted CVE; that is `vulnerability::service::test::delete_vulnerability`,
and it is why the fallback is asymmetric. An identifier with no record of its own
and no bundle addressing it stays a 404.

`VulnerabilityDetails::from_entity` no longer walks
`vulnerability → advisory_vulnerability → advisory`. It builds the head, then
`load_advisory_vulnerabilities` asks the identity policy which
`(advisory, vulnerability)` pairs answer for the identifier, loads those rows, and
loads the advisories in a second bulk query, sorting in Rust by
`(document_id, labels->>'type', vulnerability_id)` — the join's original order.
A CVE can therefore be answered from assessments stored under a bundle, and
`from_addressed` produces the identifier-only head for one that has no document.

**Statuses and scores stay pair-keyed.** `VulnerabilityAdvisorySummary::from_entities`
and `VulnerabilityAdvisoryHead::from_entity` took a `vulnerability::Model` and
filtered statuses and scores by `vulnerability_id` alone, which let one advisory's
other CVEs leak in once an identifier could be answered by several pairs. They now
take the identifier and filter on the full pair: `Expr::tuple(...).in_tuples(pairs)`
for `purl_status`, and an `unnest($1::uuid[], $2::text[])` `EXISTS` for the two raw
`product_status`/`cpe_status` queries. Parallel arrays bind values; nothing is
interpolated. `SbomStatusCatcher` gained `vulnerability_id` because those rows now
project it.

**Advisory side.** `AdvisoryDetails::from_entity` and
`AdvisorySummary::from_entities` both expand a bundle's stored link into the CVEs
it addresses, in stored order, described by each CVE's own head (identifier-only
when no row is stored). Scores are looked up on the *reported* pair, so a bundle's
CVSS is never restated under a CVE.

**Analyze.** Analyze selects assessments by package, so a bundle's range was only
reachable under the bundle's own ID. It is now reported under the CVEs it addresses
by a projection over the assembled statuses
(`report_reported_identities` / `_v2`), keyed on
`(status.advisory.uuid, status.vulnerability.identifier)` and reusing
`Mapping::reported_heads`. Each status keeps the advisory, version range and
remediation rows it was assembled from — those are stored under the bundle's key,
and the advisory is named in the status. (F later stopped copying the scores: see
the review findings below.) An entry with no expanding status is returned
unchanged, so the pass is inert without a bundle.

Note that the number of entries does not change: a purl covered by both a CVE
document and a bundle still reports two entries, as it did before this work — the
bundle's entry is now headed by the CVE. Merging them would be a different
(and unimplemented) decision about what an analyze entry means.

Tests, all on the S19 fixtures:

- `tests/lightwell.rs::a_cve_without_a_document_is_answered_by_the_bundle` — the
  CVE has no document, is answered, is headed by its own identifier with no title,
  names the bundle as the addressing advisory, and the bundle itself still answers
  as the bundle.
- `tests/lightwell.rs::advisories_report_the_addressed_cves` — the advisory list
  and the advisory details report the same CVE set, described by their own data.
- `tests/lightwell.rs::analyze_reports_the_addressed_cves` — v2 and v3 both report
  the bundle's range for `pkg:pypi/awscli@1.42.47` under the CVE, never under
  `RHLW-…`.
- `vulnerability::service::test::delete_vulnerability` is the regression that pins
  the asymmetric fallback.

Validation: `cargo test -p trustify-module-fundamental --offline --lib` 569 passed
with only the three environmental `cvss_v4_score_after_migration` failures (no
`psql`/`pg_restore` on `PATH`); `--test '*'` all green; `clippy --all-targets
--all-features` clean; `cargo xtask precommit` exit 0 with no `openapi.yaml` diff
(D adds no field).

### E — landed

A–D change what the API answers. E is what makes the answer checkable: the S19
scenario had a manifest and nothing that read it. `expected-remediation.json` was
committed with the fixtures and, before this work, had no consumer at all.

**One test, one manifest.** `s19_lightwell_crossbranch_awscli` in
`modules/fundamental/src/correlation/test.rs` ingests the advisories the manifest
lists (30 files, via the existing `ingest_scenario_advisories`), then walks the
seven SBOMs and compares every surface against the same manifest entry. The
manifest is advisory-attributed — `(advisory, flaw, status, fixed_versions)` — which
is exactly the contract A–D implement, so the test asserts the contract rather than
transcribing responses. Only the config differs from the other correlation
scenarios: `recommend_patterns: [^(.+)\+rhlw\.[0-9]+$]`, so Lightwell's PEP 440
rebuild is treated as a vendor rebuild the way `-redhat-<n>` is, which is what
enables `Capability::Recommendations`.

Surfaces covered per build, beyond the two the WIP checked:

| Surface | Request | What it pins |
|---|---|---|
| Vulnerabilities tab | `GET /v3/sbom/{id}/advisory?include_resolved=true` | the whole status set |
| Default view | `GET /v3/sbom/{id}/advisory` | the same set filtered to `affected` |
| Package view | `GET /v3/purl/{purl}` | the flaw set of the package |
| Analysis | `POST /v3/vulnerability/analyze` | the flaw set of the analysis |
| List counts | `GET /v3/sbom?advisories=true` | affected findings counted by flaw |
| Report | `POST /v3/purl/recommend/report` | recommended purl, advisory, addressed flaws |
| Navigation | `GET /v3/vulnerability/{CVE}`, `GET /v3/advisory?q=document_id={bundle}` | both directions |

Every one of them additionally refuses a `RHLW-` identifier as a flaw, which is
the assertion the ticket is about. The count contract is checked against each
build's own `affected` statuses, so C's SQL projection and B's read projection are
held to the same number from opposite sides.

**The test was shown to fail.** A manifest expectation was changed to a wrong
version and the suite failed on the affected build with both sides printed; the
manifest was then restored. Guard assertions keep the same failure mode honest: a
manifest that stopped covering a remediated build, an unremediated build, or the
subjects of the navigation checks fails before ingestion.

**Discrepancies recorded, not resolved.** The README's tables are the reporter's
description and are kept verbatim; where they disagree with the vendored documents
the documents win, and the disagreements are now listed in the scenario README
under "Where the tables above and the data disagree". Six were found, all
attributable to the description rather than the implementation:

- `lw_fixed` is `1.42.47+rhlw.1` in every row, but each bundle names its own base
  rebuild (`1.42.61+rhlw.1`, `1.45.5+rhlw.1`, …).
- `upstream_fixed` says `1.45.0`/`1.45.27`; the vendored OSV advisories record
  `1.44.78`/`1.45.28`, which is why `1.45.5` and `1.45.26` report CVE-2026-18654
  only.
- `1.45.27` is described as affected by both CVEs with a `lw_fixed`; it is affected
  by CVE-2026-18654 alone and no bundle covers it.
- `1.45.26+rhlw.1` is described as `Applied` with an empty remediation; the report
  recommends that same version under its bundle.
- The CVE table leaves `affected` blank; both ranges are in the advisories.
- "26 advisories with `introduced: "0"`" — one does.

One description that looked wrong and is right: `1.42.46` shows `lw_fixed` while
the report is empty. `RHLW-2026-25b237f54b4f9d3d` declares `introduced: "0"`, so
the build is in range for the *flaws*; the recommendation still requires the exact
base version, which `1.42.46` is not. B and the report's own rule agree, and the
row stands as written.

**Release check.** The fixtures are git-ignored by pattern (`.gitignore:12`) and
force-added, so the scenario only proves it ships if it runs from a clone that has
only what was committed; that is the final check below.

Validation: `--lib` 570 passed, the three environmental
`cvss_v4_score_after_migration` failures unchanged; `--test '*'` green (analysis 1,
dataset 2, db 4, decompress 2, fundamental 83, lightwell 7, limit 2);
`cargo fmt --all --check` clean; `cargo xtask precommit` exit 0 with no
`openapi.yaml` diff (E adds no field).

### Review findings — landed

A review of the branch read the same contract against itself:
`docs/design/tc-7850-pr3-review.md`. All three findings were accepted; each is its
own commit with its own regression test, and each test was shown to fail before the
fix.

**F — a score belongs to the record that stated it.** The projection carried a
bundle's CVSS vector onto every CVE it addresses. One vector can cover several
flaws, and nothing in the document says which of them it describes, so the copy
invents per-flaw attribution. Only identity, status, version range, fixed versions
and remediations are projected now; `scores` is cleared for a subject that expands
and left alone for one that does not. The SQL half keeps the bundle's scores out
of the aggregate, and the Rust sites use `Mapping::is_reported_under` to decide.
Consequence: an addressed CVE is described by its own available severity and is
`AffectedSeverity::Unknown` when it has none, rather than carrying the bundle's.
The bundle's vector is still served at `/v3/vulnerability/{RHLW-…}` and on its own
advisory records. Regression test `tests/lightwell.rs::scores_stay_on_the_bundle`, and the
existing `vuln::issue_1840` is what caught the version of F that cleared
unconditionally: a CVE that does not expand must keep its own scores.

**G — an advisory's size is the number of vulnerabilities it reports.** The count
came from `find_linked(...).count()`, i.e. stored links, while the answer is built
from reported identities: one link, two CVEs, an advisory that lists two and claims
one. `upstream::reported_count` unions `display_ids` per link, so the count is
computed by the same policy that decides the identities and a listing cannot
disagree with its own size. Regression test: the bundle's
`number_of_vulnerabilities` is 2 in
`tests/lightwell.rs::a_cve_without_a_document_is_answered_by_the_bundle`.

**H — deprecation decides existence, not only content.** Existence was checked
against every document addressing an identifier, while the answer filtered
deprecated ones afterwards, so a flaw reachable only through a deprecated bundle
answered 200 with no advisories under the default `Ignore`. `associations`,
`stated_by` and `addressed_by` now take the `Deprecation` policy; `stated_by` loads
documents only when a policy needs them, and the filter in
`load_advisory_vulnerabilities` stays as a second gate. Regression test
`tests/lightwell.rs::deprecated_bundles_do_not_answer` varies the policy across two
revisions of one flaw: the superseded revision stops answering, the live one still
answers, and with both deprecated the flaw is unresolvable rather than resolvable
and empty.

### Second review — R2.1 and R2.2 landed

The count and deprecation findings passed independent review probes; F was
incomplete in two places, both of them the same question asked of a path F did not
touch.

**R2.1 — v2 analyzes the same way v3 does.** `report_reported_identities_v2`
cloned the whole `AnalysisAdvisory`, scores included, onto every projected CVE.
v2 describes an assessment by its advisory rather than by a status, so the score
to clear is the advisory's; it is now cleared under the same
`Mapping::is_reported_under` gate, and a source that keeps its own identity keeps
its scores. Regression test
`tests/lightwell_score_regressions.rs::lightwell_analysis_v2_keeps_bundle_scores_off_projected_cves`
covers both API versions at both `include_resolved` values, asserts the two CVE
identities and non-empty assessments so dropping findings cannot pass it, and
asserts the bundle still serves its own vector from its native record.

**R2.2 — a projected finding keeps the target's own severity.** F excluded the
bundle's scores from the aggregate but then reported `unknown` for a CVE whose own
document states a severity — visible as a disagreement with the same page's
`base_score`, which is loaded from `vulnerability.base_severity`. The aggregate
now reads that column for a projected finding (`finding_severity` CTE), and only
for one: an assessment that states the identifier itself is still scored by its
own `advisory_vulnerability_score` rows, so direct-assessment scoring, the
highest-severity rule, distinct-CVE counting, deprecation filtering and the
package/context boundaries are unchanged. Regression test
`tests/lightwell_score_regressions.rs::lightwell_severity_counts_use_the_cves_own_available_severity`
asserts `{unknown: 2}` with the bundle and SBOM alone, then `{medium: 1,
unknown: 1}` after the scored CVE document is ingested, with the fix version and
the empty projected score collection held on both findings. This also corrects
`scores_stay_on_the_bundle`, whose scenario ingests the whole S19 advisory set and
so had asserted two unknown findings.

### Consumers — the display follows the same rule

The same question has a third consumer outside this repository. `trustify-ui`
decided a finding's severity from its `scores` collection alone, so an addressed
CVE whose document states a severity, and whose `scores` this projection empties
on purpose, rendered as `Unknown` in the vulnerability list and sorted as zero.
The server is right and the client was reading the wrong field: a finding is
described by the severity of the vulnerability it reports on. `VulnerabilityHead`
already carries that as `base_score`, so the fix needs no API change and no new
field — `guacsec/trustify-ui#1518` takes the severity from `base_score` when no
assessment states one, and only the severity: a bundle's vector still describes
the bundle, so no score is synthesised for the vector-shaped fields that the
score breakdown reads. `base_score` is `None` when the CVE has no document, which
correctly stays `Unknown`.

Validation after F/G/H and R2: `--lib` 570 passed with only the three
environmental `cvss_v4_score_after_migration` failures; `--test '*'` green
(analysis 1, dataset 2, db 4, decompress 2, fundamental 83, lightwell 9,
lightwell_score_regressions 2, limit 2); focused
`--lib lightwell` 4 passed and `--lib vulnerability::upstream::test` 7 passed;
`cargo fmt --all --check` clean; `cargo xtask precommit` exit 0 with no
`openapi.yaml` diff.

Open, deliberately: one CVE scored by one bundle could arguably be attributed.
F copies nothing instead, because the rule "a projection carries no score" is
checkable and the alternative needs a cardinality exception. R2.2 does not reopen
it: `vulnerability.base_severity` is stored metadata about the target itself and
says nothing about which bundle a vector belonged to.

The build-family question also stays open and outside this change set: a bundle
whose range spans several rebuilds answers for one build at a time, and whether a
finding should inherit a sibling build's fix is a producer-side contract, not
something this projection should infer. It is written up separately as a
follow-up scope proposal and is not part of this pull request.
