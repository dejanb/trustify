# TC-7850: identity, applicability, and remediation

Assessment dated 2026-12-03. This is a design review, not an implementation.

For implementation, follow the
[upstream-table implementation plan](tc-7850-upstream-implementation-plan.md).
That is the current checklist; the alternative scope/schema proposals retained
in this review are background, not prerequisites for TC-7850.

Reviewed the uncommitted `tc-7850-lightwell-vulns` worktree based on
`fd57d32862fea8b7e9235642efd16ce88cb73c9f` (`origin/release/0.7.z`), its two
design documents, and `target/artifacts/tc-7850-review.html`. Fetched origin and
checked `origin/main` at `1bc70414ddc7ae9d36edbeeb42fce611f251d0d5` rather than
assuming the local `main` checkout was current. The Jira browser was unavailable
and the Atlassian integration was not connected; ticket scope and release dates
in the earlier documents have not been independently reconfirmed.

Follow-up research into OSV itself is recorded in
[`tc-7850-osv-comparison.md`](tc-7850-osv-comparison.md), including seven live
API queries. OSV retains downstream records, matches within the requested
ecosystem, and exposes upstream/downstream links. OSV-Scanner explicitly stopped
treating upstream IDs as aliases. The existence of an RHLW source record is
therefore not itself a model error; a CVE-centric remediation view must preserve
that source identity and avoid merging distinct flaws through upstream links.

## Recommendation

Do not merge the current patch as a complete fix. Its display projection is a
possible compatibility measure, but neither that patch nor the proposed suffix
filter establishes correct package applicability.

The interpretation for a CVE-centric remediation view should be **a Lightwell
advisory offers scoped fixes for identified vulnerabilities**. Keep the Lightwell
record identifier and downstream subject as source provenance. Source-record
identity, underlying-flaw grouping, and assessment applicability are distinct
decisions.

Following the discussion, the preferred first step for **TC-7850 on 0.7** is to
reuse `advisory_vulnerability_upstream` consistently across the affected read
paths, extending the report's existing approach. A new scope schema or a change
to ingestion keys is not a prerequisite for that identity/correlation fix. The
earlier recommendation for an immediate model change was too strong.

Carry both the original `(advisory_id, vulnerability_id)` and the public finding
identifier. Use the original key for status resolution, scores, fixes, and source
provenance; use the projected identifier for grouping and distinct counts in the
chosen CVE-centric view. Do not globally merge or hide legitimate downstream
records, particularly on main. Apply the mapping before the relevant aggregation,
filtering, and pagination, while preserving the report's resolve-before-project ordering.
Vulnerability detail/navigation queries can traverse the same upstream relation
instead of requiring rewritten stored associations.

The existing vendor/base-line matching defect remains a separate concern. Using
the upstream table does not repair it, but that does not make a schema redesign
necessary to use the relation in other endpoints. Test the conflicting netty
case explicitly and describe the remaining applicability limitation; do not
claim that a renamed assessment is newly validated evidence.

The scope and storage redesign described below is a broader alternative and
follow-up, especially for correcting applied-build verdicts. Do not revert
`22e27ba6` by itself. Main needs the same identity policy integrated with its
correlation results, counts, filters, and materialization rather than a mechanical
copy of the 0.7 response post-passes.

## 1. Separate four concepts

| Concept | Identity / information | Example |
| --- | --- | --- |
| Vulnerability | Flaw identifier; may exist without a CVE | `CVE-2026-18654` or a GHSA-only flaw |
| Source assertion | Advisory, original subject, package selector, status, provenance | What one Lightwell or GHSA record actually states |
| Remediation | Vulnerabilities addressed, replacement artifact, base/stream eligibility, repository | `awscli 1.42.47` can use `1.42.47+rhlw.1` from the Lightwell repository |
| Finding / verdict | Component instance, vulnerability, applicable evidence, resolution | Whether the installed artifact is affected, and which fixes are available |

The database already distinguishes advisories from vulnerabilities and supports
multiple vulnerabilities per advisory. `purl_status` also includes `advisory_id`;
two vendors do not overwrite the same stored status merely because both refer
to a CVE. The failure is in applicability and subsequent resolution. Different
vulnerability keys currently conceal that failure.

The OSV distinction must survive normalization:

- `aliases` identifies the same vulnerability.
- `upstream` is a directional relationship between entries, not identity.
- `affected.versions` and `affected.ranges` are alternatives combined by union.
  An enumerated version does not narrow a range.

These are specified in the [OSV schema](https://ossf.github.io/osv-schema/).
Consequently, “non-CVE ID with upstream links” is not a sufficient test for a
remediation bundle. A downstream vulnerability can be a legitimate source
subject. The requested Lightwell presentation does not justify flattening every
Debian, Ubuntu, or GHSA record into upstream CVEs.

## 2. Where information is lost

On 0.7, `PurlStatusCreator::create` receives a `Purl`, then persists its base
identity, version range, and optional CPE context. `purl_status` has no reference
to the assertion's qualified PURL or native Lightwell ecosystem. Preserving a
repository on some other PURL row cannot scope a status that has lost that link.

This is why the netty interval
`[4.1.132.Final, 4.1.132.Final-rhlw-00002)` can match
`4.1.132.Final-redhat-00001`. Version ordering answers an ordering question; it
does not prove that the advisory assessed that vendor's artifact.

The source fixtures provide more information than either review proposal uses.
All 26 Lightwell affected entries in S19 contain:

```text
database_specific.lightwell.backport_base_version
database_specific.lightwell.remediated_version
database_specific.lightwell.repository_url
```

None of those 26 package PURLs or ecosystem strings contains the repository.
Both branches' OSV loaders currently obtain package PURLs from `Package`, without
reading this affected-entry metadata. Even main's qualified-PURL relationship
therefore does not recover the repository for these records.

Parse this extension into a typed descriptor, validate it against the package
and fixed events, and preserve it. Use recognized, ecosystem-specific Lightwell
version syntax only as a documented fallback for older records. A remediation's
repository is the replacement's location; it is not automatically a requirement
that the vulnerable upstream base came from that same repository.

## 3. Problems in the current patch

1. **It carries a wrong match into a CVE finding.** The changed
   `lightwell_preserves_redhat_recommendations` test explicitly requires both
   Red Hat `Fixed` and Lightwell `Affected` under the same CVE for the Red Hat
   winner. Distinct provenance is useful when two assessments apply; it cannot
   make an assessment of a different artifact applicable. The original test
   looked up a CVE status, rather than asserting an exact whole response; the
   earlier review overstates that original assertion's strictness.
2. **The helpers disagree on identity.** `display_ids` keeps a CVE-keyed row,
   while `display_heads` replaces it whenever upstream links exist. An ordinary
   OSV record with alias CVE-A and upstream CVE-B stays CVE-A in the report but
   becomes CVE-B on SBOM/PURL details. The loader can store precisely those links.
3. **Counts and navigation are inconsistent.** Severity SQL still deduplicates
   on the stored `vulnerability_id`, so the RHLW key remains an extra finding.
   Vulnerability list/detail, advisory detail, analyze, and the separate
   `VersionedPurlAdvisory` path have not acquired the projection. A displayed CVE
   does not gain a stored link to the Lightwell advisory.
4. **Metadata is relabeled as well as identity.** With no upstream vulnerability
   row, `display_heads` copies the bundle's metadata under the CVE identifier.
   Existing score vectors remain on each cloned status. Missing CVE metadata
   should remain unknown or explicitly attributed to its source; a bundle score
   should not silently become a normative score for every underlying flaw.
5. **Coverage snapshots only part of the contract.** S19 checks SBOM advisories
   with `include_resolved=true` and the report. It does not test default SBOM
   filtering, severity totals, vulnerability navigation, or an installed build's
   resolved verdict. “Applied” cannot be established solely by renaming IDs.

The query batching is a useful property to preserve. The new helper adds one
upstream query per chunk and, when needed, two head/description queries per
chunk. It is not simply two additional statements per response.

## 4. Why the proposed suffix filter is insufficient

The earlier review proposes dropping another vendor's build when its version
starts with the Lightwell base and has a suffix other than `rhlw`. This is a
netty-specific heuristic, not a general applicability rule:

- It does not establish repository or artifact identity.
- Prefixes and suffixes have different meanings across Maven, Python, npm, and
  other supported ecosystems. A post-release suffix is not evidence of a vendor.
- It treats builds of another base differently even when a broad `introduced: 0`
  interval also matches them.
- It does not distinguish an available upgrade from a same-base replacement.
- Narrowing an interval using a specially chosen lexical boundary has the same
  underlying problem and is not portable across version schemes.

For example, the S19 record's explicit base is `1.42.47` but its range starts
at `0`. That range can explain why an older version matches. It does not establish
that the older version has a same-base backport. Keep two predicates:

```text
assessment_applies(installed_artifact, assertion_scope)
replacement_is_eligible(installed_artifact, remediation_scope)
```

The first controls findings. The second controls same-base recommendation and
optional cross-branch upgrade presentation. Their outputs need not be identical.

## 5. A bounded 0.7 implementation

For a compatibility release retaining the RHLW storage key:

1. Define a Lightwell-specific normalization rule, identified from explicit
   source ecosystem/metadata. Retain the original assertion identity separately
   from the displayed finding identity. Do not infer this policy merely from
   a non-CVE prefix and nonempty upstream list.
2. Preserve or recover a validated descriptor: native ecosystem, package,
   backport base, replacement version, replacement repository, and addressed IDs.
   Make missing/conflicting scope a deliberate policy; do not claim a verified
   vendor assessment from a version comparison alone.
3. Check applicability per matched component before collecting its packages and
   fixes. Project only eligible Lightwell records to addressed vulnerabilities.
   Keep independently applicable source assessments attributed to their source.
4. Reuse that identity/applicability policy in details, recommend, analyze, and
   count queries. SQL totals need the same semantics before deduplication and
   pagination. If some APIs are deferred, explicitly describe the narrower fix.
5. Preserve the existing report's selection order while stored keys remain:
   resolve first, project selected outcomes afterward. Any later storage-key
   change must retest the resolver against competing vendor assertions.

Do not simply overwrite `IdSet.vulnerability_id` early. Advisory-vulnerability,
score, and fixed-version lookups still use the source subject; the corresponding
Lightwell/CVE association may not exist. Carry both keys or normalize the stored
associations together.

This bridge avoids immediately changing existing assertion keys. It cannot
claim to repair the stored vulnerability catalog. If eliminating RHLW entries
there is an acceptance criterion, prefer the normalized ingestion/data-migration
path below instead of maintaining a second catalog interpretation indefinitely.

## 6. Target model and data migration

For Lightwell remediation bundles, normalize into the existing advisory,
advisory-vulnerability, remediation, and assertion machinery:

- The RHLW identifier identifies the advisory/source record.
- Addressed flaws have their own vulnerability identities and advisory links.
  Handle GHSA-only references explicitly; an absent CVE is not an absent flaw.
  Avoid duplicate CVE/GHSA findings where their alias relationship is known.
- Vendor fixes retain base, replacement artifact/repository, and source
  provenance. Upstream exposure assertions and statements about a patched
  Lightwell artifact have explicit, different scopes.
- A finding resolves only applicable evidence for the actual component. An
  “Applied” result needs verified Lightwell artifact identity and corresponding
  fixing evidence; it must not globally suppress an upstream affected statement.

The missing capability is assertion/remediation **scope**, not a new display-ID
column. On 0.7 this can require an additive relationship/selector migration;
main already has useful parts of it. Reuse existing `remediation.data` for typed
Lightwell replacement metadata where appropriate, but do not assume adding JSON
alone makes all matchers enforce it. Keep frequently used matching selectors
queryable and indexed according to the final queries.

Preserve the source OSV document and its directional upstream links. A
Lightwell-specific domain mapping is not a global declaration that every OSV
upstream relationship is an alias.

Changing ingestion alone fixes only new data. A safe rollout needs a resumable,
idempotent data migration/reprocessing path that creates the new CVE links,
scopes, statuses/remediations, and then removes superseded Lightwell-only
associations. Remove orphan vulnerability rows only after checking all references.
Account for deprecated advisory revisions and changed deterministic assertion
IDs. Normal duplicate upload returns early and does not perform this backfill.

Delete-and-reimport is an operational fallback, not an intrinsic requirement of
the model. Main already has an example in
`migration/src/m0002710_backfill_advisory_assertions.rs` and
`OsvLoader::backfill_statements`. That routine currently adds statements; a
replacement migration must also retire obsolete ones and rebuild affected
correlation evidence, verdicts, counts, and freshness state.

## 7. Port the contract, with different integration points

| Area | 0.7 at fd57d328 | Main at 1bc70414 |
| --- | --- | --- |
| Alias-less OSV subject | Own ID only for Lightwell; other records omitted | Own ID for any record without CVE aliases |
| PURL assertion identity | Base PURL + range + optional CPE | Also retains qualified PURL, source provider, product assertion context, default flag |
| OSV fixed event | Exact `fixed` status plus affected interval | `VendorFix` remediation linked to affected interval; not an ingested exact fixed status |
| Remediation report | Legacy report context resolves stored subjects, then TC-7547 projects upstream CVEs | Uses prepared correlation candidate queries and synthetic vendor-fix evidence |
| Correlation | Legacy matching in fundamental | Evidence and materialized verdicts, grouped by component and stored vulnerability |
| Repository matching | Status lacks qualified-PURL relationship | PURL source is available, but current non-RPM ecosystem matching ignores qualifiers |

Main's `resolve_verdicts` groups by `(node_id, vulnerability_id)` and only adds
`upstream` to the output afterward. Renaming a serialized verdict would leave
resolution, filters, pagination, stored counts, and refresh results inconsistent.
Normalize Lightwell target identities and preserve source references before
that grouping/materialization, or normalize their ingestion after scope is fixed.
Cover both SBOM extraction directions and ad-hoc/prepared candidate queries.

Main also ships a correlation console that reads `/api/v3/correlation/sbom/...`
and renders the stored ID with upstream IDs as secondary information. The
separate React UI remains in its Git dependency. Verify both applicable surfaces;
fixing fundamental models alone cannot repair the console.

Do not introduce a second main-only Lightwell selector schema if its existing
qualified PURL, source provider, assertion context, and remediation records can
carry the required meaning. A qualified PURL alone is insufficient for these
fixtures, whose repository occurs only in the Lightwell metadata.

## 8. Acceptance cases to agree before implementation

| Case | Required property |
| --- | --- |
| Upstream awscli 1.42.47 | Two CVE findings; applicable Lightwell fixes attributed to RHLW advisory; no third RHLW finding; count agrees |
| Upstream awscli 1.42.46 | No same-base Lightwell replacement; any cross-branch option distinguished from a same-base backport |
| awscli 1.45.5 | Do not resurrect the CVE already fixed upstream merely because a bundle addresses another CVE |
| Installed awscli 1.45.26+rhlw.1 | Verify applicable fixing evidence and the selected “Applied” behavior; test default and include-resolved views |
| Red Hat netty build | Preserve Red Hat assessment; no Lightwell affected finding caused solely by version order |
| Older Lightwell build of same base | Applicable later Lightwell fix offered without transferring it to another vendor |
| Ordinary CVE-keyed OSV + different upstream CVE | Preserve the original CVE on every API |
| GHSA-only upstream; missing CVE document | Explicit identity and metadata policy; no fabricated CVE metadata or silently lost remediation |
| Same version, conflicting repositories; missing repository | Explicit applicability outcome; absence of identity is not proof of equivalence |
| Multiple affected packages or contexts in one record | No fix, scope, or metadata copied across unrelated subjects |
| Existing database / 0.7-to-main upgrade | No mixed old/new duplicate findings; evidence and counts rebuilt consistently |

The S19 README contains inconsistencies with its advisory documents. The manifest
is useful for reproduction, but an observed response is not automatically the
desired contract. In particular, the applied-build case and cross-branch
presentation need explicit expected behavior.

## 9. Verification performed for this review

On the unchanged TC-7850 worktree:

```sh
cargo test --offline --locked -p trustify-module-fundamental --lib lightwell -- --test-threads=1
cargo test --offline --locked -p trustify-module-ingestor lightwell -- --test-threads=1
cargo test --offline --locked -p trustify-module-fundamental --lib vulnerability::upstream::test -- --test-threads=1
cargo fmt --all -- --check
```

The first command passed four tests, including S19 and the changed netty test.
The ingestor command passed 30 unit tests and five matching integration tests.
Both existing upstream-projection unit tests passed, for 41 focused tests total.
Formatting and `git diff --check` passed; the new document was also checked for
trailing whitespace.
Passing the changed netty test confirms that the conflicting assessment is an
asserted expectation; it does not validate its domain correctness. The
fundamental build emitted a macOS linker warning about compact unwind data.

Static inspection verified the helper mismatch, stored-key count behavior,
unmodified API paths, and main integration differences. No production code or
existing tests were edited. Main was source-reviewed, not built or runtime-tested;
no cross-branch implementation is claimed. Full precommit and the full workspace
suite were not needed for this design-only review and were not run.

Fixture audit also found a delivery problem: `.gitignore` ignores `*.cdx.json`,
including all seven S19 SBOMs. They exist locally and let the test pass, but are
missing from ordinary untracked-file discovery. Include them deliberately when
preparing the implementation; otherwise the scenario will fail in a clean clone.

## Source locations

The uncommitted source below is in `../trustify-tc-7850` relative to the main
repository root:

- `modules/ingestor/src/service/advisory/osv/mod.rs`: ID extraction.
- `modules/ingestor/src/service/advisory/osv/loader.rs`: affected entries,
  upstream links, package PURLs, range and fixed-status ingestion.
- `modules/ingestor/src/graph/purl/status_creator.rs`: retained status scope.
- `modules/fundamental/src/vulnerability/upstream.rs`: `display_ids`,
  `load_upstream_cves`, and `display_heads`.
- `modules/fundamental/src/sbom/model/details.rs`: source-key lookups and projection.
- `modules/fundamental/src/sbom/model/raw_sql.rs`: severity counts.
- `modules/fundamental/src/purl/model/details/versioned_purl.rs`: separate read path.
- `modules/fundamental/src/purl/service/mod.rs`: recommend and report assembly.
- `modules/fundamental/src/purl/service/report/mod.rs`: per-subject resolution.
- `modules/fundamental/src/purl/endpoints/test.rs`: changed netty expectation.
- `etc/test-data/scenarios/S19_lightwell_crossbranch_awscli/`: metadata and manifest.

Main-specific evidence is pinned to the inspected commit:

- [OSV loader](https://github.com/guacsec/trustify/blob/1bc70414ddc7ae9d36edbeeb42fce611f251d0d5/modules/ingestor/src/service/advisory/osv/loader.rs)
- [PURL status model](https://github.com/guacsec/trustify/blob/1bc70414ddc7ae9d36edbeeb42fce611f251d0d5/entity/src/purl_status.rs)
- [PURL ecosystem matching](https://github.com/guacsec/trustify/blob/1bc70414ddc7ae9d36edbeeb42fce611f251d0d5/modules/correlation/src/extractor/purl/ecosystem/mod.rs)
- [Correlation resolution](https://github.com/guacsec/trustify/blob/1bc70414ddc7ae9d36edbeeb42fce611f251d0d5/modules/correlation/src/service/mod.rs)
- [Report candidate resolution](https://github.com/guacsec/trustify/blob/1bc70414ddc7ae9d36edbeeb42fce611f251d0d5/modules/fundamental/src/purl/service/mod.rs)
- [Correlation verdict UI](https://github.com/guacsec/trustify/blob/1bc70414ddc7ae9d36edbeeb42fce611f251d0d5/ui/src/correlation/verdicts.rs)
