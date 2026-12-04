//! Reports Lightwell (`RHLW-…`) remediation bundles under the CVEs they address.
//!
//! A bundle is stored under its own record ID, because its vendor-specific version ranges must
//! not enter the shared CVE status pool. Every CVE-centric read model must still report the CVEs
//! named in the bundle's `upstream`, never the record ID, and must never describe a CVE with the
//! bundle's own metadata.

#![recursion_limit = "512"]

use std::{collections::BTreeSet, str::FromStr};

use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use test_context::test_context;
use test_log::test;
use trustify_common::{
    db::{pagination_cache::PaginationCache, query::Query},
    id::Id,
    model::Paginated,
    purl::Purl,
};
use trustify_module_fundamental::{
    advisory::service::AdvisoryService,
    purl::service::PurlService,
    sbom::{
        model::{AffectedSeverity, SbomAdvisorySummary},
        service::SbomService,
    },
    vulnerability::{model::VulnerabilityHead, service::VulnerabilityService},
};
use trustify_module_ingestor::common::Deprecation;
use trustify_test_context::TrustifyContext;

/// The vulnerability the CVE document ingested below describes.
const CVE_WITH_DOCUMENT: &str = "CVE-2026-13769";
/// A CVE the bundle addresses without a stored CVE document of its own.
const CVE_WITHOUT_DOCUMENT: &str = "CVE-2026-18654";
/// The bundle that fixes `awscli` `1.42.47`.
const BUNDLE: &str = "RHLW-2026-25b237f54b4f9d3d";
/// The CVSS vector the bundle states for its own record.
const BUNDLE_VECTOR: &str = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N";
/// The rebuilt version the bundle fixes `awscli` with.
const REBUILT: &str = "1.42.47+rhlw.1";
/// The package the bundle fixes.
const REBUILT_PURL: &str = "pkg:pypi/awscli@1.42.47";
/// The title of the CVE document, which must not be the bundle's summary.
const CVE_TITLE: &str = "Overly permissive File Permissions in AWS CLI";

const S19: &str = "scenarios/S19_lightwell_crossbranch_awscli";

/// Ingests the bundle, one of the CVEs it addresses, and an SBOM of a build it fixes.
async fn ingest(ctx: &TrustifyContext) -> anyhow::Result<Id> {
    ctx.ingest_documents([
        format!("{S19}/advisories/{CVE_WITH_DOCUMENT}.cve.json"),
        format!("{S19}/advisories/{BUNDLE}.json"),
    ])
    .await?;

    let sbom = ctx
        .ingest_document(format!("{S19}/sbom_1_42_47.cdx.json"))
        .await?;
    Ok(Id::parse_uuid(sbom.id)?)
}

/// The identifiers reported, with the head that describes each of them.
fn reported_heads(heads: &[&VulnerabilityHead]) -> Vec<(String, Option<String>)> {
    heads
        .iter()
        .map(|head| (head.identifier.clone(), head.title.clone()))
        .collect()
}

/// Asserts that a set of reported statuses names the bundle's CVEs and nothing else.
fn assert_reported_under_cves(heads: &[&VulnerabilityHead]) {
    let reported = reported_heads(heads);

    assert!(
        !reported.iter().any(|(id, _)| id == BUNDLE),
        "the bundle must not be reported as a vulnerability: {reported:?}",
    );
    for cve in [CVE_WITH_DOCUMENT, CVE_WITHOUT_DOCUMENT] {
        assert!(
            reported.iter().any(|(id, _)| id == cve),
            "{cve} must be reported: {reported:?}",
        );
    }

    for (id, title) in &reported {
        // Only the ingested CVE document may describe the CVE. A CVE without one is reported by
        // its identifier alone: the bundle's summary, dates and scores describe the bundle.
        let expected = (id == CVE_WITH_DOCUMENT).then_some(CVE_TITLE);
        assert_eq!(
            title.as_deref(),
            expected,
            "{id} must be described by its own data, not the bundle's",
        );
    }
}

#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn sbom_details_report_the_addressed_cves(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let sbom_id = ingest(ctx).await?;
    let service = SbomService::new(PaginationCache::for_test());

    let details = service
        .fetch_sbom_details(sbom_id, vec![], &ctx.db)
        .await?
        .expect("SBOM details must be found");

    let heads = details
        .advisories
        .iter()
        .flat_map(|advisory| &advisory.status)
        .map(|status| &status.vulnerability)
        .collect::<Vec<_>>();

    // The build is affected, and the advisory that says so is the bundle.
    assert!(
        details
            .advisories
            .iter()
            .all(|advisory| advisory.head.document_id == BUNDLE),
        "the bundle is the only advisory: {:?}",
        details
            .advisories
            .iter()
            .map(|advisory| &advisory.head.document_id)
            .collect::<Vec<_>>(),
    );
    assert_reported_under_cves(&heads);

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn purl_details_report_the_addressed_cves(ctx: &TrustifyContext) -> anyhow::Result<()> {
    ingest(ctx).await?;
    let service = PurlService::new(PaginationCache::for_test());
    let purl = Purl::from_str("pkg:pypi/awscli@1.42.47")?;

    let details = service
        .purl_by_purl(&purl, Deprecation::default(), &ctx.db)
        .await?
        .expect("PURL details must be found");
    let heads = details
        .advisories
        .iter()
        .flat_map(|advisory| &advisory.status)
        .map(|status| &status.vulnerability)
        .collect::<Vec<_>>();
    assert_reported_under_cves(&heads);

    let versioned = service
        .versioned_purl_by_purl(&purl, &ctx.db)
        .await?
        .expect("versioned PURL details must be found");
    let heads = versioned
        .advisories
        .iter()
        .flat_map(|advisory| &advisory.status)
        .map(|status| &status.vulnerability)
        .collect::<Vec<_>>();
    assert_reported_under_cves(&heads);

    Ok(())
}

/// The SBOM list and the `has_fix_versions` filter follow the same identity as the details.
///
/// `batch_advisory_severity_counts` aggregates in SQL, before any status reaches Rust, so it
/// resolves the identity in SQL (`vulnerability::upstream::reported_identity_cte`); the two
/// answers must agree.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn counts_and_filters_follow_the_reported_identity(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let sbom_id = ingest(ctx).await?;
    let sbom_uuid = sbom_id
        .clone()
        .try_as_uid()
        .expect("an SBOM identifier is a UUID");
    let sbom_service = SbomService::new(PaginationCache::for_test());

    let details = sbom_service
        .fetch_sbom_details(sbom_id, vec![], &ctx.db)
        .await?
        .expect("SBOM details must be found");
    let reported = details
        .advisories
        .iter()
        .flat_map(|advisory| &advisory.status)
        .map(|status| status.vulnerability.identifier.clone())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        reported,
        BTreeSet::from([
            CVE_WITH_DOCUMENT.to_string(),
            CVE_WITHOUT_DOCUMENT.to_string()
        ]),
        "the details report the CVEs the bundle addresses",
    );

    // One row in the list's summary is one reported finding, not one stored assessment.
    let counts = sbom_service
        .batch_advisory_severity_counts(&[sbom_uuid], &ctx.db)
        .await?;
    let counted = counts
        .get(&sbom_uuid)
        .map(|severities| severities.values().sum::<u64>())
        .unwrap_or_default();
    assert_eq!(
        counted,
        reported.len() as u64,
        "the list must count the same findings the details report: {counts:?}",
    );

    // A CVE whose only fix is a remediation bundle has a fix version. Its `purl_status` row is
    // stored under the bundle, and the filter must follow the reported identity.
    let vulnerability_service = VulnerabilityService::new(PaginationCache::for_test());
    let fixed = vulnerability_service
        .fetch_vulnerabilities(
            Query {
                q: "has_fix_versions=true".into(),
                ..Default::default()
            },
            Paginated::default(),
            Default::default(),
            &ctx.db,
        )
        .await?;
    let fixed = fixed
        .items
        .iter()
        .map(|item| item.head.identifier.clone())
        .collect::<BTreeSet<_>>();

    assert!(
        fixed.contains(CVE_WITH_DOCUMENT),
        "{CVE_WITH_DOCUMENT} is fixed by the bundle: {fixed:?}",
    );
    // The catalog still lists the stored record itself, which has a fix version of its own.
    assert!(fixed.contains(BUNDLE), "{fixed:?}");
    // A CVE with no stored document is not a catalog entry, however it is reported.
    assert!(!fixed.contains(CVE_WITHOUT_DOCUMENT), "{fixed:?}");

    Ok(())
}

/// The stored record stays addressable: only the read models that aggregate by CVE are projected.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn the_stored_record_remains_addressable(ctx: &TrustifyContext) -> anyhow::Result<()> {
    ingest(ctx).await?;
    let service = VulnerabilityService::new(PaginationCache::for_test());

    let details = service
        .fetch_vulnerability(BUNDLE, Default::default(), false, &ctx.db)
        .await?
        .expect("the bundle's own record must be addressable");

    assert_eq!(details.head.identifier, BUNDLE);

    // And the CVEs the bundle addresses are not listed as vulnerabilities of their own: the
    // bundle is the stored record, and it is listed once.
    let vulnerabilities = service
        .fetch_vulnerabilities(
            Default::default(),
            Paginated::default(),
            Default::default(),
            &ctx.db,
        )
        .await?;
    let ids = vulnerabilities
        .items
        .iter()
        .map(|item| item.head.identifier.clone())
        .collect::<Vec<_>>();

    assert!(ids.iter().any(|id| id == BUNDLE), "{ids:?}");
    assert!(ids.iter().any(|id| id == CVE_WITH_DOCUMENT), "{ids:?}");
    assert!(!ids.iter().any(|id| id == CVE_WITHOUT_DOCUMENT), "{ids:?}");

    Ok(())
}

/// A CVE a bundle addresses is answerable even when no document of its own was ingested.
///
/// The flaw exists; only its document does not. The answer is assembled from the assessments
/// stored under the bundle's key, and is described by nothing but its own identifier.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn a_cve_without_a_document_is_answered_by_the_bundle(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    ingest(ctx).await?;
    let service = VulnerabilityService::new(PaginationCache::for_test());

    let details = service
        .fetch_vulnerability(CVE_WITHOUT_DOCUMENT, Default::default(), false, &ctx.db)
        .await?
        .unwrap_or_else(|| panic!("{CVE_WITHOUT_DOCUMENT} is addressed by {BUNDLE}"));

    assert_eq!(details.head.identifier, CVE_WITHOUT_DOCUMENT);
    assert_eq!(
        details.head.title, None,
        "the bundle's summary describes the bundle, not the CVE",
    );

    let advisories = details
        .advisories
        .iter()
        .map(|advisory| advisory.head.head.document_id.clone())
        .collect::<Vec<_>>();
    assert_eq!(
        advisories,
        vec![BUNDLE.to_string()],
        "the bundle is the advisory that addresses the CVE",
    );
    // The advisory's size is the number of vulnerabilities it reports, not the number of links it
    // is stored under: one bundle link, two reported CVEs.
    let counted = details.advisories[0].number_of_vulnerabilities;
    assert_eq!(
        counted, 2,
        "the bundle addresses {CVE_WITH_DOCUMENT} and {CVE_WITHOUT_DOCUMENT}",
    );

    // Asking for the bundle itself still answers with the bundle, not with the CVEs.
    let bundle = service
        .fetch_vulnerability(BUNDLE, Default::default(), false, &ctx.db)
        .await?
        .expect("the stored record must be addressable");
    assert_eq!(bundle.head.identifier, BUNDLE);

    Ok(())
}

/// The advisory side of the same identity: a bundle lists the CVEs it addresses.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn advisories_report_the_addressed_cves(ctx: &TrustifyContext) -> anyhow::Result<()> {
    ingest(ctx).await?;
    let service = AdvisoryService::new(PaginationCache::for_test());

    // The summary list reports the identities, and names the record itself.
    let summaries = service
        .fetch_advisories(
            Query {
                q: format!("document_id={BUNDLE}"),
                ..Default::default()
            },
            Paginated::default(),
            Default::default(),
            &ctx.db,
        )
        .await?;
    let summary = summaries.items.first().expect("the bundle must be listed");
    assert_eq!(summary.head.document_id, BUNDLE);
    let reported = summary
        .vulnerabilities
        .iter()
        .map(|vulnerability| {
            (
                vulnerability.head.identifier.clone(),
                vulnerability.head.title.clone(),
            )
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        reported,
        BTreeSet::from([
            (CVE_WITH_DOCUMENT.to_string(), Some(CVE_TITLE.to_string())),
            (CVE_WITHOUT_DOCUMENT.to_string(), None),
        ]),
        "the bundle reports the CVEs it addresses, described by their own data",
    );

    // The details report the same identities as the list.
    let details = service
        .fetch_advisory(Id::Uuid(summary.head.uuid), &ctx.db)
        .await?
        .expect("the bundle must be found");
    let reported = details
        .vulnerabilities
        .iter()
        .map(|vulnerability| {
            (
                vulnerability.head.head.identifier.clone(),
                vulnerability.head.head.title.clone(),
            )
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        reported,
        BTreeSet::from([
            (CVE_WITH_DOCUMENT.to_string(), Some(CVE_TITLE.to_string())),
            (CVE_WITHOUT_DOCUMENT.to_string(), None),
        ]),
        "the details must report the same identities as the list",
    );

    Ok(())
}

/// A score belongs to the assessment that stated it, so a bundle's vector is never restated as
/// the score of the CVEs it addresses, while the bundle keeps it on its own record.
///
/// One bundle vector can cover several flaws, which is what makes copying it unsound: nothing in
/// the document says which of them the vector describes. The fix data and the status do answer for
/// the CVE, so only the identity and the score are treated differently.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn scores_stay_on_the_bundle(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let sbom_id = ingest(ctx).await?;
    let sbom_uuid = sbom_id
        .clone()
        .try_as_uid()
        .expect("an SBOM identifier is a UUID");
    let sbom_service = SbomService::new(PaginationCache::for_test());

    let details = sbom_service
        .fetch_sbom_details(sbom_id, vec![], &ctx.db)
        .await?
        .expect("SBOM details must be found");
    let statuses = details
        .advisories
        .iter()
        .flat_map(|advisory| &advisory.status)
        .collect::<Vec<_>>();
    assert_eq!(
        statuses.len(),
        2,
        "one status per addressed CVE: {details:#?}"
    );
    for status in statuses {
        assert!(
            status.scores.is_empty(),
            "{} must not be scored by the bundle that fixes it: {:#?}",
            status.vulnerability.identifier,
            status.scores,
        );
        assert_eq!(
            status.fixed_versions,
            [REBUILT.to_string()],
            "the fix still answers for {} ",
            status.vulnerability.identifier,
        );
    }

    // One CVE has its own scored document; only the document-less CVE is unknown.
    // Neither projected finding may borrow the bundle's vector.
    let counts = sbom_service
        .batch_advisory_severity_counts(&[sbom_uuid], &ctx.db)
        .await?;
    assert_eq!(
        counts.get(&sbom_uuid),
        Some(&SbomAdvisorySummary::from([
            (AffectedSeverity::Medium, 1),
            (AffectedSeverity::Unknown, 1),
        ])),
        "known CVE severity must survive while the bundle's own vector stays excluded",
    );

    // Analyze projects the same identity, and must project the same way.
    let vulnerability_service = VulnerabilityService::new(PaginationCache::for_test());
    let analyzed = vulnerability_service
        .analyze_purls_v3([REBUILT_PURL], &ctx.db, true)
        .await?;
    let statuses = analyzed
        .get(REBUILT_PURL)
        .map(|result| {
            result
                .details
                .iter()
                .flat_map(|details| &details.purl_statuses)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    assert!(!statuses.is_empty(), "the bundle matches {REBUILT_PURL}");
    for status in statuses {
        assert!(
            status.purl_status.scores.is_empty(),
            "{} must not be scored by the bundle: {:#?}",
            status.purl_status.vulnerability.identifier,
            status.purl_status.scores,
        );
    }

    // The vector is not lost, only left where it was stated.
    let bundle = vulnerability_service
        .fetch_vulnerability(BUNDLE, Deprecation::Ignore, true, &ctx.db)
        .await?
        .expect("the bundle remains addressable under its own identifier");
    let scores = bundle
        .advisories
        .iter()
        .flat_map(|advisory| &advisory.head.scores)
        .collect::<Vec<_>>();
    assert_eq!(
        scores.len(),
        1,
        "the bundle keeps its own vector: {bundle:#?}"
    );
    assert_eq!(scores[0].vector, BUNDLE_VECTOR);

    Ok(())
}

/// Analyze selects assessments by package, so a bundle's range answers for the CVEs it addresses.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn analyze_reports_the_addressed_cves(ctx: &TrustifyContext) -> anyhow::Result<()> {
    ingest(ctx).await?;
    let service = VulnerabilityService::new(PaginationCache::for_test());
    let purl = "pkg:pypi/awscli@1.42.47";

    for identifiers in [
        // v3: one entry per reported vulnerability, whatever stored key answered for it.
        service
            .analyze_purls_v3([purl], &ctx.db, true)
            .await?
            .get(purl)
            .map(|result| {
                result
                    .details
                    .iter()
                    .map(|details| details.head.identifier.clone())
                    .collect::<BTreeSet<_>>()
            })
            .unwrap_or_default(),
        service
            .analyze_purls_v2([purl], &ctx.db, true)
            .await?
            .get(purl)
            .map(|result| {
                result
                    .details
                    .iter()
                    .map(|details| details.head.identifier.clone())
                    .collect::<BTreeSet<_>>()
            })
            .unwrap_or_default(),
    ] {
        assert!(
            !identifiers.contains(BUNDLE),
            "the bundle must not be reported as a vulnerability: {identifiers:?}",
        );
        assert!(
            identifiers.contains(CVE_WITHOUT_DOCUMENT),
            "the bundle's range answers for {CVE_WITHOUT_DOCUMENT}: {identifiers:?}",
        );
    }

    Ok(())
}

/// A second bundle that addresses the same CVEs, so deprecation can be varied per revision.
const OTHER_BUNDLE: &str = "RHLW-2026-0312b1cf47b59afa";

/// Marks an advisory document as deprecated, the state a superseded revision is left in.
async fn deprecate(ctx: &TrustifyContext, document_id: &str) -> anyhow::Result<()> {
    ctx.db
        .execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Postgres,
            "UPDATE advisory SET deprecated = true WHERE document_id = $1",
            [document_id.into()],
        ))
        .await?;
    Ok(())
}

/// The documents that answer for an identifier, or `None` when it is not an answer at all.
async fn answering(
    ctx: &TrustifyContext,
    identifier: &str,
    deprecation: Deprecation,
) -> anyhow::Result<Option<BTreeSet<String>>> {
    let service = VulnerabilityService::new(PaginationCache::for_test());
    Ok(service
        .fetch_vulnerability(identifier, deprecation, false, &ctx.db)
        .await?
        .map(|details| {
            details
                .advisories
                .iter()
                .map(|advisory| advisory.head.head.document_id.clone())
                .collect()
        }))
}

/// Deprecation decides whether a bundle answers at all, not only what the answer lists.
///
/// The existence check and the answer are decided by the same policy, so an identifier cannot be
/// resolvable from a superseded revision and then answer with nothing.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn deprecated_bundles_do_not_answer(ctx: &TrustifyContext) -> anyhow::Result<()> {
    ctx.ingest_documents([
        format!("{S19}/advisories/{BUNDLE}.json"),
        format!("{S19}/advisories/{OTHER_BUNDLE}.json"),
    ])
    .await?;

    let both = Some(BTreeSet::from([
        OTHER_BUNDLE.to_string(),
        BUNDLE.to_string(),
    ]));
    assert_eq!(
        answering(ctx, CVE_WITHOUT_DOCUMENT, Deprecation::Ignore).await?,
        both,
        "both live bundles answer for the CVE",
    );

    deprecate(ctx, BUNDLE).await?;
    assert_eq!(
        answering(ctx, CVE_WITHOUT_DOCUMENT, Deprecation::Ignore).await?,
        Some(BTreeSet::from([OTHER_BUNDLE.to_string()])),
        "a superseded revision must not answer",
    );
    assert_eq!(
        answering(ctx, CVE_WITHOUT_DOCUMENT, Deprecation::Consider).await?,
        both,
        "a superseded revision still answers when deprecated documents are considered",
    );

    deprecate(ctx, OTHER_BUNDLE).await?;
    assert_eq!(
        answering(ctx, CVE_WITHOUT_DOCUMENT, Deprecation::Ignore).await?,
        None,
        "an identifier with no live document is not resolvable, rather than resolvable and empty",
    );
    assert_eq!(
        answering(ctx, CVE_WITHOUT_DOCUMENT, Deprecation::Consider).await?,
        both,
        "the deprecated revisions answer when deprecated documents are considered",
    );

    Ok(())
}
