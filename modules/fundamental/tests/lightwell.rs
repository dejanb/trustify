//! Reports Lightwell (`RHLW-…`) remediation bundles under the CVEs they address.
//!
//! A bundle is stored under its own record ID, because its vendor-specific version ranges must
//! not enter the shared CVE status pool. Every CVE-centric read model must still report the CVEs
//! named in the bundle's `upstream`, never the record ID, and must never describe a CVE with the
//! bundle's own metadata.

#![recursion_limit = "512"]

use std::{collections::BTreeSet, str::FromStr};

use test_context::test_context;
use test_log::test;
use trustify_common::{
    db::{pagination_cache::PaginationCache, query::Query},
    id::Id,
    model::Paginated,
    purl::Purl,
};
use trustify_module_fundamental::{
    purl::service::PurlService,
    sbom::service::SbomService,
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
