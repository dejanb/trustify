//! Regression contracts for the remaining TC-7850 score-attribution findings.

#![recursion_limit = "512"]

use std::collections::BTreeSet;
use test_context::test_context;
use trustify_common::{db::pagination_cache::PaginationCache, id::Id};
use trustify_module_fundamental::{
    sbom::{
        model::{AffectedSeverity, SbomAdvisorySummary},
        service::SbomService,
    },
    vulnerability::service::VulnerabilityService,
};
use trustify_module_ingestor::common::Deprecation;
use trustify_test_context::TrustifyContext;

const S19: &str = "scenarios/S19_lightwell_crossbranch_awscli";
const BUNDLE: &str = "RHLW-2026-25b237f54b4f9d3d";
const SCORED_CVE: &str = "CVE-2026-13769";
const UNSCORED_CVE: &str = "CVE-2026-18654";
const PURL: &str = "pkg:pypi/awscli@1.42.47";
const FIX: &str = "1.42.47+rhlw.1";
const BUNDLE_VECTOR: &str = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N";

fn addressed_cves() -> BTreeSet<String> {
    BTreeSet::from([SCORED_CVE.to_string(), UNSCORED_CVE.to_string()])
}

/// Both API versions must retain the bundle's own score without assigning it to each CVE.
#[test_context(TrustifyContext)]
#[tokio::test]
async fn lightwell_analysis_v2_keeps_bundle_scores_off_projected_cves(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    ctx.ingest_document(format!("{S19}/advisories/{BUNDLE}.json"))
        .await?;
    let service = VulnerabilityService::new(PaginationCache::for_test());

    // Clearing projected scores must not delete the source's own score.
    let native = service
        .fetch_vulnerability(BUNDLE, Deprecation::Ignore, true, &ctx.db)
        .await?
        .expect("the source bundle remains addressable");
    let native_vectors = native
        .advisories
        .iter()
        .flat_map(|advisory| &advisory.head.scores)
        .map(|score| score.vector.as_str())
        .collect::<Vec<_>>();
    assert_eq!(native_vectors, [BUNDLE_VECTOR]);

    for include_resolved in [false, true] {
        let v3 = service
            .analyze_purls_v3([PURL], &ctx.db, include_resolved)
            .await?;
        let v3 = &v3
            .get(PURL)
            .expect("the bundle matches the package")
            .details;
        assert_eq!(
            v3.iter()
                .map(|details| details.head.identifier.clone())
                .collect::<BTreeSet<_>>(),
            addressed_cves(),
        );
        for details in v3 {
            assert!(!details.purl_statuses.is_empty());
            for status in &details.purl_statuses {
                assert_eq!(status.purl_status.advisory.document_id, BUNDLE);
                assert!(
                    status.purl_status.scores.is_empty(),
                    "v3 must not score {} with the bundle's vector: {status:?}",
                    details.head.identifier,
                );
            }
        }

        let v2 = service
            .analyze_purls_v2([PURL], &ctx.db, include_resolved)
            .await?;
        let v2 = &v2
            .get(PURL)
            .expect("the bundle matches the package")
            .details;
        assert_eq!(
            v2.iter()
                .map(|details| details.head.identifier.clone())
                .collect::<BTreeSet<_>>(),
            addressed_cves(),
        );
        for details in v2 {
            let advisories = details.status.values().flatten().collect::<Vec<_>>();
            assert!(!advisories.is_empty());
            for advisory in advisories {
                assert_eq!(advisory.advisory.document_id, BUNDLE);
                assert!(
                    advisory.scores.is_empty(),
                    "v2 must not score {} with the bundle's vector: {advisory:?}",
                    details.head.identifier,
                );
            }
        }
    }

    Ok(())
}

/// Known target metadata must agree with the SBOM summary; missing metadata stays unknown.
#[test_context(TrustifyContext)]
#[tokio::test]
async fn lightwell_severity_counts_use_the_cves_own_available_severity(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    ctx.ingest_document(format!("{S19}/advisories/{BUNDLE}.json"))
        .await?;
    let sbom = ctx
        .ingest_document(format!("{S19}/sbom_1_42_47.cdx.json"))
        .await?;
    let id = Id::parse_uuid(sbom.id)?;
    let uuid = id.clone().try_as_uid().expect("the SBOM ID is a UUID");
    let service = SbomService::new(PaginationCache::for_test());

    // A bundle score alone cannot establish severity for either distinct CVE.
    let counts = service
        .batch_advisory_severity_counts(&[uuid], &ctx.db)
        .await?;
    assert_eq!(
        counts.get(&uuid),
        Some(&SbomAdvisorySummary::from([(AffectedSeverity::Unknown, 2)])),
    );

    // The existing CVE fixture independently supplies an authoritative medium score.
    ctx.ingest_document(format!("{S19}/advisories/{SCORED_CVE}.cve.json"))
        .await?;
    let details = service
        .fetch_sbom_details(id, vec![], &ctx.db)
        .await?
        .expect("the SBOM exists");
    let statuses = details
        .advisories
        .iter()
        .flat_map(|advisory| &advisory.status)
        .collect::<Vec<_>>();
    assert_eq!(
        statuses
            .iter()
            .map(|status| status.vulnerability.identifier.clone())
            .collect::<BTreeSet<_>>(),
        addressed_cves(),
    );
    let scored = statuses
        .iter()
        .find(|status| status.vulnerability.identifier == SCORED_CVE)
        .expect("the bundle addresses the scored CVE");
    assert_eq!(
        scored
            .vulnerability
            .base_score
            .as_ref()
            .map(|score| score.score),
        Some(6.8),
    );
    let unscored = statuses
        .iter()
        .find(|status| status.vulnerability.identifier == UNSCORED_CVE)
        .expect("the bundle addresses the unscored CVE");
    assert!(unscored.vulnerability.base_score.is_none());
    for status in statuses {
        assert!(
            status.scores.is_empty(),
            "bundle vectors stay on the source"
        );
        assert_eq!(status.fixed_versions, [FIX.to_string()]);
    }

    let counts = service
        .batch_advisory_severity_counts(&[uuid], &ctx.db)
        .await?;
    assert_eq!(
        counts.get(&uuid),
        Some(&SbomAdvisorySummary::from([
            (AffectedSeverity::Medium, 1),
            (AffectedSeverity::Unknown, 1),
        ])),
        "the summary must retain known target severity while leaving missing severity unknown",
    );

    Ok(())
}
