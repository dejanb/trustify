pub mod advisory_vulnerability;

use crate::advisory::service::AdvisoryCatcher;
use crate::common::model::ScoredVector;
use crate::source_document::model::SourceDocument;
use crate::vulnerability::{
    model::VulnerabilityHead,
    upstream::{self, Mapping, SourceKey},
};
use crate::{Error, advisory::model::AdvisoryHead};
use advisory_vulnerability::{AdvisoryVulnerabilityHead, AdvisoryVulnerabilitySummary};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QuerySelect};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use trustify_common::memo::Memo;
use trustify_entity::{self as entity, advisory_vulnerability_score};
use utoipa::ToSchema;

#[derive(Serialize, Deserialize, Debug, Clone, ToSchema)]
pub struct AdvisoryDetails {
    #[serde(flatten)]
    pub head: AdvisoryHead,

    #[serde(flatten)]
    pub source_document: SourceDocument,

    /// Vulnerabilities addressed within this advisory.
    pub vulnerabilities: Vec<AdvisoryVulnerabilitySummary>,
}

impl AdvisoryDetails {
    pub async fn from_entity<C: ConnectionTrait>(
        advisory: &AdvisoryCatcher,
        tx: &C,
    ) -> Result<Self, Error> {
        let stored = entity::vulnerability::Entity::find()
            .right_join(entity::advisory_vulnerability::Entity)
            .column_as(
                entity::advisory_vulnerability::Column::VulnerabilityId,
                entity::vulnerability::Column::Id,
            )
            .filter(entity::advisory_vulnerability::Column::AdvisoryId.eq(advisory.advisory.id))
            .all(tx)
            .await?;

        let vulnerabilities = addressed_vulnerabilities(&advisory.advisory, &stored, tx).await?;

        Ok(AdvisoryDetails {
            head: AdvisoryHead::from_advisory(
                &advisory.advisory,
                Memo::Provided(advisory.issuer.clone()),
                tx,
            )
            .await?,
            source_document: SourceDocument::from_entity(&advisory.source_document),
            vulnerabilities,
        })
    }
}

/// The vulnerabilities this advisory addresses, as they are reported.
///
/// A remediation bundle is stored under its own record ID, but it is an advisory *about* the
/// CVEs it fixes: reporting the record ID here would present a vendor's packaging as a flaw of
/// its own, and would disagree with the CVE-centric read paths. So each stored assessment that
/// the identity policy expands contributes one entry per addressed CVE, in the position its
/// record had.
///
/// Only identity is projected. An addressed CVE with a stored row is described by that row; one
/// without is reported by identifier alone. Scores stay with the assessment they were declared
/// for, so a bundle-level CVSS score is never restated as the CVE's.
async fn addressed_vulnerabilities<C: ConnectionTrait>(
    advisory: &entity::advisory::Model,
    stored: &[entity::vulnerability::Model],
    tx: &C,
) -> Result<Vec<AdvisoryVulnerabilitySummary>, Error> {
    let mapping = Mapping::load(
        stored
            .iter()
            .map(|vulnerability| (advisory.id, vulnerability.id.clone())),
        tx,
    )
    .await?;

    let direct = stored
        .iter()
        .filter(|vulnerability| {
            mapping
                .reported_cves(&SourceKey::new(advisory.id, vulnerability.id.clone()))
                .is_empty()
        })
        .cloned()
        .collect::<Vec<_>>();
    let mut direct = AdvisoryVulnerabilitySummary::from_entities(advisory, &direct, tx)
        .await?
        .into_iter()
        .map(|summary| (summary.head.head.identifier.clone(), summary))
        .collect::<BTreeMap<_, _>>();

    let reported = mapping.head_ids();
    let heads = upstream::load_heads(&reported, tx).await?;
    let scores = if reported.is_empty() {
        Vec::new()
    } else {
        advisory_vulnerability_score::Entity::find()
            .filter(advisory_vulnerability_score::Column::AdvisoryId.eq(advisory.id))
            .filter(
                advisory_vulnerability_score::Column::VulnerabilityId
                    .is_in(reported.iter().cloned().collect::<Vec<_>>()),
            )
            .all(tx)
            .await?
    };

    let mut summaries = Vec::new();
    for vulnerability in stored {
        let cves = mapping.reported_cves(&SourceKey::new(advisory.id, vulnerability.id.clone()));
        if cves.is_empty() {
            if let Some(summary) = direct.remove(&vulnerability.id) {
                summaries.push(summary);
            }
            continue;
        }

        for cve in cves {
            let head = heads
                .get(cve)
                .cloned()
                .unwrap_or_else(|| VulnerabilityHead {
                    identifier: cve.clone(),
                    ..Default::default()
                });
            let scores = scores
                .iter()
                .filter(|score| &score.vulnerability_id == cve)
                .cloned()
                .map(ScoredVector::from)
                .collect();
            summaries.push(AdvisoryVulnerabilitySummary {
                head: AdvisoryVulnerabilityHead { head, scores },
            });
        }
    }

    Ok(summaries)
}
