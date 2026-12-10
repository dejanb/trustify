//! A distribution's OSV remediation records, for the CVE-centric package pages.
//!
//! An OSV record stored under its own ID — not keyed on a CVE — that names the CVEs it
//! addresses in `upstream` is a distribution's remediation record: it states that the build
//! its `fixed` event names carries the fixes for those CVEs. Ingestion stores that
//! statement as an exact `fixed` status under the record's own ID, and
//! `advisory_vulnerability_upstream` carries the CVEs it addresses.
//!
//! The contract is structural, the same for every producer: for a qualifying record, its
//! exact `fixed` statement covers the CVEs it explicitly addresses, in the same package
//! context it matched. An `upstream` edge alone is not a fix claim — a CVE-keyed
//! assessment's upstream entries are references to other flaws, and granting them
//! suppression would hide a finding the record says nothing about. Suppression is
//! component-local: one component's statement never covers another component, and another
//! CVE's fix never covers this one. Nothing is assumed about later builds of the same base
//! being cumulative.
//!
//! When a package version *is* the build such a record names as fixed, the CVE rows shown
//! for that package are noise: the package's own supplier states the fix is in. The read
//! paths use this module to drop those rows — and the record's own row, which is
//! remediation data, not a vulnerability.

use std::collections::{BTreeMap, BTreeSet};

use sea_orm::{ConnectionTrait, EntityTrait, QueryFilter};
use sea_query::{Expr, ExprTrait, PgFunc};
use trustify_entity::{advisory, advisory_vulnerability_upstream};
use uuid::Uuid;

use crate::Error;

/// Whether `vulnerability` is an advisory's own subject, making the advisory a
/// distribution's remediation record rather than an assessment of a CVE.
///
/// Structural conditions, with no producer-specific check: the advisory is an OSV record,
/// its stored vulnerability is the record itself (not a CVE some alias or upstream entry
/// refers to), and that key is not a CVE. A CVE-keyed assessment — including an OSV record
/// whose own ID is a CVE — is never a remediation record, whatever its `upstream` lists.
pub(crate) fn is_record(advisory: &advisory::Model, vulnerability: &str) -> bool {
    advisory
        .labels
        .get("type")
        .is_some_and(|kind| kind == "osv")
        && advisory.document_id == vulnerability
        && !vulnerability.starts_with("CVE-")
}

/// The remediation statements that matched a package version, with the CVEs their records
/// address.
///
/// Statements are keyed by `(advisory, record)` — the pair a `purl_status` row is stored
/// under — because that is also the key of the row that carries the statement. Only
/// records addressing at least one CVE are statements: a record naming no CVE cannot
/// attribute its fix to anything, so its rows are left alone.
#[derive(Debug, Default)]
pub(crate) struct Remediations {
    statements: BTreeMap<(Uuid, String), BTreeSet<String>>,
}

impl Remediations {
    /// Load the CVEs the given statements address.
    ///
    /// The statements are the `(advisory, record)` pairs of `fixed` statuses from
    /// [`is_record`] advisories, already matched to a package version, as collected by the
    /// caller.
    pub(crate) async fn load<C: ConnectionTrait>(
        statements: impl IntoIterator<Item = (Uuid, String)>,
        tx: &C,
    ) -> Result<Self, Error> {
        let mut map = statements
            .into_iter()
            .map(|key| (key, BTreeSet::new()))
            .collect::<BTreeMap<_, _>>();

        let advisory_ids = map
            .keys()
            .map(|(advisory, _)| *advisory)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        if advisory_ids.is_empty() {
            return Ok(Self { statements: map });
        }

        // The report path resolves the same relation; only `CVE-` prefixed IDs name the
        // vulnerabilities a record addresses, everything else is a reference. A single
        // array parameter carries the batch, as the surrounding SBOM prefetches do: a
        // bind parameter per ID would overflow PostgreSQL's parameter limit on a request
        // collecting very many statements.
        for link in advisory_vulnerability_upstream::Entity::find()
            .filter(
                Expr::col(advisory_vulnerability_upstream::Column::AdvisoryId)
                    .eq(PgFunc::any(advisory_ids)),
            )
            .all(tx)
            .await?
        {
            if link.upstream_id.starts_with("CVE-")
                && let Some(cves) = map.get_mut(&(link.advisory_id, link.vulnerability_id))
            {
                cves.insert(link.upstream_id);
            }
        }

        // A record addressing no CVE is not a statement: there is nothing to attribute.
        map.retain(|_, cves| !cves.is_empty());

        Ok(Self { statements: map })
    }

    /// Whether this row is one of the statements itself: the distribution record's own
    /// row, which is remediation data rather than a vulnerability.
    pub(crate) fn is_statement(&self, advisory: Uuid, vulnerability: &str) -> bool {
        self.statements
            .contains_key(&(advisory, vulnerability.to_string()))
    }

    /// Whether one of the given statements — the ones matched to this component — names
    /// this vulnerability as addressed.
    pub(crate) fn remediates(
        &self,
        statements: &BTreeSet<(Uuid, String)>,
        vulnerability: &str,
    ) -> bool {
        statements.iter().any(|key| {
            self.statements
                .get(key)
                .is_some_and(|cves| cves.contains(vulnerability))
        })
    }
}
